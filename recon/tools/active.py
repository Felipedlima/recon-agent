"""Recon ATIVO: envia trafego ao alvo. Sempre filtrado pelo escopo e com aprovacao."""

from collections import Counter

from ..runner import available, json_lines, run
from ..scope import host_of
from .base import sample, tool

SAFE_NUCLEI_TAGS = ["exposure", "misconfig", "takeover", "tech", "panel", "config"]

# Porta -> (servico, sensivel?). Portas sensiveis nunca deveriam estar expostas
# na internet: sao caminho direto para acesso ou vazamento de dados.
PORT_SERVICE = {
    21: ("ftp", True), 22: ("ssh", False), 23: ("telnet", True), 25: ("smtp", False),
    53: ("dns", False), 80: ("http", False), 110: ("pop3", False), 111: ("rpcbind", True),
    135: ("msrpc", True), 139: ("netbios", True), 143: ("imap", False), 443: ("https", False),
    445: ("smb", True), 1433: ("mssql", True), 1521: ("oracle-db", True), 2049: ("nfs", True),
    3000: ("dev-server", True), 3306: ("mysql", True), 3389: ("rdp", True), 4444: ("metasploit?", True),
    5432: ("postgresql", True), 5601: ("kibana", True), 5900: ("vnc", True), 5984: ("couchdb", True),
    6379: ("redis", True), 7001: ("weblogic", True), 8000: ("http-alt", False), 8080: ("http-proxy", False),
    8081: ("http-alt", False), 8443: ("https-alt", False), 8888: ("http-alt", False),
    9000: ("http-alt", False), 9092: ("kafka", True), 9200: ("elasticsearch", True),
    11211: ("memcached", True), 15672: ("rabbitmq-mgmt", True), 27017: ("mongodb", True),
}


def service_of(port: int) -> tuple[str, bool]:
    return PORT_SERVICE.get(int(port), ("desconhecido", False))


@tool("probe_web",
      "Descobre quais hosts tem servico web e coleta status, titulo, servidor, tecnologias e "
      "CDN (httpx, 20 req/s). Sem argumentos, usa os subdominios que resolveram.",
      {"hosts": {"type": "array", "items": {"type": "string"}}},
      level="light")
def probe_web(ctx, hosts: list[str] | None = None):
    if not hosts:
        hosts = [h for h, m in ctx.db.items("subdomain") if m.get("resolves", True)]
    hosts = ctx.scope.filter(hosts)
    if not hosts:
        return {"erro": "nenhum host no escopo"}
    if err := ctx.gate("probe_web", "light", f"httpx em {len(hosts)} hosts (20 req/s)"):
        return {"erro": err}

    out = run("httpx", ["-silent", "-json", "-title", "-status-code", "-tech-detect",
                        "-web-server", "-cdn", "-location", "-rl", str(ctx.settings.rate_web)],
              stdin="\n".join(hosts))
    entries = []
    for r in json_lines(out):
        url = r.get("url")
        if not url or not ctx.scope.is_allowed(url):
            continue
        meta = {"status": r.get("status_code"), "title": (r.get("title") or "")[:120],
                "redirect": r.get("location") or "", "server": r.get("webserver"), "tech": r.get("tech") or [],
                "cdn": r.get("cdn_name") or r.get("cdn") or False, "host": host_of(url)}
        entries.append((url, meta))
    ctx.db.add("web", entries, "httpx")

    status = Counter(m["status"] for _, m in entries)
    tech = Counter(t for _, m in entries for t in m["tech"])
    return {"servicos_web": len(entries),
            "por_status": dict(status.most_common()),
            "tecnologias_mais_comuns": tech.most_common(20),
            "amostra": [{"url": u, "status": m["status"], "title": m["title"]}
                        for u, m in entries[:30]]}


@tool("scan_ports",
      "Scan das 100 portas TCP mais comuns (naabu, 100 pps, ignora IPs de CDN) e identifica o "
      "servico de cada porta. Sinaliza portas sensiveis (bancos, RDP, SMB...) que nao deveriam "
      "estar expostas. Use em poucos hosts escolhidos, nao em tudo.",
      {"hosts": {"type": "array", "items": {"type": "string"}},
       "version_detect": {"type": "boolean",
                          "description": "se true e nmap estiver instalado, tenta a versao do servico (mais lento)"}},
      ["hosts"], level="active")
def scan_ports(ctx, hosts: list[str], version_detect: bool = False):
    hosts = ctx.scope.filter(hosts)
    if not hosts:
        return {"erro": "nenhum host no escopo"}
    extra = " + versao (nmap)" if version_detect else ""
    if err := ctx.gate("scan_ports", "active",
                       f"naabu top-100 portas{extra} em {len(hosts)} hosts: {hosts[:5]}"):
        return {"erro": err}

    out = run("naabu", ["-silent", "-json", "-top-ports", "100", "-rate", str(ctx.settings.rate_ports), "-ec"],
              stdin="\n".join(hosts))
    found, by_host = [], {}
    for r in json_lines(out):
        port = r.get("port")
        if isinstance(port, dict):
            port = port.get("Port")
        host = r.get("host") or r.get("ip")
        if not (host and port):
            continue
        svc, sensitive = service_of(port)
        found.append((f"{host}:{port}", {"host": host, "ip": r.get("ip"), "port": int(port),
                                         "service": svc, "sensitive": sensitive}))
        by_host.setdefault(host, []).append(int(port))

    # versao do servico (opcional): confirma o que esta rodando em cada porta
    versions = {}
    if version_detect and found:
        if not available("nmap"):
            versions = {"_aviso": "nmap nao instalado; pulei a deteccao de versao"}
        else:
            for host, ports in by_host.items():
                vout = run("nmap", ["-sV", "-Pn", "-T4", "--version-light",
                                    "-p", ",".join(map(str, ports)), host], timeout=600)
                for line in vout.splitlines():
                    parts = line.split()
                    if len(parts) >= 3 and "/" in parts[0] and parts[1] == "open":
                        p = parts[0].split("/")[0]
                        versions[f"{host}:{p}"] = " ".join(parts[2:])[:80]

    for key, meta in found:
        if key in versions:
            meta["version"] = versions[key]
    ctx.db.add("port", found, "naabu")

    sensitive_open = [{"onde": v, "servico": m["service"]} for v, m in found if m["sensitive"]]
    return {"portas_abertas": len(found),
            "portas_sensiveis_expostas": sensitive_open,
            "versoes": versions or "nao coletadas (use version_detect=true)",
            "por_servico": Counter(m["service"] for _, m in found).most_common(),
            **sample([v for v, _ in found])}


@tool("crawl",
      "Navega pelas paginas (katana, 10 req/s) coletando links, endpoints e arquivos JS, "
      "inclusive rotas encontradas dentro do JavaScript.",
      {"urls": {"type": "array", "items": {"type": "string"}},
       "depth": {"type": "integer", "description": "profundidade, 1 a 3 (padrao 2)"}},
      ["urls"], level="light")
def crawl(ctx, urls: list[str], depth: int = 2):
    urls = ctx.scope.filter(urls)
    depth = max(1, min(int(depth), 3))
    if not urls:
        return {"erro": "nenhuma URL no escopo"}
    if err := ctx.gate("crawl", "light", f"katana profundidade {depth} em {len(urls)} URLs"):
        return {"erro": err}

    out = run("katana", ["-silent", "-d", str(depth), "-jc", "-rl", str(ctx.settings.rate_crawl), "-fs", "fqdn", "-dr"],
              stdin="\n".join(urls), timeout=1800)
    found = sorted({u for u in out.split() if u.startswith("http") and ctx.scope.is_allowed(u)})
    js = [u for u in found if u.split("?")[0].lower().endswith(".js")]
    new_urls = ctx.db.add("url", [(u, {"source": "katana"}) for u in found], "katana")
    ctx.db.add("js", [(u, {"source": "katana"}) for u in js], "katana")
    return {"urls": len(found), "novas": len(new_urls), "arquivos_js": len(js),
            "amostra": found[:40]}


@tool("cve_scan",
      "Procura CVEs e vulnerabilidades conhecidas com nuclei (templates 'cve' e 'vulnerabilities'). "
      "Deteccao nao destrutiva: exclui dos/fuzz/intrusive/bruteforce. NAO explora; so sinaliza o que "
      "a versao/tecnologia sugere, para voce confirmar manualmente.",
      {"urls": {"type": "array", "items": {"type": "string"}},
       "min_severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"],
                        "description": "severidade minima (padrao medium)"}},
      ["urls"], level="active")
def cve_scan(ctx, urls: list[str], min_severity: str = "medium"):
    urls = ctx.scope.filter(urls)
    sevs = ["info", "low", "medium", "high", "critical"]
    if min_severity not in sevs:
        min_severity = "medium"
    wanted = ",".join(sevs[sevs.index(min_severity):])
    if not urls:
        return {"erro": "nenhuma URL no escopo"}
    if err := ctx.gate("cve_scan", "active",
                       f"nuclei CVE (sev>={min_severity}) em {len(urls)} URLs"):
        return {"erro": err}

    out = run("nuclei", ["-silent", "-j", "-tags", "cve,vulnerabilities",
                         "-etags", "dos,fuzz,intrusive,bruteforce",
                         "-severity", wanted, "-rl", str(ctx.settings.rate_nuclei), "-c", "5", "-ni", "-dr"],
              stdin="\n".join(urls), timeout=3600)
    findings = []
    for r in json_lines(out):
        matched = r.get("matched-at") or r.get("host", "")
        if not ctx.scope.is_allowed(matched):
            continue
        info = r.get("info") or {}
        cve = (info.get("classification") or {}).get("cve-id") or []
        findings.append((f"{r.get('template-id')}|{matched}",
                         {"template": r.get("template-id"), "name": info.get("name"),
                          "severity": info.get("severity"), "matched": matched,
                          "cve": cve, "class": "cve"}))
    ctx.db.add("finding", findings, "nuclei-cve")
    from collections import Counter
    return {"achados": len(findings),
            "por_severidade": dict(Counter(m["severity"] for _, m in findings)),
            "cves": sorted({c for _, m in findings for c in (m["cve"] or [])})[:40],
            "lista": [{"sev": m["severity"], "nome": m["name"], "onde": m["matched"], "cve": m["cve"]}
                      for _, m in findings[:40]],
            "aviso": "nuclei casa por versao/assinatura e gera falso positivo. Confirme a exploracao "
                     "manualmente, dentro do escopo, antes de reportar. O agente nao explora."}


@tool("screenshot",
      "Tira screenshot dos servicos web (gowitness) para triagem visual rapida. Util para achar "
      "paineis de login, erros e paginas default sem abrir uma a uma.",
      {"urls": {"type": "array", "items": {"type": "string"}}}, level="light")
def screenshot(ctx, urls: list[str] | None = None):
    import os
    urls = ctx.scope.filter(urls or [u for u, _ in ctx.db.items("web")])
    urls = urls[: ctx.settings.max_hosts_active]
    if not urls:
        return {"erro": "nenhuma URL web no escopo; rode probe_web antes"}
    if err := ctx.gate("screenshot", "light", f"gowitness em {len(urls)} URLs"):
        return {"erro": err}
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.write("\n".join(urls))
        list_file = f.name
    outdir = "screenshots"
    os.makedirs(outdir, exist_ok=True)
    try:
        # a CLI do gowitness muda entre versoes; tentamos a nova e caimos na antiga
        try:
            run("gowitness", ["scan", "file", "-f", list_file, "--screenshot-path", outdir,
                              "--threads", str(ctx.settings.screenshot_threads)], timeout=1800)
        except RuntimeError:
            run("gowitness", ["file", "-f", list_file, "-P", outdir], timeout=1800)
    finally:
        os.unlink(list_file)
    shots = [p for p in os.listdir(outdir) if p.endswith(".png")] if os.path.isdir(outdir) else []
    return {"screenshots": len(shots), "pasta": outdir,
            "dica": "Abra a pasta e triagem visual: paineis de login, telas de erro e paginas default."}


@tool("detect_waf",
      "Detecta firewall de aplicacao (WAF) com wafw00f. Saber o WAF ajuda a entender bloqueios e "
      "o que faz sentido testar manualmente depois.",
      {"urls": {"type": "array", "items": {"type": "string"}}}, ["urls"], level="light")
def detect_waf(ctx, urls: list[str]):
    urls = ctx.scope.filter(urls)[:20]
    if not urls:
        return {"erro": "nenhuma URL no escopo"}
    if err := ctx.gate("detect_waf", "light", f"wafw00f em {len(urls)} URLs"):
        return {"erro": err}
    results = {}
    for u in urls:
        out = run("wafw00f", [u, "-a", "-r"], timeout=120)
        line = next((l for l in out.splitlines() if "is behind" in l or "No WAF" in l), "")
        results[u] = line.strip() or "indeterminado"
    return {"waf": results}


@tool("nuclei_scan",
      "Roda templates SEGUROS do nuclei (exposicoes, misconfig, takeover, paineis, tecnologia). "
      f"Tags permitidas: {', '.join(SAFE_NUCLEI_TAGS)}. Sem templates de DoS/fuzz/intrusivos.",
      {"urls": {"type": "array", "items": {"type": "string"}},
       "tags": {"type": "array", "items": {"type": "string", "enum": SAFE_NUCLEI_TAGS}}},
      ["urls"], level="active")
def nuclei_scan(ctx, urls: list[str], tags: list[str] | None = None):
    urls = ctx.scope.filter(urls)
    tags = [t for t in (tags or SAFE_NUCLEI_TAGS) if t in SAFE_NUCLEI_TAGS]
    if not urls:
        return {"erro": "nenhuma URL no escopo"}
    if err := ctx.gate("nuclei_scan", "active", f"nuclei tags={tags} em {len(urls)} URLs (10 req/s)"):
        return {"erro": err}

    out = run("nuclei", ["-silent", "-j", "-tags", ",".join(tags),
                         "-etags", "dos,fuzz,intrusive,bruteforce",
                         "-rl", str(ctx.settings.rate_nuclei), "-c", "5", "-ni", "-dr"],
              stdin="\n".join(urls), timeout=3600)
    findings = []
    for r in json_lines(out):
        matched = r.get("matched-at") or r.get("host", "")
        if not ctx.scope.is_allowed(matched):
            continue
        info = r.get("info") or {}
        findings.append((f"{r.get('template-id')}|{matched}",
                         {"template": r.get("template-id"), "name": info.get("name"),
                          "severity": info.get("severity"), "matched": matched}))
    ctx.db.add("finding", findings, "nuclei")
    sev = Counter(m["severity"] for _, m in findings)
    return {"achados": len(findings), "por_severidade": dict(sev),
            "lista": [{"sev": m["severity"], "nome": m["name"], "onde": m["matched"]}
                      for _, m in findings[:40]],
            "aviso": "Achados de scanner tem falso positivo. Valide manualmente antes de reportar."}
