"""Recon PASSIVO: fontes de terceiros, nao envia trafego ao alvo."""

import json
import urllib.parse
import urllib.request

from ..runner import audit, available, json_lines, run
from ..scope import host_of
from .base import sample, tool

INTERESTING_EXT = (".php", ".asp", ".aspx", ".jsp", ".json", ".xml", ".bak", ".old",
                   ".sql", ".zip", ".tar.gz", ".gz", ".env", ".config", ".conf", ".log",
                   ".yml", ".yaml", ".ini", ".txt", ".db", ".git")


def _crtsh(domain: str) -> set[str]:
    url = "https://crt.sh/?q=" + urllib.parse.quote(f"%.{domain}") + "&output=json"
    audit(f"HTTP GET {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "recon-agent"})
    with urllib.request.urlopen(req, timeout=90) as r:
        data = json.load(r)
    hosts = set()
    for row in data:
        for name in str(row.get("name_value", "")).splitlines():
            hosts.add(name.strip().lower().removeprefix("*."))
    return hosts


@tool("find_subdomains",
      "Enumera subdominios de um dominio usando subfinder + certificados TLS publicos (crt.sh).",
      {"domain": {"type": "string", "description": "dominio raiz, ex: exemplo.com"}},
      ["domain"])
def find_subdomains(ctx, domain: str):
    domain = host_of(domain)
    if not ctx.scope.domain_in_scope(domain):
        return {"erro": f"{domain} fora do escopo"}

    found, fontes = set(), {}
    try:
        s = set(run("subfinder", ["-d", domain, "-silent", "-all"]).split())
        found |= s
        fontes["subfinder"] = len(s)
    except RuntimeError as e:
        fontes["subfinder"] = f"erro: {e}"
    try:
        s = _crtsh(domain)
        found |= s
        fontes["crt.sh"] = len(s)
    except Exception as e:  # noqa: BLE001
        fontes["crt.sh"] = f"erro: {e}"

    found = {h.lower().strip(".") for h in found if h.endswith(domain)}
    allowed = sorted(ctx.scope.filter(found))
    new = ctx.db.add("subdomain", [(h, {}) for h in allowed], "find_subdomains")
    return {"fontes": fontes, "no_escopo": len(allowed),
            "descartados_fora_do_escopo": len(found) - len(allowed),
            "novos_desde_ultima_execucao": len(new), **sample(allowed)}


@tool("resolve_hosts",
      "Resolve hosts para IPs (A) e CNAMEs com dnsx. Sem argumentos, resolve todos os "
      "subdominios ja encontrados.",
      {"hosts": {"type": "array", "items": {"type": "string"}}})
def resolve_hosts(ctx, hosts: list[str] | None = None):
    hosts = ctx.scope.filter(hosts or ctx.db.values("subdomain"))
    if not hosts:
        return {"erro": "nenhum host no escopo para resolver"}

    out = run("dnsx", ["-silent", "-a", "-cname", "-resp", "-json"], stdin="\n".join(hosts))
    ips: dict[str, list[str]] = {}
    resolved, with_cname = 0, []
    for r in json_lines(out):
        host = r.get("host")
        a, cname = r.get("a") or [], r.get("cname") or []
        if not host:
            continue
        ctx.db.add("subdomain", [(host, {"a": a, "cname": cname, "resolves": bool(a)})], "dnsx")
        resolved += 1
        if cname:
            with_cname.append(f"{host} -> {cname[-1]}")
        for ip in a:
            ips.setdefault(ip, []).append(host)

    ctx.db.add("ip", [(ip, {"hosts": h, "in_scope": ctx.scope.is_allowed(ip)})
                      for ip, h in ips.items()], "dnsx")
    shared = sorted(ips.items(), key=lambda kv: -len(kv[1]))[:10]
    return {
        "hosts_resolvidos": resolved,
        "sem_resposta": len(hosts) - resolved,
        "ips_unicos": len(ips),
        "ips_explicitamente_no_escopo": sum(ctx.scope.is_allowed(i) for i in ips),
        "ips_com_mais_hosts": [(ip, len(h)) for ip, h in shared],
        "cnames_amostra": with_cname[:25],
        "aviso": "IPs fora do escopo explicito podem ser CDN/cloud compartilhada. Nao escaneie o IP diretamente.",
    }


@tool("asn_lookup",
      "Descobre ASN e faixas de IP (CIDR) da organizacao com asnmap. INFORMATIVO: as faixas "
      "NAO entram no escopo automaticamente.",
      {"domain": {"type": "string"}}, ["domain"])
def asn_lookup(ctx, domain: str):
    out = run("asnmap", ["-d", host_of(domain), "-silent", "-json"])
    rows, cidrs = json_lines(out), []
    for r in rows:
        for cidr in r.get("as_range") or []:
            cidrs.append(cidr)
            ctx.db.add("cidr", [(cidr, {"asn": r.get("as_number"), "org": r.get("as_name"),
                                        "in_scope": ctx.scope.is_allowed(cidr.split("/")[0])})],
                       "asnmap")
    asns = sorted({f"{r.get('as_number')} {r.get('as_name')}" for r in rows})
    return {"asns": asns, **sample(cidrs),
            "aviso": "Confirme com o programa antes de testar qualquer faixa que nao esteja no scope.yaml."}


@tool("amass_enum",
      "Mapeamento aprofundado de superficie com OWASP Amass (modo passivo): combina dezenas de "
      "fontes de OSINT para descobrir ativos. Mais lento e mais completo que find_subdomains.",
      {"domain": {"type": "string"}}, ["domain"])
def amass_enum(ctx, domain: str):
    domain = host_of(domain)
    if not ctx.scope.domain_in_scope(domain):
        return {"erro": f"{domain} fora do escopo"}
    if not available("amass"):
        return {"erro": "amass nao instalado"}
    # a CLI do amass varia entre v3/v4; -passive -silent cobre os dois para listar hosts
    out = run("amass", ["enum", "-passive", "-d", domain, "-silent", "-timeout", "15"], timeout=1800)
    hosts = {ln.strip().lower() for ln in out.splitlines()
             if ln.strip().endswith(domain) and " " not in ln.strip()}
    subs = sorted(ctx.scope.filter(hosts))
    new = ctx.db.add("subdomain", [(h, {"source": "amass"}) for h in subs], "amass_enum")
    return {"no_escopo": len(subs), "novos": len(new), **sample(subs)}


@tool("github_recon",
      "Busca subdominios vazados em codigo publico do GitHub (github-subdomains). Exige a env "
      "GITHUB_TOKEN. Otimo para achar hosts internos que nunca apareceriam em DNS publico.",
      {"domain": {"type": "string"}}, ["domain"])
def github_recon(ctx, domain: str):
    import os
    domain = host_of(domain)
    if not ctx.scope.domain_in_scope(domain):
        return {"erro": f"{domain} fora do escopo"}
    if not os.getenv("GITHUB_TOKEN"):
        return {"erro": "defina GITHUB_TOKEN (token read-only) para usar github-subdomains"}
    token = os.environ["GITHUB_TOKEN"]
    out = run("github-subdomains", ["-d", domain, "-t", token, "-raw"], secrets=(token,))
    subs = sorted(ctx.scope.filter({s.strip().lower() for s in out.split() if s.endswith(domain)}))
    new = ctx.db.add("subdomain", [(s, {"source": "github"}) for s in subs], "github_recon")
    return {"no_escopo": len(subs), "novos": len(new), **sample(subs)}


@tool("dns_bruteforce",
      "Forca bruta de subdominios por DNS com puredns e wordlist (resolve rapido sem floodar o "
      "alvo). Precisa de wordlist_subs e resolvers no config.yaml.",
      {"domain": {"type": "string"}}, ["domain"])
def dns_bruteforce(ctx, domain: str):
    domain = host_of(domain)
    if not ctx.scope.domain_in_scope(domain):
        return {"erro": f"{domain} fora do escopo"}
    wl, res = ctx.settings.wordlist_subs, ctx.settings.resolvers
    if not wl:
        return {"erro": "defina wordlist_subs no config.yaml (ex: wordlist da SecLists)"}
    args = ["bruteforce", wl, domain, "--quiet"]
    if res:
        args += ["-r", res]
    out = run("puredns", args, timeout=1800)
    subs = sorted(ctx.scope.filter({s.strip().lower() for s in out.split()}))
    new = ctx.db.add("subdomain", [(s, {"source": "bruteforce", "resolves": True}) for s in subs],
                     "dns_bruteforce")
    return {"resolvidos": len(subs), "novos": len(new), **sample(subs)}


@tool("permutations",
      "Gera variacoes dos subdominios ja conhecidos (gotator: dev-, -staging, numeros) e resolve "
      "com puredns. Encontra ambientes relacionados (ex: api2, api-dev). Precisa de resolvers.",
      {"depth": {"type": "integer", "description": "profundidade 1 ou 2 (padrao 1)"}})
def permutations(ctx, depth: int = 1):
    import os
    import tempfile
    known = ctx.db.values("subdomain")
    if not known:
        return {"erro": "nenhum subdominio conhecido ainda; rode find_subdomains antes"}
    res = ctx.settings.resolvers
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.write("\n".join(known))
        subs_file = f.name
    try:
        args = ["-sub", subs_file, "-depth", str(max(1, min(int(depth), 2))),
                "-numbers", "5", "-mindup", "-adv", "-md", "-silent"]
        if ctx.settings.wordlist_perms:
            args += ["-perm", ctx.settings.wordlist_perms]
        gen = run("gotator", args, timeout=600)
        candidates = sorted(ctx.scope.filter({c.strip().lower() for c in gen.split() if "." in c}))
        if not candidates:
            return {"info": "nenhuma permutacao no escopo"}
        pr_args = ["resolve", "--quiet"] + (["-r", res] if res else [])
        resolved = sorted(ctx.scope.filter(
            {s.strip().lower() for s in run("puredns", pr_args, stdin="\n".join(candidates),
                                            timeout=900).split()}))
    finally:
        os.unlink(subs_file)
    new = ctx.db.add("subdomain", [(s, {"source": "permutation", "resolves": True}) for s in resolved],
                     "permutations")
    return {"candidatos_gerados": len(candidates), "resolveram": len(resolved), "novos": len(new),
            **sample(resolved)}


@tool("historical_urls",
      "Coleta URLs historicas do dominio (gau: Wayback Machine, Common Crawl, OTX, URLScan). "
      "Otimo para achar endpoints antigos, parametros e arquivos esquecidos.",
      {"domain": {"type": "string"}}, ["domain"])
def historical_urls(ctx, domain: str):
    domain = host_of(domain)
    if not ctx.scope.domain_in_scope(domain):
        return {"erro": f"{domain} fora do escopo"}
    out = run("gau", ["--subs", domain], timeout=1500)
    urls = sorted({u for u in out.split() if ctx.scope.is_allowed(u)})

    def path(u):
        return urllib.parse.urlsplit(u).path.lower()

    js = [u for u in urls if path(u).endswith(".js")]
    params = [u for u in urls if "?" in u and "=" in u]
    interesting = [u for u in urls if path(u).endswith(INTERESTING_EXT)]
    param_names = sorted({k for u in params
                          for k in urllib.parse.parse_qs(urllib.parse.urlsplit(u).query)})

    ctx.db.add("url", [(u, {"source": "gau"}) for u in urls], "gau")
    ctx.db.add("js", [(u, {"source": "gau"}) for u in js], "gau")
    # hosts que aparecem no historico podem ser subdominios novos
    new_hosts = ctx.db.add("subdomain", [(h, {}) for h in {host_of(u) for u in urls}], "gau")
    return {"urls": len(urls), "arquivos_js": len(js), "urls_com_parametros": len(params),
            "subdominios_novos_via_historico": new_hosts[:20],
            "nomes_de_parametros": param_names[:60],
            "arquivos_interessantes": interesting[:30]}
