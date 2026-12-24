"""Analise: correlaciona o que ja foi coletado e aponta onde olhar primeiro."""

import re
import time
import urllib.request

from ..runner import audit
from ..scope import host_of
from .base import sample, tool

# Servicos onde um CNAME "orfao" costuma permitir subdomain takeover.
# Referencias: github.com/EdOverflow/can-i-take-over-xyz e os fingerprints do subzy.
TAKEOVER_SUFFIXES = {
    "github.io": "GitHub Pages", "herokuapp.com": "Heroku", "herokudns.com": "Heroku",
    "s3.amazonaws.com": "AWS S3", "s3-website": "AWS S3", "s3.": "AWS S3",
    "cloudfront.net": "CloudFront", "elasticbeanstalk.com": "AWS Elastic Beanstalk",
    "azurewebsites.net": "Azure App Service", "cloudapp.net": "Azure",
    "cloudapp.azure.com": "Azure", "trafficmanager.net": "Azure Traffic Manager",
    "blob.core.windows.net": "Azure Blob", "azureedge.net": "Azure CDN",
    "azure-api.net": "Azure API", "azurecontainer.io": "Azure Container",
    "netlify.app": "Netlify", "netlify.com": "Netlify", "vercel.app": "Vercel",
    "vercel-dns.com": "Vercel", "surge.sh": "Surge", "bitbucket.io": "Bitbucket",
    "ghost.io": "Ghost", "readme.io": "ReadMe", "readthedocs.io": "Read the Docs",
    "zendesk.com": "Zendesk", "helpscoutdocs.com": "HelpScout", "helpjuice.com": "Helpjuice",
    "unbouncepages.com": "Unbounce", "myshopify.com": "Shopify", "wordpress.com": "WordPress.com",
    "pantheonsite.io": "Pantheon", "fly.dev": "Fly.io", "statuspage.io": "Statuspage",
    "fastly.net": "Fastly", "wpengine.com": "WP Engine", "ngrok.io": "Ngrok",
    "firebaseapp.com": "Firebase", "web.app": "Firebase", "cargocollective.com": "Cargo",
    "wufoo.com": "Wufoo", "tilda.ws": "Tilda", "teamwork.com": "Teamwork",
    "launchrock.com": "LaunchRock", "bcvp0rtal.com": "Brightcove", "gitbook.io": "GitBook",
    "intercom.help": "Intercom", "uservoice.com": "UserVoice", "freshdesk.com": "Freshdesk",
    "desk.com": "Desk", "aftership.com": "AfterShip", "hatenablog.com": "Hatena",
    "canny.io": "Canny", "frontify.com": "Frontify", "pingdom.com": "Pingdom",
}

KEYWORDS = {
    "admin": 5, "internal": 5, "intranet": 5, "jenkins": 5, "kibana": 5, "phpmyadmin": 5,
    "staging": 4, "stage": 4, "dev": 4, "debug": 4, "backup": 4, "grafana": 4, "gitlab": 4,
    "swagger": 4, "elastic": 4, "sonar": 4, "test": 3, "qa": 3, "uat": 3, "graphql": 3,
    "legacy": 3, "old": 3, "upload": 3, "vpn": 3, "jira": 3, "confluence": 3, "api": 2,
    "beta": 2, "sso": 2, "login": 2, "portal": 2, "auth": 2, "console": 3, "dashboard": 3,
}
JUICY_TECH = ("jenkins", "tomcat", "wordpress", "drupal", "joomla", "phpmyadmin", "grafana",
              "kibana", "spring", "laravel", "struts", "weblogic", "jboss", "confluence",
              "jira", "gitlab", "sonarqube", "elasticsearch", "graphql", "swagger")

ENDPOINT_RE = re.compile(r"""["'`](/(?:api|v\d+|graphql|rest|internal|admin|auth|oauth|private|debug)"""
                         r"""[A-Za-z0-9_\-/.{}:]*)["'`]""")
URL_RE = re.compile(r"""https?://[A-Za-z0-9.\-]+\.[a-z]{2,}[^\s"'`<>)\\]*""")
SECRET_PATTERNS = {
    "AWS Access Key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "Google API Key": re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    "GitHub Token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "Slack Token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "Stripe Live Key": re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}\b"),
    "Private Key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "JWT": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    "Generic secret": re.compile(r"""(?i)(?:api[_-]?key|secret|token|passwd|password)["']?\s*[:=]\s*["']([A-Za-z0-9_\-]{16,})["']"""),
}


class ScopedRedirect(urllib.request.HTTPRedirectHandler):
    """Recusa redirecionamentos que levariam para fora do escopo."""

    def __init__(self, scope):
        self.scope = scope

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not self.scope.is_allowed(newurl):
            audit(f"REDIRECT BLOQUEADO (fora do escopo) {newurl}")
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def mask(secret: str) -> str:
    return f"{secret[:6]}...({len(secret)} chars)"


@tool("find_takeover_candidates",
      "Procura subdominios com CNAME apontando para servicos sujeitos a subdomain takeover. "
      "Rode depois de resolve_hosts.")
def find_takeover_candidates(ctx):
    cands = []
    for host, meta in ctx.db.items("subdomain"):
        for cname in meta.get("cname") or []:
            for suffix, service in TAKEOVER_SUFFIXES.items():
                if suffix in cname.lower():
                    strong = not meta.get("a")
                    cands.append((host, {"cname": cname, "service": service,
                                         "sem_registro_A": strong}))
    ctx.db.add("takeover_candidate", cands, "analysis")
    cands.sort(key=lambda c: not c[1]["sem_registro_A"])
    return {"candidatos": len(cands),
            "lista": [{"host": h, **m} for h, m in cands[:30]],
            "proximo_passo": "Verifique cada um manualmente (can-i-take-over-xyz) ou com nuclei tag 'takeover'. "
                             "Candidatos sem registro A sao os mais promissores."}


@tool("analyze_js",
      "Baixa os arquivos JavaScript ja coletados (1 requisicao a cada 0,3s) e extrai endpoints "
      "de API, hosts novos e possiveis segredos expostos (mostrados mascarados).",
      {"limit": {"type": "integer", "description": "maximo de arquivos JS (padrao 40)"}},
      level="light")
def analyze_js(ctx, limit: int = 40):
    js_files = ctx.scope.filter(ctx.db.values("js"))[: max(1, min(int(limit), 200))]
    if not js_files:
        return {"erro": "nenhum JS coletado ainda. Rode crawl ou historical_urls antes."}
    if err := ctx.gate("analyze_js", "light", f"baixar {len(js_files)} arquivos JS"):
        return {"erro": err}

    import hashlib
    import os
    cache = "js_cache"
    os.makedirs(cache, exist_ok=True)
    opener = urllib.request.build_opener(ScopedRedirect(ctx.scope))
    endpoints, hosts, secrets, errors = {}, set(), [], 0
    for url in js_files:
        try:
            audit(f"HTTP GET {url}")
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 recon-agent"})
            with opener.open(req, timeout=15) as r:
                body = r.read(3_000_000).decode("utf-8", "ignore")
        except Exception:  # noqa: BLE001
            errors += 1
            continue
        finally:
            time.sleep(0.3)

        # guarda uma copia em disco para o scan_secrets (trufflehog) rodar depois
        fname = f"{hashlib.sha1(url.encode()).hexdigest()[:16]}.js"
        try:
            with open(os.path.join(cache, fname), "w", encoding="utf-8") as fh:
                fh.write(f"// origem: {url}\n{body}")
        except OSError:
            pass

        for ep in ENDPOINT_RE.findall(body):
            endpoints.setdefault(ep, url)
        for u in URL_RE.findall(body):
            h = host_of(u)
            if ctx.scope.is_allowed(h):
                hosts.add(h)
        for kind, rx in SECRET_PATTERNS.items():
            for m in rx.finditer(body):
                value = m.group(1) if m.groups() else m.group(0)
                # o valor completo fica so no banco local; o LLM e o relatorio veem mascarado
                secrets.append((f"{kind}|{mask(value)}|{url}",
                                {"type": kind, "masked": mask(value), "file": url, "full": value}))

    ctx.db.add("endpoint", [(e, {"js": src}) for e, src in endpoints.items()], "analyze_js")
    new_hosts = ctx.db.add("subdomain", [(h, {}) for h in hosts], "analyze_js")
    ctx.db.add("secret_candidate", secrets, "analyze_js")
    return {"arquivos_analisados": len(js_files) - errors, "falhas": errors,
            "endpoints": sample(sorted(endpoints), 40),
            "subdominios_novos_no_js": new_hosts[:20],
            "possiveis_segredos": [{"tipo": m["type"], "valor": m["masked"], "arquivo": m["file"]}
                                   for _, m in secrets[:20]],
            "aviso": "Segredos podem ser chaves publicas/de teste. Valide o impacto sem usar a chave para acessar dados."}


@tool("scan_secrets",
      "Roda o trufflehog sobre os arquivos JS ja baixados (pasta js_cache) para achar segredos. "
      "So detecta: nao testa as chaves encontradas. Complementa o analyze_js. Valores aparecem mascarados.",
      level="light")
def scan_secrets(ctx):
    import os

    from ..runner import available, run
    cache = "js_cache"
    if not os.path.isdir(cache) or not os.listdir(cache):
        return {"erro": "nenhum JS em cache. Rode analyze_js antes (ele baixa e guarda os arquivos)."}
    if not available("trufflehog"):
        return {"info": "trufflehog nao instalado; o analyze_js ja faz a deteccao por regex.",
                "arquivos_em_cache": len(os.listdir(cache))}
    if err := ctx.gate("scan_secrets", "light", f"trufflehog em {len(os.listdir(cache))} arquivos JS"):
        return {"erro": err}
    out = run("trufflehog", ["filesystem", cache, "--json", "--no-update", "--no-verification"], timeout=600)
    found = []
    for r in json_lines(out):
        det = r.get("DetectorName", "?")
        raw = r.get("Raw", "") or ""
        src = ((r.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem", {}).get("file", "")
        found.append((f"{det}|{mask(raw)}|{src}",
                      {"type": f"trufflehog:{det}", "masked": mask(raw), "file": src,
                       "full": raw}))
    ctx.db.add("secret_candidate", found, "trufflehog")
    return {"segredos": len(found),
            "lista": [{"detector": m["type"], "valor": m["masked"]}
                      for _, m in found[:30]],
            "aviso": "Candidatos nao verificados: podem ser chaves publicas ou de teste. NAO os use para "
                     "acessar dados; reporte a exposicao. Rotacao da chave e a correcao."}


@tool("prioritize_assets",
      "Pontua os servicos web encontrados (palavras-chave, status, tecnologias, portas, CDN) "
      "e devolve os mais promissores com o motivo.",
      {"top": {"type": "integer", "description": "quantos retornar (padrao 20)"}})
def prioritize_assets(ctx, top: int = 20):
    scored = []
    for url, m in ctx.db.items("web"):
        score, why = 0, []
        text = f"{url} {m.get('title', '')}".lower()
        for kw, pts in KEYWORDS.items():
            if kw in text:
                score += pts
                why.append(kw)
        status = m.get("status") or 0
        if status in (401, 403):
            score += 2
            why.append(f"{status} (testar bypass/autenticacao)")
        elif status >= 500:
            score += 1
            why.append(f"erro {status}")
        for t in m.get("tech") or []:
            if any(j in t.lower() for j in JUICY_TECH):
                score += 3
                why.append(f"tech: {t}")
        if not m.get("cdn"):
            score += 1
            why.append("sem CDN (origem exposta)")
        port = url.split("://", 1)[-1].split("/", 1)[0].rpartition(":")[2]
        if port.isdigit() and port not in ("80", "443"):
            score += 2
            why.append(f"porta {port}")
        scored.append({"url": url, "score": score, "status": status,
                       "title": m.get("title"), "motivos": why})

    scored.sort(key=lambda x: -x["score"])
    return {"total_avaliado": len(scored), "top": scored[: max(1, int(top))]}


@tool("query_assets",
      "Consulta o banco local de ativos. kind: subdomain, ip, cidr, web, port, url, js, endpoint, "
      "secret_candidate, takeover_candidate, finding.",
      {"kind": {"type": "string"},
       "contains": {"type": "string", "description": "filtro por texto (opcional)"},
       "limit": {"type": "integer"}},
      ["kind"])
def query_assets(ctx, kind: str, contains: str | None = None, limit: int = 50):
    rows = ctx.db.items(kind, contains, max(1, min(int(limit), 200)))
    clean = []
    for value, meta in rows:
        meta = {k: v for k, v in meta.items() if k != "full"}  # nunca expor segredo completo
        clean.append({"valor": value, **meta})
    return {"kind": kind, "resultados": clean, "totais_por_tipo": ctx.db.counts()}


@tool("new_assets",
      "Mostra o que apareceu de NOVO nesta execucao em relacao as anteriores. Ativos novos "
      "sao os que mais rendem em bug bounty.")
def new_assets(ctx):
    if not ctx.db.had_previous_run:
        return {"info": "primeira execucao deste programa: tudo e novo."}
    new = ctx.db.new_this_run()
    return {k: sample(v, 30) for k, v in new.items()} or {"info": "nada novo nesta execucao."}
