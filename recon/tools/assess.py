"""Classificacao de fraquezas: transforma o que foi coletado em candidatos a report.

IMPORTANTE: este modulo NAO explora nada e NAO faz requisicoes novas. Ele apenas
raciocina sobre os dados ja no banco e descreve, para cada fraqueza candidata:
  - a evidencia
  - como o pesquisador valida MANUALMENTE (passo nao destrutivo)
  - como se corrige
  - uma severidade estimada
Quem confirma e explora e sempre o humano. O agente entrega o mapa, nao a invasao.
"""

import urllib.parse

from .base import tool

SEV_ORDER = {"critica": 0, "alta": 1, "media": 2, "baixa": 3, "info": 4}

# Arquivos/caminhos que, se acessiveis, costumam dar acesso ou vazar dados.
EXPOSED_PATHS = {
    ".git": ("Repositorio .git exposto", "critica",
             "Baixe com git-dumper num ambiente isolado e veja se ha codigo/credenciais no historico.",
             "Bloqueie /.git no servidor web ou remova o diretorio do deploy."),
    ".env": ("Arquivo .env exposto", "critica",
             "Abra a URL e confira se retorna variaveis (DB_PASSWORD, chaves). Nao use as credenciais.",
             "Remova o .env do webroot e rotacione qualquer segredo exposto."),
    ".svn": ("Diretorio .svn exposto", "alta",
             "Verifique se o conteudo do versionamento esta acessivel.",
             "Bloqueie o acesso a /.svn."),
    "backup": ("Possivel backup exposto", "alta",
               "Baixe e confira se e um dump de codigo ou banco.",
               "Remova backups do webroot e restrinja por autenticacao."),
    ".sql": ("Dump SQL exposto", "critica",
             "Confira se o arquivo e um dump real de banco. Nao exfiltre dados.",
             "Remova o arquivo e rotacione credenciais que apareçam nele."),
    "swagger": ("Documentacao de API (Swagger) exposta", "media",
                "Liste os endpoints e teste autorizacao em cada um (IDOR, falta de auth).",
                "Restrinja a doc a ambientes internos ou exija autenticacao."),
    "/.well-known/security.txt": ("security.txt presente", "info",
                                  "Leia o contato para report responsavel.", "-"),
}

JUICY_TECH_NOTE = {
    "jenkins": ("Jenkins exposto", "alta", "Procure /script (Groovy console) e build logs. Teste se exige login.",
                "Exija autenticacao e nao exponha o Jenkins na internet."),
    "gitlab": ("GitLab exposto", "media", "Veja projetos publicos e registros abertos.",
               "Restrinja projetos e desative registro aberto."),
    "grafana": ("Grafana exposto", "media", "Teste credenciais padrao conhecidas e CVEs de path traversal da versao.",
                "Atualize e troque credenciais padrao."),
    "phpmyadmin": ("phpMyAdmin exposto", "alta", "Teste se abre sem auth; confira a versao para CVEs.",
                   "Restrinja por IP e exija autenticacao forte."),
    "wordpress": ("WordPress", "media", "Enumere plugins/temas e versoes com CVE (xmlrpc, /wp-json/users).",
                  "Atualize core/plugins e limite enumeracao de usuarios."),
    "elasticsearch": ("Elasticsearch", "critica", "Teste se /_cat/indices abre sem auth (vazamento de dados).",
                      "Ative seguranca do Elastic e nao exponha a porta 9200."),
}


def _add(items, kind, title, sev, where, evidence, validate, fix):
    items.append((f"{kind}|{where}", {
        "classe": kind, "titulo": title, "severidade": sev, "onde": where,
        "evidencia": evidence, "como_validar": validate, "como_corrigir": fix}))


@tool("assess_weaknesses",
      "Revisa TUDO que ja foi coletado (web, portas, endpoints, segredos, takeover, achados) e "
      "monta a lista de fraquezas candidatas a report, cada uma com evidencia, como validar "
      "manualmente e como corrigir. Nao faz requisicoes novas nem explora nada. "
      "Rode perto do fim, depois da coleta.")
def assess_weaknesses(ctx):
    items: list = []

    # 1. Web com 401/403: candidato a bypass de autenticacao/autorizacao
    for url, m in ctx.db.items("web"):
        status = m.get("status") or 0
        if status in (401, 403):
            _add(items, "controle-de-acesso", f"Recurso protegido ({status})", "media", url,
                 f"Status {status} com titulo '{m.get('title')}'",
                 "Teste bypass nao destrutivo: metodos HTTP alternativos, headers (X-Forwarded-For, "
                 "X-Original-URL), variacoes de caminho e case. So documente; nao force credenciais.",
                 "Garanta verificacao de autorizacao no servidor para todo metodo e caminho.")

    # 2. Tecnologias com historico de problema
    for url, m in ctx.db.items("web"):
        for t in m.get("tech") or []:
            note = JUICY_TECH_NOTE.get(t.lower().split()[0])
            if note:
                title, sev, val, fix = note
                _add(items, "tecnologia-vulneravel", title, sev, url,
                     f"httpx detectou {t}", val, fix)

    # 3. URLs/endpoints sensiveis ja vistos no historico ou no crawl
    for kind in ("url", "endpoint"):
        for value, _ in ctx.db.items(kind):
            path = urllib.parse.urlsplit(value).path.lower() if "://" in value else value.lower()
            for needle, (title, sev, val, fix) in EXPOSED_PATHS.items():
                if needle in path:
                    _add(items, "exposicao-de-arquivo", title, sev, value,
                         f"Caminho encontrado: {value}", val, fix)

    # 4. Portas sensiveis expostas: caminho direto para acesso/vazamento
    for value, m in ctx.db.items("port"):
        if m.get("sensitive"):
            ver = f" (versao: {m['version']})" if m.get("version") else ""
            _add(items, "servico-exposto", f"Servico sensivel exposto: {m.get('service')}", "alta", value,
                 f"Porta {m.get('port')} / {m.get('service')} aberta{ver}",
                 "Confirme que o servico responde e se exige autenticacao. Para bancos, teste SOMENTE "
                 "se conecta; nao leia dados. Cheque a versao contra CVEs conhecidos.",
                 "Tire o servico da internet (firewall/VPN) e exija autenticacao forte.")

    # 5. Segredos candidatos em JS
    for _, m in ctx.db.items("secret_candidate"):
        _add(items, "credencial-exposta", f"Possivel {m.get('type')} em JS", "alta", m.get("file"),
             f"Padrao {m.get('type')} ({m.get('masked')})",
             "Confirme se a chave e valida SEM acessar dados de terceiros (ex: endpoint de status da "
             "propria chave). Muitas sao publicas/de teste.",
             "Remova segredos do front-end e rotacione a chave.")

    # 6. Takeover
    for host, m in ctx.db.items("takeover_candidate"):
        sev = "alta" if m.get("sem_registro_A") else "media"
        _add(items, "subdomain-takeover", f"Candidato a takeover ({m.get('service')})", sev, host,
             f"CNAME -> {m.get('cname')}, sem registro A: {m.get('sem_registro_A')}",
             "Siga o guia can-i-take-over-xyz para o servico; reivindique o recurso so para PoC e remova depois.",
             "Remova o registro DNS orfao ou recupere o recurso no provedor.")

    # 7. Achados do nuclei ja coletados
    for _, m in ctx.db.items("finding"):
        _add(items, "scanner", m.get("name") or m.get("template"), m.get("severity") or "info",
             m.get("matched"), f"nuclei: {m.get('template')}",
             "Reproduza manualmente; scanners geram falso positivo.",
             "Depende do template; trate conforme a classe do achado.")

    ctx.db.add("weakness", items, "assess")
    weaknesses = [m for _, m in items]
    weaknesses.sort(key=lambda w: SEV_ORDER.get(w["severidade"], 9))
    by_sev: dict[str, int] = {}
    for w in weaknesses:
        by_sev[w["severidade"]] = by_sev.get(w["severidade"], 0) + 1
    return {"total": len(weaknesses), "por_severidade": by_sev,
            "fraquezas": weaknesses[:40],
            "nota": "Candidatos, nao vulnerabilidades confirmadas. Valide manualmente antes de reportar. "
                    "O agente nao explora nem acessa; esse passo e seu."}
