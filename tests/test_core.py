"""Testes offline: escopo, banco e analises (nao tocam em nenhum alvo)."""

import textwrap

import pytest

from recon.context import Approver, Context
from recon.db import AssetDB
from recon.scope import ScopeGuard, host_of
from recon.tools import dispatch


@pytest.fixture
def ctx(tmp_path):
    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text(textwrap.dedent("""
        program: teste
        in_scope: ["exemplo.com", "*.exemplo.com", "203.0.113.0/24"]
        out_of_scope: ["blog.exemplo.com", "*.status.exemplo.com"]
        allow_active_scan: false
    """))
    scope = ScopeGuard(str(scope_file))
    return Context(scope=scope, db=AssetDB(str(tmp_path / "t.db"), "teste"), approver=Approver())


@pytest.mark.parametrize("target,ok", [
    ("exemplo.com", True), ("api.exemplo.com", True), ("https://dev.exemplo.com:8443/x", True),
    ("blog.exemplo.com", False), ("a.status.exemplo.com", False), ("exemplo.com.evil.com", False),
    ("evil.com", False), ("203.0.113.9", True), ("8.8.8.8", False), ("", False),
])
def test_scope(ctx, target, ok):
    assert ctx.scope.is_allowed(target) is ok


def test_host_of():
    assert host_of("https://API.Exemplo.com:8080/a?b=1") == "api.exemplo.com"
    assert host_of("exemplo.com") == "exemplo.com"


def test_db_merge_and_new(ctx):
    assert ctx.db.add("subdomain", [("a.exemplo.com", {"x": 1})], "t") == ["a.exemplo.com"]
    assert ctx.db.add("subdomain", [("a.exemplo.com", {"y": 2})], "t") == []
    assert ctx.db.items("subdomain")[0][1] == {"x": 1, "y": 2}


def test_active_blocked_when_not_allowed(ctx):
    r = dispatch(ctx, "scan_ports", {"hosts": ["api.exemplo.com"]})
    assert "nao permitido" in r["erro"]


def test_out_of_scope_tool_call(ctx):
    r = dispatch(ctx, "find_subdomains", {"domain": "evil.com"})
    assert "fora do escopo" in r["erro"]


def test_takeover_and_prioritize(ctx):
    ctx.db.add("subdomain", [("old.exemplo.com", {"cname": ["x.herokuapp.com"], "a": []})], "t")
    ctx.db.add("web", [
        ("https://admin-staging.exemplo.com", {"status": 403, "title": "Admin", "tech": ["Jenkins"], "cdn": False}),
        ("https://www.exemplo.com", {"status": 200, "title": "Home", "tech": [], "cdn": "cloudflare"}),
    ], "t")
    t = dispatch(ctx, "find_takeover_candidates", {})
    assert t["lista"][0]["service"] == "Heroku" and t["lista"][0]["sem_registro_A"]
    p = dispatch(ctx, "prioritize_assets", {"top": 2})
    assert p["top"][0]["url"].startswith("https://admin-staging")


def test_assess_weaknesses(ctx):
    ctx.db.add("web", [("https://api.exemplo.com/admin", {"status": 403, "title": "x", "tech": ["Jenkins"]})], "t")
    ctx.db.add("url", [("https://exemplo.com/.git/config", {})], "t")
    ctx.db.add("port", [("203.0.113.10:3306", {"host": "203.0.113.10", "port": 3306,
                        "service": "mysql", "sensitive": True})], "t")
    r = dispatch(ctx, "assess_weaknesses", {})
    classes = {w["classe"] for w in r["fraquezas"]}
    assert {"controle-de-acesso", "tecnologia-vulneravel", "exposicao-de-arquivo", "servico-exposto"} <= classes
    # .git exposto e critico, deve vir antes do 403 (media)
    assert r["fraquezas"][0]["severidade"] == "critica"
    # cada fraqueza traz validacao e correcao
    assert all(w["como_validar"] and w["como_corrigir"] for w in r["fraquezas"])


def test_port_service_classification(ctx):
    from recon.tools.active import service_of
    assert service_of(3306) == ("mysql", True)
    assert service_of(443) == ("https", False)


def test_secret_not_leaked_by_query(ctx):
    ctx.db.add("secret_candidate", [("k", {"masked": "AKIA12...(20 chars)", "full": "AKIA1234567890ABCDEF"})], "t")
    r = dispatch(ctx, "query_assets", {"kind": "secret_candidate"})
    assert "full" not in r["resultados"][0]


def test_settings_load(tmp_path):
    from recon.settings import Settings
    f = tmp_path / "config.yaml"
    f.write_text("rate_web: 5\nresearcher: Fulano\nfoo: bar\n")
    s = Settings.load(str(f))
    assert s.rate_web == 5 and s.researcher == "Fulano"
    assert s.extra == {"foo": "bar"}  # chaves desconhecidas nao quebram
    assert Settings.load(None).rate_web == 20  # padrao


def test_html_report_generated_and_escaped(ctx, tmp_path, monkeypatch):
    import recon.report as report
    monkeypatch.chdir(tmp_path)
    ctx.db.add("web", [("https://x.exemplo.com", {"status": 403, "title": "<script>", "tech": ["Jenkins"]})], "t")
    dispatch(ctx, "assess_weaknesses", {})
    md = report.build_report(ctx, "exemplo.com", "## Resumo\nok", "modelo-x")
    html = md.with_suffix(".html").read_text()
    assert "Relatorio de Recon" in html and "ALTA" in html
    assert "<script>" not in html and "&lt;script&gt;" in html  # XSS no proprio relatorio e escapado


def test_more_takeover_fingerprints(ctx):
    ctx.db.add("subdomain", [("f.exemplo.com", {"cname": ["app.firebaseapp.com"], "a": []})], "t")
    r = dispatch(ctx, "find_takeover_candidates", {})
    assert r["lista"][0]["service"] == "Firebase"


def test_cve_scan_blocked_without_active(ctx):
    r = dispatch(ctx, "cve_scan", {"urls": ["https://api.exemplo.com"]})
    assert "nao permitido" in r["erro"]  # exige allow_active_scan


def test_monitor_detects_new_assets(tmp_path, monkeypatch):
    # monitor com fases "mockadas" para rodar offline: so exercita o diff + notify
    import textwrap

    import recon.monitor as mon
    from recon.context import Approver, Context
    from recon.db import AssetDB
    from recon.scope import ScopeGuard
    sf = tmp_path / "s.yaml"
    sf.write_text(textwrap.dedent("""
        program: mon
        in_scope: ["*.exemplo.com", "exemplo.com"]
        allow_active_scan: false
    """))
    db_path = str(tmp_path / "m.db")

    # 1a execucao: semeia um subdominio como se a fase passiva tivesse achado
    ctx1 = Context(scope=ScopeGuard(str(sf)), db=AssetDB(db_path, "mon"), approver=Approver())
    monkeypatch.setattr(mon, "PASSIVE_PHASES", [])  # nao chama ferramentas reais
    ctx1.db.add("subdomain", [("a.exemplo.com", {})], "seed")
    # 2a execucao: aparece um host novo -> deve ser reportado como novidade
    ctx2 = Context(scope=ScopeGuard(str(sf)), db=AssetDB(db_path, "mon"), approver=Approver())
    sent = {}
    monkeypatch.setattr(mon, "notify", lambda text: sent.update(text=text) or True)
    ctx2.db.add("subdomain", [("novo.exemplo.com", {})], "seed")
    res = mon.monitor_once(ctx2, "exemplo.com")
    assert res["novidades"].get("subdomain") == 1
    assert "novo.exemplo.com" in sent.get("text", "")


def test_scan_secrets_no_cache(ctx, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # sem js_cache
    r = dispatch(ctx, "scan_secrets", {})
    assert "nenhum JS em cache" in r["erro"]


def test_audit_hides_token(tmp_path, monkeypatch):
    import sys

    import recon.runner as runner
    log = tmp_path / "audit.log"
    monkeypatch.setattr(runner, "AUDIT_LOG", log)
    runner.run(sys.executable, ["-c", "pass", "token-falso-123"], secrets=("token-falso-123",))
    assert "token-falso-123" not in log.read_text()
    assert "[OCULTO]" in log.read_text()


def test_js_redirect_stays_in_scope(ctx, tmp_path, monkeypatch):
    import urllib.request

    import recon.runner as runner
    from recon.tools.analysis import ScopedRedirect
    monkeypatch.setattr(runner, "AUDIT_LOG", tmp_path / "audit.log")
    h = ScopedRedirect(ctx.scope)
    req = urllib.request.Request("https://exemplo.com/a.js")
    assert h.redirect_request(req, None, 302, "", {}, "https://evil.com/a.js") is None
    assert h.redirect_request(req, None, 302, "", {}, "https://api.exemplo.com/a.js") is not None


def test_tools_do_not_leave_scope(ctx, monkeypatch):
    import recon.tools.active as active
    calls = {}
    monkeypatch.setattr(active, "run", lambda tool, args, **kw: calls.update({tool: args}) or "")
    monkeypatch.setattr(ctx.approver, "ask", lambda *a: True)
    ctx.scope.allow_active = True
    url = "https://api.exemplo.com"
    dispatch(ctx, "probe_web", {"hosts": ["api.exemplo.com"]})
    dispatch(ctx, "crawl", {"urls": [url]})
    dispatch(ctx, "detect_waf", {"urls": [url]})
    assert "-follow-redirects" not in calls["httpx"]
    assert "fqdn" in calls["katana"] and "-dr" in calls["katana"]
    assert "-r" in calls["wafw00f"]
    for name in ("nuclei_scan", "cve_scan"):
        dispatch(ctx, name, {"urls": [url]})
        assert "-dr" in calls.pop("nuclei")


def test_scan_secrets_never_verifies(ctx, tmp_path, monkeypatch):
    import recon.runner as runner
    monkeypatch.chdir(tmp_path)
    (tmp_path / "js_cache").mkdir()
    (tmp_path / "js_cache" / "a.js").write_text("x")
    calls = []
    monkeypatch.setattr(runner, "available", lambda t: True)
    monkeypatch.setattr(runner, "run", lambda tool, args, **kw: calls.append(args) or "")
    monkeypatch.setattr(ctx.approver, "ask", lambda *a: True)
    dispatch(ctx, "scan_secrets", {})
    assert "--no-verification" in calls[0]
