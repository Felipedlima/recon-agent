"""Monta o relatorio final: dados objetivos do banco + analise do agente."""

from datetime import datetime
from pathlib import Path

from .context import Context


def build_report(ctx: Context, target: str, narrative: str, model: str) -> Path:
    db = ctx.db
    counts = db.counts()
    new = db.new_this_run() if db.had_previous_run else {}

    lines = [
        f"# Recon: {target}",
        "",
        f"- **Programa:** {ctx.scope.program}",
        f"- **Data:** {datetime.now():%d/%m/%Y %H:%M}",
        f"- **Modelo:** {model}",
        f"- **Scan ativo permitido:** {'sim' if ctx.scope.allow_active else 'nao'}",
        "",
        "## Numeros",
        "",
        "| Tipo | Total | Novos nesta execucao |",
        "|---|---|---|",
    ]
    for kind, total in sorted(counts.items()):
        lines.append(f"| {kind} | {total} | {len(new.get(kind, [])) if db.had_previous_run else '-'} |")

    takeovers = db.items("takeover_candidate")
    if takeovers:
        lines += ["", "## Candidatos a takeover (verificar manualmente)", "",
                  "| Host | CNAME | Servico | Sem registro A |", "|---|---|---|---|"]
        lines += [f"| {h} | {m.get('cname')} | {m.get('service')} | {'sim' if m.get('sem_registro_A') else 'nao'} |"
                  for h, m in takeovers]

    secrets = db.items("secret_candidate")
    if secrets:
        lines += ["", "## Possiveis segredos em JavaScript (mascarados)", "",
                  "| Tipo | Valor | Arquivo |", "|---|---|---|"]
        lines += [f"| {m.get('type')} | `{m.get('masked')}` | {m.get('file')} |" for _, m in secrets]

    weaknesses = db.items("weakness")
    if weaknesses:
        sev_order = {"critica": 0, "alta": 1, "media": 2, "baixa": 3, "info": 4}
        ws = sorted((m for _, m in weaknesses), key=lambda w: sev_order.get(w.get("severidade"), 9))
        lines += ["", "## Fraquezas candidatas (validar manualmente antes de reportar)", ""]
        for w in ws:
            lines += [
                f"### [{str(w.get('severidade')).upper()}] {w.get('titulo')}",
                f"- **Classe:** {w.get('classe')}",
                f"- **Onde:** `{w.get('onde')}`",
                f"- **Evidencia:** {w.get('evidencia')}",
                f"- **Como validar (manual):** {w.get('como_validar')}",
                f"- **Como corrigir:** {w.get('como_corrigir')}",
                "",
            ]

    findings = db.items("finding")
    if findings:
        lines += ["", "## Achados do nuclei (validar antes de reportar)", "",
                  "| Severidade | Nome | Onde |", "|---|---|---|"]
        lines += [f"| {m.get('severity')} | {m.get('name')} | {m.get('matched')} |" for _, m in findings]

    lines += ["", "---", "", "# Analise do agente", "", narrative.strip(), ""]

    md = "\n".join(lines)
    stamp = f"{datetime.now():%Y%m%d_%H%M}"
    out = Path("reports") / f"{target}_{stamp}.md"
    out.parent.mkdir(exist_ok=True)
    out.write_text(md, encoding="utf-8")
    _write_html(out.with_suffix(".html"), target, ctx, md)
    return out


SEV_COLOR = {"critica": "#b00020", "alta": "#d9480f", "media": "#e8a200",
             "baixa": "#2b8a3e", "info": "#495057"}


def _write_html(path: Path, target: str, ctx: Context, markdown_body: str) -> None:
    """HTML simples e autossuficiente (sem libs externas) para abrir no navegador."""
    db = ctx.db
    counts = db.counts()
    cards = "".join(
        f'<div class="card"><div class="n">{v}</div><div class="k">{k}</div></div>'
        for k, v in sorted(counts.items()))

    rows = ""
    sev_order = {"critica": 0, "alta": 1, "media": 2, "baixa": 3, "info": 4}
    for _, m in sorted(db.items("weakness"), key=lambda kv: sev_order.get(kv[1].get("severidade"), 9)):
        sev = str(m.get("severidade", "info"))
        rows += (
            f'<tr><td><span class="sev" style="background:{SEV_COLOR.get(sev, "#495057")}">'
            f'{sev.upper()}</span></td><td>{_esc(m.get("titulo"))}</td>'
            f'<td><code>{_esc(m.get("onde"))}</code></td>'
            f'<td>{_esc(m.get("como_validar"))}</td>'
            f'<td>{_esc(m.get("como_corrigir"))}</td></tr>')
    table = (f'<table><thead><tr><th>Sev</th><th>Fraqueza</th><th>Onde</th>'
             f'<th>Como validar</th><th>Como corrigir</th></tr></thead><tbody>{rows}</tbody></table>'
             if rows else "<p>Nenhuma fraqueza candidata registrada.</p>")

    html = f"""<!DOCTYPE html>
<html lang="pt-br"><head><meta charset="utf-8"><title>Recon - {_esc(target)}</title>
<style>
 body{{font:15px/1.6 system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1a1a1a}}
 h1{{margin-bottom:.2rem}} .meta{{color:#666;margin-bottom:1.5rem}}
 .cards{{display:flex;flex-wrap:wrap;gap:.6rem;margin:1rem 0}}
 .card{{background:#f1f3f5;border-radius:10px;padding:.8rem 1.1rem;text-align:center;min-width:90px}}
 .card .n{{font-size:1.6rem;font-weight:700}} .card .k{{font-size:.8rem;color:#666}}
 table{{border-collapse:collapse;width:100%;margin:1rem 0;font-size:13.5px}}
 th,td{{border:1px solid #dee2e6;padding:.5rem;text-align:left;vertical-align:top}}
 th{{background:#f8f9fa}} code{{background:#f1f3f5;padding:.1rem .3rem;border-radius:4px;word-break:break-all}}
 .sev{{color:#fff;padding:.1rem .5rem;border-radius:4px;font-size:.75rem;font-weight:700;white-space:nowrap}}
 .disc{{background:#fff3bf;border-left:4px solid #e8a200;padding:.8rem 1rem;border-radius:4px;margin:1rem 0}}
</style></head><body>
<h1>Relatorio de Recon</h1>
<div class="meta">{_esc(target)} &middot; programa <b>{_esc(ctx.scope.program)}</b> &middot;
 {datetime.now():%d/%m/%Y %H:%M}{' &middot; ' + _esc(ctx.settings.researcher) if ctx.settings.researcher else ''}</div>
<div class="disc"><b>Aviso:</b> fraquezas candidatas, nao confirmadas. Valide manualmente dentro do escopo
 autorizado antes de reportar. Este relatorio nao contem exploracao.</div>
<h2>Ativos</h2><div class="cards">{cards}</div>
<h2>Fraquezas candidatas</h2>{table}
<h2>Analise completa</h2><pre style="white-space:pre-wrap;background:#f8f9fa;padding:1rem;border-radius:8px">{_esc(markdown_body)}</pre>
</body></html>"""
    path.write_text(html, encoding="utf-8")


def _esc(v) -> str:
    s = "" if v is None else str(v)
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))
