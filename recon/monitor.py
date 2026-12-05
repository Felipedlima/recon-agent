"""Monitoramento continuo (recon over time).

Roda uma varredura PASSIVA deterministica (sem LLM, barata e agendavel por cron), compara
com as execucoes anteriores e notifica so o que e NOVO. Nova superficie num alvo ativo e
onde mais aparecem bugs. Nao faz nada ativo: proprio para rodar 24/7 sem supervisao.
"""

from datetime import datetime

from .context import Context
from .runner import audit, notify
from .tools import dispatch

# Fases passivas, em ordem. So entram ferramentas que NAO tocam no alvo.
PASSIVE_PHASES = [
    ("find_subdomains", lambda t: {"domain": t}),
    ("amass_enum", lambda t: {"domain": t}),
    ("github_recon", lambda t: {"domain": t}),
    ("historical_urls", lambda t: {"domain": t}),
    ("resolve_hosts", lambda t: {}),
    ("find_takeover_candidates", lambda t: {}),
]


def monitor_once(ctx: Context, target: str, do_notify: bool = True) -> dict:
    audit(f"MONITOR start target={target}")
    for name, build_args in PASSIVE_PHASES:
        try:
            dispatch(ctx, name, build_args(target))
        except Exception as e:  # noqa: BLE001
            audit(f"MONITOR {name} erro: {e}")

    new = ctx.db.new_this_run() if ctx.db.had_previous_run else {}
    interesting = {k: v for k, v in new.items()
                   if k in ("subdomain", "takeover_candidate", "ip") and v}

    if interesting and do_notify:
        lines = [f"[recon-agent] {ctx.scope.program} / {target} — novidades "
                 f"em {datetime.now():%d/%m %H:%M}"]
        for kind, vals in interesting.items():
            lines.append(f"  {kind}: {len(vals)} novo(s) — ex: {', '.join(vals[:5])}")
        notify("\n".join(lines))

    return {"primeira_execucao": not ctx.db.had_previous_run,
            "novidades": {k: len(v) for k, v in interesting.items()},
            "detalhe": {k: v[:20] for k, v in interesting.items()}}
