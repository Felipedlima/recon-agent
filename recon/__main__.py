"""CLI: python -m recon --scope scope.yaml --target exemplo.com"""

import argparse
import os
import sys

from . import __version__
from .context import Approver, Context
from .db import AssetDB
from .runner import BINARIES, audit, available, check_httpx
from .scope import ScopeGuard
from .settings import Settings


def preflight() -> None:
    print("Ferramentas:")
    for name, binary in BINARIES.items():
        mark = "ok" if available(name) else "FALTANDO (as funcoes que usam ela vao falhar)"
        print(f"  {name:<10} {binary:<12} {mark}")
    if warn := check_httpx():
        print(f"\n[!] {warn}")
    if not os.getenv("ANTHROPIC_API_KEY"):
        sys.exit("\n[x] Defina a variavel ANTHROPIC_API_KEY.")


def main() -> None:
    p = argparse.ArgumentParser(prog="recon", description=f"recon-agent {__version__}")
    p.add_argument("--scope", required=True, help="arquivo scope.yaml do programa")
    p.add_argument("--target", required=True, help="dominio alvo (precisa estar no escopo)")
    p.add_argument("--db", default="recon.db", help="banco SQLite (padrao: recon.db)")
    p.add_argument("--config", default="config.yaml", help="config.yaml (rate limits, wordlists)")
    p.add_argument("--max-steps", type=int, default=30)
    p.add_argument("--check", action="store_true", help="so verifica ferramentas e escopo")
    p.add_argument("--monitor", action="store_true",
                   help="modo monitoramento: varredura passiva + diff + notificacao (ideal via cron, sem LLM)")
    args = p.parse_args()

    scope = ScopeGuard(args.scope)
    if not scope.domain_in_scope(args.target):
        sys.exit(f"[x] {args.target} NAO esta no escopo de '{scope.program}'. Abortando.")

    print(f"recon-agent {__version__} | programa: {scope.program} | alvo: {args.target}")
    print(f"scan ativo permitido: {'sim' if scope.allow_active else 'nao'}\n")
    preflight()
    if args.check:
        return

    # modo monitoramento: passivo, deterministico, sem a API do Claude (barato e agendavel)
    if args.monitor:
        from .monitor import monitor_once
        ctx = Context(scope=scope, db=AssetDB(args.db, scope.program), approver=Approver(),
                      settings=Settings.load(args.config))
        result = monitor_once(ctx, args.target)
        print(f"\n[monitor] {result}")
        return

    from .agent import MODEL, run_agent  # importa so aqui para --check rodar sem a lib
    from .report import build_report

    ctx = Context(scope=scope, db=AssetDB(args.db, scope.program), approver=Approver(),
                  settings=Settings.load(args.config))
    audit(f"START program={scope.program} target={args.target} model={MODEL}")
    try:
        narrative = run_agent(ctx, args.target, max_steps=args.max_steps)
    except KeyboardInterrupt:
        narrative = "_Execucao interrompida pelo operador. Dados parciais salvos no banco._"
    out = build_report(ctx, args.target, narrative, MODEL)
    audit(f"END report={out}")
    print(f"\n[+] Relatorio: {out}\n[+] Banco de ativos: {args.db}\n[+] Auditoria: audit.log")


if __name__ == "__main__":
    main()
