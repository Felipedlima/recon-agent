"""Contexto compartilhado pelas ferramentas + aprovacao humana."""

from dataclasses import dataclass, field

from .db import AssetDB
from .runner import audit
from .scope import ScopeGuard
from .settings import Settings


@dataclass
class Approver:
    """Pergunta ao operador antes de acoes que tocam no alvo."""
    always: set = field(default_factory=set)

    def ask(self, tool: str, description: str) -> bool:
        if tool in self.always:
            return True
        print(f"\n[!] Acao que toca no alvo: {tool}\n    {description}")
        ans = input("    [s]im / [n]ao / [a] aprovar sempre esta ferramenta: ").strip().lower()
        if ans == "a":
            self.always.add(tool)
        ok = ans in ("s", "a")
        audit(f"APPROVAL {tool} {'OK' if ok else 'NEGADO'}: {description}")
        return ok


@dataclass
class Context:
    scope: ScopeGuard
    db: AssetDB
    approver: Approver
    settings: Settings = field(default_factory=Settings)

    def gate(self, tool: str, level: str, description: str) -> str | None:
        """level: passive | light | active. Retorna mensagem de erro ou None."""
        if level == "active" and not self.scope.allow_active:
            return "scan ativo nao permitido por este programa (allow_active_scan: false)"
        if level in ("light", "active") and not self.approver.ask(tool, description):
            return "negado pelo operador"
        return None
