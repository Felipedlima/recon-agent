"""Scope guard: decide o que pode ser tocado. Fora do escopo sempre vence."""

import fnmatch
import ipaddress
import urllib.parse
from pathlib import Path

import yaml


def host_of(value: str) -> str:
    """Extrai o host de uma URL ou devolve o proprio valor normalizado."""
    value = value.strip()
    if "://" not in value:
        value = "//" + value
    return (urllib.parse.urlsplit(value).hostname or "").lower().rstrip(".")


class ScopeGuard:
    def __init__(self, path: str):
        data = yaml.safe_load(Path(path).read_text()) or {}
        self.program = data.get("program", "sem-nome")
        self.in_scope = [str(r).lower().strip() for r in data.get("in_scope", [])]
        self.out_of_scope = [str(r).lower().strip() for r in data.get("out_of_scope", [])]
        self.allow_active = bool(data.get("allow_active_scan", False))
        self.notes = data.get("notes", "")
        if not self.in_scope:
            raise ValueError("scope.yaml sem nenhum item em in_scope")

    @staticmethod
    def _matches(target: str, rule: str) -> bool:
        try:
            ip = ipaddress.ip_address(target)
        except ValueError:
            ip = None
        if ip is not None:
            try:
                return ip in ipaddress.ip_network(rule, strict=False)
            except ValueError:
                return False
        # "*.ex.com" casa qualquer subdominio; "ex.com" casa so o dominio exato
        return fnmatch.fnmatch(target, rule)

    def is_allowed(self, target: str) -> bool:
        target = host_of(target)
        if not target:
            return False
        if any(self._matches(target, r) for r in self.out_of_scope):
            return False
        return any(self._matches(target, r) for r in self.in_scope)

    def domain_in_scope(self, domain: str) -> bool:
        """True se o dominio ou seus subdominios estao no escopo."""
        return self.is_allowed(domain) or self.is_allowed("x." + domain)

    def filter(self, targets) -> list[str]:
        return [t for t in targets if self.is_allowed(t)]
