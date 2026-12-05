"""Configuracao ajustavel (config.yaml). Rate limits, wordlists e resolvers."""

from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class Settings:
    # rate limits (requisicoes por segundo)
    rate_web: int = 20
    rate_crawl: int = 10
    rate_ports: int = 100
    rate_nuclei: int = 10
    # recursos externos (caminhos no disco; vazios = funcao avisa e pula)
    resolvers: str = ""              # arquivo de resolvers DNS confiaveis
    wordlist_subs: str = ""          # wordlist para brute force de subdominio
    wordlist_perms: str = ""         # wordlist de permutacoes (gotator)
    # limites de seguranca
    max_hosts_active: int = 50       # teto de hosts por acao ativa
    screenshot_threads: int = 5
    # metadados do operador (vao no relatorio)
    researcher: str = ""
    extra: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | None) -> "Settings":
        if not path or not Path(path).exists():
            return cls()
        data = yaml.safe_load(Path(path).read_text()) or {}
        known = {f for f in cls.__dataclass_fields__ if f != "extra"}
        kwargs = {k: v for k, v in data.items() if k in known}
        kwargs["extra"] = {k: v for k, v in data.items() if k not in known}
        return cls(**kwargs)
