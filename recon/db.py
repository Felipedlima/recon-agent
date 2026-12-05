"""Banco SQLite de ativos. Permite comparar execucoes e ver o que e NOVO."""

import json
import sqlite3
from datetime import datetime


def now() -> str:
    # precisao de microssegundos para o diff entre execucoes nao confundir
    # ativos de execucoes feitas no mesmo segundo
    return datetime.now().isoformat()


class AssetDB:
    """Tipos (kind) usados: subdomain, ip, cidr, web, port, url, js, endpoint,
    secret_candidate, takeover_candidate, finding."""

    def __init__(self, path: str, program: str):
        self.conn = sqlite3.connect(path)
        self.program = program
        self.run_started = now()
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS assets (
                program TEXT, kind TEXT, value TEXT, source TEXT, meta TEXT,
                first_seen TEXT, last_seen TEXT,
                PRIMARY KEY (program, kind, value))""")
        self.conn.commit()
        self.had_previous_run = self._count() > 0

    def _count(self) -> int:
        return self.conn.execute(
            "SELECT COUNT(*) FROM assets WHERE program=?", (self.program,)).fetchone()[0]

    def add(self, kind: str, items: list[tuple[str, dict]], source: str) -> list[str]:
        """Insere ou atualiza ativos. Retorna os valores que sao novos."""
        new, ts = [], now()
        for value, meta in items:
            row = self.conn.execute(
                "SELECT meta FROM assets WHERE program=? AND kind=? AND value=?",
                (self.program, kind, value)).fetchone()
            if row is None:
                self.conn.execute(
                    "INSERT INTO assets VALUES (?,?,?,?,?,?,?)",
                    (self.program, kind, value, source, json.dumps(meta or {}), ts, ts))
                new.append(value)
            else:
                merged = {**json.loads(row[0] or "{}"), **(meta or {})}
                self.conn.execute(
                    "UPDATE assets SET meta=?, last_seen=? WHERE program=? AND kind=? AND value=?",
                    (json.dumps(merged), ts, self.program, kind, value))
        self.conn.commit()
        return new

    def items(self, kind: str, contains: str | None = None, limit: int | None = None):
        sql = "SELECT value, meta FROM assets WHERE program=? AND kind=?"
        args: list = [self.program, kind]
        if contains:
            sql += " AND value LIKE ?"
            args.append(f"%{contains}%")
        sql += " ORDER BY value"
        if limit:
            sql += " LIMIT ?"
            args.append(limit)
        return [(v, json.loads(m or "{}")) for v, m in self.conn.execute(sql, args)]

    def values(self, kind: str) -> list[str]:
        return [v for v, _ in self.items(kind)]

    def counts(self) -> dict[str, int]:
        rows = self.conn.execute(
            "SELECT kind, COUNT(*) FROM assets WHERE program=? GROUP BY kind", (self.program,))
        return dict(rows.fetchall())

    def new_this_run(self) -> dict[str, list[str]]:
        rows = self.conn.execute(
            "SELECT kind, value FROM assets WHERE program=? AND first_seen>=? ORDER BY kind, value",
            (self.program, self.run_started))
        out: dict[str, list[str]] = {}
        for kind, value in rows:
            out.setdefault(kind, []).append(value)
        return out
