"""Execucao de binarios externos com log de auditoria."""

import json
import os
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

AUDIT_LOG = Path(os.getenv("RECON_AUDIT_LOG", "audit.log"))

# O SDK do Claude instala a lib Python "httpx", que cria um comando "httpx"
# que NAO e o da ProjectDiscovery. Por isso o nome do binario e configuravel.
BINARIES = {
    "subfinder": "subfinder",
    "dnsx": "dnsx",
    "httpx": os.getenv("HTTPX_BIN", "httpx"),
    "naabu": "naabu",
    "katana": "katana",
    "nuclei": "nuclei",
    "asnmap": "asnmap",
    "gau": "gau",
}


def audit(msg: str) -> None:
    with AUDIT_LOG.open("a", encoding="utf-8") as f:
        f.write(f"{datetime.now().isoformat(timespec='seconds')} {msg}\n")


def available(tool: str) -> bool:
    return shutil.which(BINARIES.get(tool, tool)) is not None


def run(tool: str, args: list[str], stdin: str | None = None, timeout: int = 900,
        secrets: tuple[str, ...] = ()) -> str:
    """Executa a ferramenta. Valores em `secrets` sao ocultados no log de auditoria."""
    binary = BINARIES.get(tool, tool)
    if not shutil.which(binary):
        raise RuntimeError(f"binario '{binary}' nao encontrado no PATH")
    cmd = [binary, *args]
    n_in = len(stdin.splitlines()) if stdin else 0
    shown = " ".join(cmd)
    for value in filter(None, secrets):
        shown = shown.replace(value, "[OCULTO]")
    audit(f"RUN {shown}" + (f"  (stdin: {n_in} alvos)" if n_in else ""))
    try:
        proc = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        audit(f"TIMEOUT {binary}")
        raise RuntimeError(f"{binary} excedeu {timeout}s")
    return proc.stdout


def json_lines(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def notify(text: str) -> bool:
    """Envia uma notificacao via 'notify' da ProjectDiscovery (Slack/Discord/Telegram),
    se instalado e configurado em ~/.config/notify/provider-config.yaml. Silencioso se nao."""
    if not shutil.which("notify"):
        return False
    audit("NOTIFY " + text.replace("\n", " ")[:120])
    try:
        subprocess.run(["notify", "-silent", "-bulk"], input=text, text=True,
                       capture_output=True, timeout=60)
        return True
    except Exception:  # noqa: BLE001
        return False


def check_httpx() -> str | None:
    """Avisa se o 'httpx' no PATH nao e o da ProjectDiscovery."""
    if not available("httpx"):
        return None
    try:
        p = subprocess.run([BINARIES["httpx"], "-version"], capture_output=True, text=True, timeout=15)
        if "projectdiscovery" not in (p.stdout + p.stderr).lower():
            return ("o comando 'httpx' no PATH parece ser o da lib Python, nao o da ProjectDiscovery. "
                    "Defina HTTPX_BIN=/caminho/para/httpx-da-projectdiscovery")
    except Exception:
        pass
    return None
