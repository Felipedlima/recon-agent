"""Registro de ferramentas que o LLM pode chamar."""

from collections import Counter
from dataclasses import dataclass
from typing import Callable


@dataclass
class Tool:
    name: str
    description: str
    schema: dict
    fn: Callable
    level: str  # passive | light | active


REGISTRY: dict[str, Tool] = {}

LEVEL_LABEL = {
    "passive": "[PASSIVO - nao toca no alvo]",
    "light": "[ATIVO LEVE - pede aprovacao]",
    "active": "[ATIVO - exige allow_active_scan + aprovacao]",
}


def tool(name: str, description: str, properties: dict | None = None,
         required: list[str] | None = None, level: str = "passive"):
    def deco(fn):
        REGISTRY[name] = Tool(
            name=name, description=description, fn=fn, level=level,
            schema={"type": "object", "properties": properties or {}, "required": required or []})
        return fn
    return deco


def schemas() -> list[dict]:
    return [{"name": t.name,
             "description": f"{LEVEL_LABEL[t.level]} {t.description}",
             "input_schema": t.schema} for t in REGISTRY.values()]


def dispatch(ctx, name: str, args: dict) -> dict:
    t = REGISTRY.get(name)
    if t is None:
        return {"erro": f"ferramenta desconhecida: {name}"}
    try:
        return t.fn(ctx, **(args or {}))
    except TypeError as e:
        return {"erro": f"argumentos invalidos: {e}"}
    except Exception as e:  # noqa: BLE001 - o agente precisa ver o erro e seguir
        return {"erro": f"{type(e).__name__}: {e}"}


def sample(values: list, n: int = 25) -> dict:
    values = list(values)
    return {"total": len(values), "amostra": values[:n]}


def top(counter_items, n: int = 10) -> list:
    return Counter(counter_items).most_common(n)
