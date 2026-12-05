"""Loop do agente: o Claude planeja, as ferramentas executam."""

import json
import os

import anthropic

from .context import Context
from .tools import dispatch, schemas

MODEL = os.getenv("RECON_MODEL", "claude-sonnet-5-5")
MAX_RESULT_CHARS = 12_000

SYSTEM_PROMPT = """Voce e um especialista em recon para bug bounty trabalhando para um pesquisador
humano, dentro de um programa AUTORIZADO. As ferramentas ja bloqueiam alvos fora do escopo.

Metodologia (inspirada em reconFTW/Osmedeus/Amass; adapte conforme os resultados):
1. Enumeracao passiva ampla: find_subdomains, amass_enum, github_recon, historical_urls, asn_lookup.
2. Enumeracao por brute force e permutacoes (se houver wordlist): dns_bruteforce, permutations.
3. resolve_hosts e depois find_takeover_candidates.
4. probe_web nos hosts que resolveram; detect_waf e screenshot para triagem.
5. prioritize_assets para decidir onde aprofundar.
6. Nos alvos mais promissores: crawl, analyze_js, scan_secrets, e (se permitido) scan_ports,
   nuclei_scan e cve_scan em POUCOS alvos escolhidos, nunca em tudo.
7. assess_weaknesses para classificar as fraquezas candidatas (com validacao e correcao).
8. new_assets para destacar o que mudou desde a ultima execucao.
Nem toda ferramenta estara disponivel; se uma retornar erro de binario/token/wordlist, siga sem ela.

Regras:
- Seja economico. Cada acao ativa custa tempo do operador e gera trafego no alvo.
- Se o operador negar uma acao, nao insista; siga por outro caminho.
- Voce IDENTIFICA, CLASSIFICA e DOCUMENTA fraquezas, mas NAO as explora: nao usa
  credenciais ou segredos encontrados, nao invade servidor, nao extrai dados, nao
  executa ataque destrutivo. Voce entrega o mapa e as hipoteses; a validacao final e
  a exploracao sao do pesquisador humano. Esse limite e o que mantem o projeto legitimo.
- Explique brevemente seu raciocinio antes de cada chamada de ferramenta.

Ao terminar, escreva o relatorio final em Markdown (portugues), DOCUMENTANDO TUDO que voce
fez e achou, com as secoes:
## Resumo (o que foi feito e os 3-5 achados mais relevantes)
## O que foi executado (lista das ferramentas que voce rodou, em ordem, e o que cada uma retornou)
## Superficie mapeada (subdominios, IPs, servicos web, portas/servicos)
## Alvos mais promissores (tabela: alvo | por que | o que testar manualmente)
## Fraquezas candidatas (por severidade; para cada uma: evidencia, como validar, como corrigir)
## Proximos passos manuais (lista priorizada, com tecnicas especificas por alvo)
"""


def _truncate(obj) -> str:
    text = json.dumps(obj, ensure_ascii=False, default=str)
    if len(text) <= MAX_RESULT_CHARS:
        return text
    return text[:MAX_RESULT_CHARS] + ' ..."[truncado: use query_assets para ver mais]"'


def run_agent(ctx: Context, target: str, max_steps: int = 30, verbose: bool = True) -> str:
    client = anthropic.Anthropic()
    tools = schemas()
    s = ctx.scope
    messages = [{"role": "user", "content": (
        f"Programa: {s.program}\n"
        f"No escopo: {s.in_scope}\nFora do escopo: {s.out_of_scope}\n"
        f"Scan ativo permitido: {s.allow_active}\n"
        f"Notas do programa: {s.notes or '-'}\n"
        f"Ja existe historico de execucoes anteriores: {ctx.db.had_previous_run}\n\n"
        f"Faca o recon de: {target}")}]

    for step in range(1, max_steps + 1):
        resp = client.messages.create(model=MODEL, max_tokens=8000, system=SYSTEM_PROMPT,
                                      tools=tools, messages=messages)
        messages.append({"role": "assistant", "content": resp.content})

        if verbose:
            for b in resp.content:
                if b.type == "text" and b.text.strip() and resp.stop_reason == "tool_use":
                    print(f"\n[agente] {b.text.strip()[:400]}")

        if resp.stop_reason != "tool_use":
            return "".join(b.text for b in resp.content if b.type == "text")

        results = []
        for b in resp.content:
            if b.type != "tool_use":
                continue
            print(f"[{step:02d}] -> {b.name} {json.dumps(b.input, ensure_ascii=False)[:150]}")
            result = dispatch(ctx, b.name, b.input)
            if "erro" in result:
                print(f"      ! {result['erro']}")
            results.append({"type": "tool_result", "tool_use_id": b.id,
                            "content": _truncate(result)})
        messages.append({"role": "user", "content": results})

    # limite de passos: pede o relatorio sem permitir novas ferramentas
    messages.append({"role": "user", "content":
                     "Limite de passos atingido. Escreva agora o relatorio final com o que ja foi coletado."})
    resp = client.messages.create(model=MODEL, max_tokens=8000, system=SYSTEM_PROMPT,
                                  tools=tools, tool_choice={"type": "none"}, messages=messages)
    return "".join(b.text for b in resp.content if b.type == "text")
