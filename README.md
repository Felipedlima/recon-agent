# recon-agent

Agente de IA para **recon em programas de bug bounty**. O Claude planeja a investigacao,
ferramentas consagradas (ProjectDiscovery, puredns, gau, gowitness...) fazem a coleta, e o
pesquisador humano aprova cada acao que toca no alvo.

A metodologia segue a de frameworks de referencia como
[reconFTW](https://github.com/six2dez/reconftw) e
[Osmedeus](https://github.com/j3ssie/osmedeus); o diferencial e um LLM decidindo os passos e
um limite rigido: **o agente identifica e documenta, nao explora** (ver [METHODOLOGY.md](METHODOLOGY.md)).

> Use somente em alvos onde voce tem autorizacao (programas de bug bounty, pentests
> contratados, seu proprio lab). O agente foi desenhado para nao sair do escopo.

## Como funciona

```
scope.yaml ──> ScopeGuard ──> Agente (Claude) ──> Ferramentas ──> SQLite ──> Relatorio
                   │                 │                  │
           bloqueia fora do     decide o proximo   pede aprovacao
               escopo            passo e prioriza   para acoes ativas
```

| Fase | Ferramenta do agente | Usa | Nivel |
|---|---|---|---|
| Subdominios (passivo) | `find_subdomains` | subfinder + crt.sh | passivo |
| Superficie (ASM) | `amass_enum` | OWASP Amass (passivo) | passivo |
| Subdominios (GitHub) | `github_recon` | github-subdomains | passivo |
| URLs historicas | `historical_urls` | gau (Wayback, CommonCrawl, OTX) | passivo |
| ASN / faixas de IP | `asn_lookup` | asnmap | passivo (informativo) |
| Brute force DNS | `dns_bruteforce` | puredns + wordlist | passivo |
| Permutacoes | `permutations` | gotator + puredns | passivo |
| DNS | `resolve_hosts` | dnsx (A + CNAME) | passivo |
| Takeover | `find_takeover_candidates` | ~40 fingerprints de CNAME | passivo |
| Servicos web | `probe_web` | httpx | ativo leve |
| WAF | `detect_waf` | wafw00f | ativo leve |
| Screenshots | `screenshot` | gowitness | ativo leve |
| Crawling | `crawl` | katana (inclui rotas em JS) | ativo leve |
| JavaScript | `analyze_js` | regex de endpoints e segredos | ativo leve |
| Segredos | `scan_secrets` | trufflehog nos JS baixados | ativo leve |
| Portas / servicos | `scan_ports` | naabu + nmap (versao) | ativo |
| Exposicoes | `nuclei_scan` | nuclei, so templates seguros | ativo |
| CVEs conhecidos | `cve_scan` | nuclei (cve/vulns), nao destrutivo | ativo |
| Priorizacao | `prioritize_assets` | pontuacao por sinais | analise |
| Fraquezas | `assess_weaknesses` | classifica + valida + corrige | analise |
| Diff | `new_assets` | o que mudou desde a ultima execucao | analise |

### Monitoramento contínuo (recon over time)

Nova superfície num alvo ativo é onde mais aparecem bugs. O modo monitor faz uma varredura
**passiva** (sem LLM, barata) e notifica só o que é novo:

```bash
python -m recon --scope scope.yaml --target exemplo.com --monitor
```

Agende no cron (ex: a cada 12h) e configure o `notify` da ProjectDiscovery
(`~/.config/notify/provider-config.yaml`) para receber no Slack, Discord ou Telegram:

```cron
0 */12 * * * cd /opt/recon-agent && python -m recon --scope scope.yaml --target exemplo.com --monitor
```

## Protecoes

- **Escopo obrigatorio:** todo alvo e checado contra `scope.yaml`; fora do escopo sempre vence.
- **3 niveis de acao:** passivo roda direto; ativo leve pede aprovacao; ativo so roda se o
  programa permitir (`allow_active_scan: true`) e com aprovacao.
- **Rate limit** em todas as ferramentas ativas; nuclei sem templates de DoS/fuzz/intrusivos.
- **Segredos mascarados:** o valor completo fica so no banco local; a IA e o relatorio veem `AKIA12...(20 chars)`.
- **Redirecionamentos:** httpx, katana, nuclei e wafw00f rodam sem segui-los; o download de JS so
  segue os que continuam no escopo.
- **Auditoria:** cada comando e aprovacao vai para `audit.log`.

### Limitacoes conhecidas

- `screenshot` abre um navegador real, que pode seguir redirecionamentos e carregar recursos de terceiros.
- `cve_scan` exclui templates destrutivos, mas alguns templates de CVE enviam payloads de prova.
  Confira as regras do programa antes de aprovar.

## Instalacao

### Docker (recomendado)

```bash
docker build -t recon-agent .
cp scope.example.yaml scope.yaml   # edite com o escopo real
docker run -it --rm -e ANTHROPIC_API_KEY -v "$PWD:/work" recon-agent \
    --scope scope.yaml --target exemplo.com
```

### Local

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
# instale os binarios: subfinder, dnsx, httpx, naabu, katana, nuclei, asnmap, gau
export ANTHROPIC_API_KEY=...
export HTTPX_BIN=/caminho/do/httpx-da-projectdiscovery   # ver nota abaixo
python -m recon --scope scope.yaml --target exemplo.com --check   # so confere tudo
python -m recon --scope scope.yaml --target exemplo.com
```

**Nota sobre o httpx:** o SDK do Claude instala a biblioteca Python `httpx`, que cria um
comando `httpx` diferente do da ProjectDiscovery. O agente avisa se detectar isso.

**Nota sobre o asnmap:** exige uma chave gratuita da ProjectDiscovery Cloud (`asnmap -auth`).

## Saidas

- `reports/<alvo>_<data>.md` e `.html` - relatorio com numeros, fraquezas candidatas (com como validar
  e como corrigir), takeovers, segredos (mascarados) e a analise da IA. O HTML abre no navegador.
- `recon.db` - banco SQLite com todos os ativos; rode de novo depois e veja so o que e **novo**
- `screenshots/` - capturas dos servicos web
- `audit.log` - tudo que foi executado

## Configuracao

`config.yaml` (copie de `config.example.yaml`) ajusta rate limits, wordlists para brute
force/permutacoes e os resolvers DNS. Sem ele, usa padroes seguros.

## Testes

```bash
pytest -q
```

## Roadmap

- [x] Screenshots (gowitness)
- [ ] Analise visual dos screenshots pela IA
- [x] Modo monitoramento (via cron) com alerta de ativos novos
- [ ] Descoberta de parametros (arjun / x8)
- [ ] Exportar para o formato de report do HackerOne
