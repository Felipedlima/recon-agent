# Metodologia

Este agente segue a metodologia clássica de recon de bug bounty, a mesma que frameworks
consagrados como [reconFTW](https://github.com/six2dez/reconftw) e
[Osmedeus](https://github.com/j3ssie/osmedeus) automatizam. A diferença é que aqui um LLM
decide a ordem e a profundidade de cada passo, e **o agente para na identificação**: ele
mapeia e documenta, a exploração é do pesquisador humano.

> Filosofia (emprestada do ReconOps): *"você não pode atacar o que não mapeou"*. Recon é o
> mapa da superfície de ataque, não o ataque.

## Fases

### 1. Enumeração de subdomínios
Quanto maior a superfície, mais bugs. Combinamos várias técnicas, como os frameworks de referência:

| Técnica | Ferramenta | Fase no agente |
|---|---|---|
| Fontes passivas (APIs, OSINT) | subfinder | `find_subdomains` |
| Transparência de certificados | crt.sh | `find_subdomains` |
| Attack surface mapping (OSINT amplo) | OWASP Amass | `amass_enum` |
| Código público no GitHub | github-subdomains | `github_recon` |
| URLs históricas | gau (Wayback, CommonCrawl) | `historical_urls` |
| Força bruta DNS | puredns + wordlist | `dns_bruteforce` |
| Permutações | gotator + puredns | `permutations` |

### 2. Resolução e infraestrutura
- `resolve_hosts` (dnsx): registros A e CNAME.
- `asn_lookup` (asnmap): ASN e faixas de IP da organização (informativo; não entram no escopo sozinhas).

### 3. Subdomain takeover
- `find_takeover_candidates`: CNAME órfão apontando para serviço reivindicável (~40 fingerprints,
  no espírito do subzy). Candidatos sem registro A são os mais fortes.

### 4. Probing e triagem web
- `probe_web` (httpx): status, título, servidor, tecnologias, CDN.
- `detect_waf` (wafw00f): qual firewall de aplicação está na frente.
- `screenshot` (gowitness): triagem visual rápida.

### 5. Conteúdo e endpoints
- `crawl` (katana): links, endpoints e rotas dentro do JavaScript.
- `analyze_js`: baixa os JS e extrai endpoints de API, hosts novos e possíveis segredos.

### 6. Portas e serviços
- `scan_ports` (naabu + nmap opcional): portas abertas, serviço e versão; sinaliza serviços
  sensíveis expostos (bancos, RDP, SMB...).

### 7. Exposições e CVEs
- `nuclei_scan`: apenas templates seguros (exposure, misconfig, takeover, panel, tech, config);
  nunca DoS, fuzz, bruteforce ou intrusive.
- `cve_scan`: templates `cve`/`vulnerabilities` do nuclei, com os mesmos excludes não-destrutivos.
  Mapeia "falhas de programação" conhecidas pela versão/assinatura — detecção, não exploração.
- `scan_secrets`: trufflehog sobre os JS baixados, só detecção (não testa as chaves encontradas).

### 8. Análise e priorização
- `prioritize_assets`: pontua os alvos por sinais (palavras-chave, status, tecnologia, porta, CDN).
- `assess_weaknesses`: classifica as fraquezas candidatas com evidência, **como validar
  manualmente** e **como corrigir**.
- `new_assets`: o que surgiu desde a última execução (onde mais aparecem bugs).

### Monitoramento contínuo (recon over time)
`--monitor` roda as fases passivas sem o LLM, compara com o histórico e notifica (via `notify`)
só os ativos novos. Pensado para cron, 24/7, sem supervisão. É o modelo de ASM que o Amass e
plataformas comerciais seguem: ver o que o atacante vê, antes dele.

## Severidade

As severidades (`critica`, `alta`, `media`, `baixa`, `info`) são uma estimativa de triagem,
não um CVSS oficial. Ao reportar, calcule o CVSS do programa com base no impacto real que você
**validou manualmente**.

## O limite

O agente **não**: usa credenciais ou segredos encontrados, invade servidor, extrai dados, roda
exploit ou ataque destrutivo. Isso mantém o projeto dentro das regras dos programas (que exigem
validação manual e proíbem automação intrusiva) e publicável sem risco. O agente entrega
hipóteses; quem dá o último passo é você, dentro do escopo autorizado.
