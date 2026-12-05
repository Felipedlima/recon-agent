# Etapa 1: compila as ferramentas em Go
FROM golang:1.24-bookworm AS tools
RUN apt-get update && apt-get install -y --no-install-recommends libpcap-dev git curl && rm -rf /var/lib/apt/lists/*
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest && \
    go install -v github.com/projectdiscovery/katana/cmd/katana@latest && \
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && \
    go install -v github.com/projectdiscovery/asnmap/cmd/asnmap@latest && \
    go install -v github.com/lc/gau/v2/cmd/gau@latest && \
    go install -v github.com/d3mondev/puredns/v2@latest && \
    go install -v github.com/Josue87/gotator@latest && \
    go install -v github.com/sensepost/gowitness@latest && \
    go install -v github.com/gwen001/github-subdomains@latest && \
    go install -v github.com/owasp-amass/amass/v4/...@master && \
    go install -v github.com/projectdiscovery/notify/cmd/notify@latest
# trufflehog (secret scanning)
RUN curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /go/bin
# massdns (dependencia do puredns)
RUN git clone --depth 1 https://github.com/blechschmidt/massdns.git /tmp/massdns && \
    make -C /tmp/massdns && cp /tmp/massdns/bin/massdns /go/bin/massdns

# Etapa 2: imagem final com Python
FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8 ca-certificates nmap chromium wafw00f && rm -rf /var/lib/apt/lists/*
COPY --from=tools /go/bin/ /usr/local/bin/
# Renomeia o httpx da ProjectDiscovery para nao conflitar com o httpx do Python
RUN mv /usr/local/bin/httpx /usr/local/bin/httpx-pd
ENV HTTPX_BIN=httpx-pd

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY recon/ recon/

# scope.yaml, banco, relatorios e audit.log ficam no volume /work
WORKDIR /work
ENTRYPOINT ["python", "-m", "recon"]
ENV PYTHONPATH=/app
