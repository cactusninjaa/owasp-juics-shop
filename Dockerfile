# PentAF runtime image — Kali rolling with the pentest toolchain preinstalled.
FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_BREAK_SYSTEM_PACKAGES=1 \
    PENTAF_SCOPE=/app/scope.yaml \
    PENTAF_DATA=/app/data \
    PENTAF_REPORTS=/app/reports \
    PENTAF_WORDLIST=/usr/share/wordlists/dirb/common.txt

# Toolchain. zaproxy pulls a JRE and is the heaviest layer; drop it from this list
# if you want a lean image — the ZAP step then simply reports "missing" and is skipped.
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pip ca-certificates \
        nmap nikto whatweb ffuf nuclei sqlmap \
        wordlists dirb zaproxy \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .

COPY scope.yaml ./scope.yaml
COPY kali_scripts ./kali_scripts

EXPOSE 8000
CMD ["uvicorn", "pentaf.main:app", "--host", "0.0.0.0", "--port", "8000"]
