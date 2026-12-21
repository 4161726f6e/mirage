# Mirage with the tools that read its output: Zeek, Suricata and TShark.
#
#   docker build -t mirage-pcap .
#   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" mirage-pcap \
#       mirage --mode both --users 40 --duration 1800 --seed 42 --threat-actor APT29 \
#              --output-dir runs --output apt29.pcapng
#   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" mirage-pcap \
#       mirage validate runs/ --require suricata,sigma
#   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" mirage-pcap \
#       zeek -C -r runs/apt29.pcapng
#
# Files are written to /work, the folder you mount. --user makes them yours on Linux
# (without it the container writes as uid 1000). Mirage only writes files, so it needs
# no network and no raw-socket capability; --network none works.
#
# BASE is the official Zeek image (Debian), which supplies Zeek; Suricata and TShark come
# from Debian. Override it to pick another Zeek release: --build-arg BASE=zeek/zeek:<tag>.
ARG BASE=zeek/zeek:9.0.2
FROM ${BASE}

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        python3 python3-venv suricata tshark ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Mirage and pySigma (for `mirage validate`) in their own virtual environment
COPY . /tmp/mirage-src
RUN python3 -m venv /opt/mirage/venv \
 && /opt/mirage/venv/bin/pip install --no-cache-dir "/tmp/mirage-src[validate]" \
 && cp -r /tmp/mirage-src/playbooks /tmp/mirage-src/examples /tmp/mirage-src/docs /opt/mirage/ \
 && rm -rf /tmp/mirage-src

ENV PATH=/opt/mirage/venv/bin:/usr/local/zeek/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN useradd --create-home --uid 1000 mirage \
 && mkdir -p /work && chown mirage:mirage /work
USER mirage
WORKDIR /work

# Fail the build if any tool is missing
RUN mirage --list-actors >/dev/null && suricata -V && zeek --version && tshark -v >/dev/null

LABEL org.opencontainers.image.title="mirage-pcap" \
      org.opencontainers.image.description="Labelled enterprise PCAPs, logs and detection rules, with Zeek, Suricata and TShark" \
      org.opencontainers.image.source="https://github.com/4161726f6e/mirage" \
      org.opencontainers.image.licenses="MIT"

CMD ["mirage", "--help"]
