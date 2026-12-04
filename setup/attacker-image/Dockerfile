FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap hydra medusa masscan hping3 sqlmap slowhttptest perl git libxml-writer-perl \
    curl netcat-traditional openssh-client iputils-ping \
    ca-certificates wget \
    && rm -rf /var/lib/apt/lists/*

# nikto: not packaged for Debian bookworm -- pull the upstream script directly
# (git clone works fine inside the build sandbox network; plain curl to
# GitHub's release-asset CDN does not -- see gobuster/wordlists below, which
# are fetched on the host and COPYed in instead)
RUN git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto \
    && ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto \
    && chmod +x /opt/nikto/program/nikto.pl

# gobuster + wordlists: fetched on the host (docker-builds/attacker-image/) and
# copied in, since this build sandbox can't reach GitHub's release CDN or raw
# object storage directly via curl.
COPY gobuster /usr/local/bin/gobuster
RUN chmod +x /usr/local/bin/gobuster
COPY common.txt /usr/share/wordlists/dirb/common.txt
COPY rockyou.txt /usr/share/wordlists/rockyou.txt

WORKDIR /tmp
CMD ["sleep", "infinity"]
