# Kali's own repos package AutoRecon, nuclei, and the entire tool chain AutoRecon shells out to
# (nmap, enum4linux, gobuster, nikto, smbclient, sslscan, whatweb, seclists, ...), so `apt install`
# is the whole dependency story -- no hand-maintained tool list to drift out of date.
FROM kalilinux/kali-rolling

RUN apt-get update && apt-get install -y --no-install-recommends \
        autorecon \
        nuclei \
        python3 \
        python3-pip \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
ENV CTF_RECON_OUTPUT_DIR=/app/Boxes
COPY requirements.txt .
RUN pip install --no-cache-dir --break-system-packages -r requirements.txt

COPY ctfrecon ./ctfrecon

# Bundle today's nuclei-templates into the image so a scan doesn't depend on reaching GitHub
# at run time. Best-effort: if this image is built offline the templates dir stays empty and
# nuclei will just report 0 matches until it can reach the network on a later run.
RUN nuclei -ut -silent || true

# Results land on the host via `-v $(pwd)/Boxes:/app/Boxes`, not baked into the image.
VOLUME ["/app/Boxes"]

ENTRYPOINT ["python3", "-m", "ctfrecon"]
