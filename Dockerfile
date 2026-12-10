# Ownet dual-stack IP ownership service — pure Python stdlib, no dependencies.
FROM python:3.11-slim

LABEL org.opencontainers.image.title="ownet-ipdb" \
      org.opencontainers.image.description="Dual-stack CIDR ownership database with OWNETPK1 packages" \
      org.opencontainers.image.version="1.0.0"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    OWNET_HOST=0.0.0.0 \
    OWNET_PORT=8080 \
    OWNET_DATA_DIR=/data \
    MALLOC_ARENA_MAX=2

WORKDIR /app

# The service only needs the ownet package; samples and scripts are not required
# at runtime (packages are published through the API or mounted by the caller).
COPY ownet /app/ownet

RUN mkdir -p /data && chmod 0755 /data

EXPOSE 8080

VOLUME ["/data"]

HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=12 \
    CMD python -c "import urllib.request,sys; r=urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2); sys.exit(0 if r.status==200 else 1)"

# Run the HTTP service in the foreground.  `python -m ownet.cli serve` reads
# OWNET_HOST / OWNET_PORT / OWNET_DATA_DIR from the environment.
CMD ["python", "-m", "ownet.cli", "serve"]
