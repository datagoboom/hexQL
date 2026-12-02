# binocular — single-container deployment (DESIGN_V2 §3.3)
# JVM + Ghidra + Python (query engine/API) + DuckDB in one image.
#
# Ghidra is VENDORED into the build context (vendor/ghidra.zip) rather than downloaded
# inside the build: the build sandbox frequently cannot reach the GitHub CDN. Fetch it on
# the host first (the asset filename embeds a build date, so grab the current PUBLIC .zip
# from the releases page):
#   mkdir -p vendor
#   curl -L https://github.com/NationalSecurityAgency/ghidra/releases/latest -o /dev/null  # find the URL
#   curl -L <current ghidra_X.Y_PUBLIC_YYYYMMDD.zip> -o vendor/ghidra.zip
# then: docker build -t binocular .   (or: docker compose build)

FROM eclipse-temurin:25-jdk AS ghidra
RUN apt-get update && apt-get install -y --no-install-recommends unzip ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY vendor/ghidra.zip /tmp/ghidra.zip
RUN set -eux; \
    unzip -q /tmp/ghidra.zip -d /opt; \
    mv /opt/ghidra_* /opt/ghidra; \
    rm /tmp/ghidra.zip

# --- runtime ---------------------------------------------------------------------
FROM eclipse-temurin:25-jdk
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pip python3-venv \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghidra /opt/ghidra /opt/ghidra
ENV GHIDRA_INSTALL_DIR=/opt/ghidra

WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN python3 -m pip install --break-system-packages --no-cache-dir -e ".[ghidra,angr]"

# Volumes: the landing pad and the persistent fact store (§3.3).
RUN mkdir -p /inbox /store
VOLUME ["/inbox", "/store"]

ENV BINOCULAR_ADAPTER=ghidra \
    BINOCULAR_INBOX=/inbox \
    BINOCULAR_STORE=/store \
    BINOCULAR_HOST=0.0.0.0 \
    BINOCULAR_PORT=8000

EXPOSE 8000
# Bind 0.0.0.0 inside the container; the host maps it to 127.0.0.1 (see README).
CMD ["uvicorn", "binocular.api.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
