# ==============================================================================
# Sphere DevSecOps Engine - Hardened Multi-Stage Production Container
# ==============================================================================
FROM python:3.11-slim

# Prevent Python from writing .pyc files and enable unbuffered logging
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/usr/local/bin:$PATH"

# Install system dependencies (git, nodejs, npm for lockfile reconciliation, curl, ca-certificates, tar, gosu, sqlite3)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    tar \
    ca-certificates \
    nodejs \
    npm \
    gosu \
    sqlite3 \
    && rm -rf /var/lib/apt/lists/*

# Pinned CLI Tool Versions & SHA256 Checksums (Linux x86_64 / amd64)
# Gitleaks v8.30.1: Native support for --gitleaks-ignore-path and --ignore-gitleaks-allow
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb

ARG HADOLINT_VERSION=2.12.0
ARG HADOLINT_SHA256=56de6d5e5ec427e17b74fa48d51271c7fc0d61244bf5c90e828aab8362d55010

ARG ACTIONLINT_VERSION=1.7.7
ARG ACTIONLINT_SHA256=023070a287cd8cccd71515fedc843f1985bf96c436b7effaecce67290e7e0757

# 1. Install Gitleaks with SHA256 verification
RUN curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" -o /tmp/gitleaks.tar.gz \
    && echo "${GITLEAKS_SHA256}  /tmp/gitleaks.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks \
    && chmod +x /usr/local/bin/gitleaks \
    && rm -f /tmp/gitleaks.tar.gz

# 2. Install Hadolint with SHA256 verification
RUN curl -sSL "https://github.com/hadolint/hadolint/releases/download/v${HADOLINT_VERSION}/hadolint-Linux-x86_64" -o /usr/local/bin/hadolint \
    && echo "${HADOLINT_SHA256}  /usr/local/bin/hadolint" | sha256sum -c - \
    && chmod +x /usr/local/bin/hadolint

# 3. Install Actionlint with SHA256 verification
RUN curl -sSL "https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}/actionlint_${ACTIONLINT_VERSION}_linux_amd64.tar.gz" -o /tmp/actionlint.tar.gz \
    && echo "${ACTIONLINT_SHA256}  /tmp/actionlint.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/actionlint.tar.gz -C /usr/local/bin actionlint \
    && chmod +x /usr/local/bin/actionlint \
    && rm -f /tmp/actionlint.tar.gz

# Create non-root system user and group (sphereuser, UID 10001)
RUN groupadd -g 10001 sphereuser && \
    useradd -u 10001 -g sphereuser -s /bin/bash -m sphereuser

WORKDIR /app

# Install Python dependencies (including pinned semgrep==1.136.0)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend application source code
COPY . .

# Setup entrypoint to handle root-owned persistent disk mounts
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# Setup persistent mount point and ephemeral directories with correct permissions
RUN mkdir -p /var/data /app/temp_clones /app/temp_uploads && \
    chown -R sphereuser:sphereuser /app /var/data

# Liveness Healthcheck
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD sh -c "curl -f http://localhost:\${PORT:-8000}/health || exit 1"

EXPOSE 8000

# Privileges are managed via entrypoint.sh: starts as root to chown root-owned disk mounts, then drops to sphereuser via gosu
ENTRYPOINT ["/entrypoint.sh"]

# Start uvicorn with proxy headers enabled and dynamic PORT support (defaults to 8000, evaluates Render's $PORT)
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1 --proxy-headers --forwarded-allow-ips='*'"]
