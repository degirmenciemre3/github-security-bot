# syntax=docker/dockerfile:1

# --- Builder stage: build Go server ---
FROM golang:1.22-bookworm AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /out/github-security-bot ./cmd/server

# --- Runtime stage: include security tools ---
FROM debian:bookworm-slim AS runtime

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PIPX_HOME=/opt/pipx \
    PIPX_BIN_DIR=/usr/local/bin

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git python3 python3-pip python3-venv pipx \
    && rm -rf /var/lib/apt/lists/*

# Install Semgrep via pipx (PEP 668 compliant) into shared location
RUN mkdir -p ${PIPX_HOME} && chmod 755 ${PIPX_HOME} \
    && pipx install semgrep

# Install Trivy (official release binary)
RUN set -eux; \
    TRIVY_VERSION=$(curl -sL https://api.github.com/repos/aquasecurity/trivy/releases/latest | grep tag_name | cut -d '"' -f4 | sed 's/^v//'); \
    curl -fsSL -o /tmp/trivy.deb https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_linux-64bit.deb; \
    apt-get update && apt-get install -y /tmp/trivy.deb && rm -rf /var/lib/apt/lists/* /tmp/trivy.deb

# Install Gitleaks (release tarball)
RUN set -eux; \
    GITLEAKS_VERSION=$(curl -sL https://api.github.com/repos/gitleaks/gitleaks/releases/latest | grep tag_name | cut -d '"' -f4); \
    curl -fsSL -o /tmp/gitleaks.tar.gz https://github.com/gitleaks/gitleaks/releases/download/${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION#v}_linux_x64.tar.gz; \
    tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks && rm -f /tmp/gitleaks.tar.gz

# App user and filesystem
RUN useradd -m appuser
WORKDIR /app
COPY --from=builder /out/github-security-bot /app/server
ENV SEMGREP_CMD=/usr/local/bin/semgrep \
    TRIVY_CMD=/usr/bin/trivy \
    GITLEAKS_CMD=/usr/local/bin/gitleaks

USER appuser

EXPOSE 8080

ENTRYPOINT ["/app/server"]

