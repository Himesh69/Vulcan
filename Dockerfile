# VULCAN Dockerfile
# Multi-stage build for minimal final image

# =============================================================================
# Stage 1: Build dependencies and install tools
# =============================================================================
FROM debian:bookworm-slim AS builder

# Build arguments for version pinning
ARG TRIVY_VERSION=0.56.2
ARG SONAR_SCANNER_VERSION=5.0.1.3006
ARG JOERN_VERSION=4.0.708
ARG PYTHON_VERSION=3.11

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    wget \
    unzip \
    gnupg \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Trivy - copy from official trivy image
COPY --from=ghcr.io/aquasecurity/trivy:0.56.2 /usr/local/bin/trivy /usr/local/bin/trivy

# Install SonarScanner
RUN wget -q https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-${SONAR_SCANNER_VERSION}-linux.zip \
    && unzip -q sonar-scanner-cli-${SONAR_SCANNER_VERSION}-linux.zip -d /opt \
    && ln -s /opt/sonar-scanner-${SONAR_SCANNER_VERSION}-linux/bin/sonar-scanner /usr/local/bin/sonar-scanner \
    && rm sonar-scanner-cli-${SONAR_SCANNER_VERSION}-linux.zip

# Install Joern - download with retry
RUN wget --retry-connrefused --waitretry=5 --tries=3 -q https://github.com/joernio/joern/releases/download/v${JOERN_VERSION}/joern-cli-linux-x86_64.zip \
    && unzip -q joern-cli-linux-x86_64.zip -d /opt \
    && ln -s /opt/joern-cli/joern /usr/local/bin/joern \
    && ln -s /opt/joern-cli/joern-parse /usr/local/bin/joern-parse \
    && ln -s /opt/joern-cli/joern-scan /usr/local/bin/joern-scan \
    && ln -s /opt/joern-cli/joern-export /usr/local/bin/joern-export \
    && rm joern-cli-linux-x86_64.zip

# =============================================================================
# Stage 2: Runtime image
# =============================================================================
FROM debian:bookworm-slim

# Build arguments (re-declared for this stage)
ARG TRIVY_VERSION=0.56.2
ARG SONAR_SCANNER_VERSION=5.0.1.3006
ARG JOERN_VERSION=4.0.708
ARG PYTHON_VERSION=3.11

# Labels
LABEL org.opencontainers.image.title="VULCAN"
LABEL org.opencontainers.image.description="Security Findings Consolidation & Prioritization Pipeline"
LABEL org.opencontainers.image.version="1.0.0"
LABEL org.opencontainers.image.authors="Team 08, VVIT Capstone"
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.source="https://github.com/team08/vulcan"

# Install runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    python3-venv \
    openjdk-17-jre-headless \
    git \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy tools from builder
COPY --from=builder /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=builder /opt/sonar-scanner-* /opt/sonar-scanner
COPY --from=builder /opt/joern-cli /opt/joern-cli

# Create symlinks
RUN ln -sf /opt/sonar-scanner/bin/sonar-scanner /usr/local/bin/sonar-scanner \
    && ln -sf /opt/joern-cli/joern /usr/local/bin/joern \
    && ln -sf /opt/joern-cli/joern-parse /usr/local/bin/joern-parse \
    && ln -sf /opt/joern-cli/joern-scan /usr/local/bin/joern-scan \
    && ln -sf /opt/joern-cli/joern-export /usr/local/bin/joern-export

# Create non-root user
RUN groupadd -r vulcan && useradd -r -g vulcan -m -d /home/vulcan -s /bin/bash vulcan

# Set working directory
WORKDIR /workspace

# Copy Python application
COPY pyproject.toml README.md ./
COPY src/ ./src/
COPY joern/ ./joern/
COPY rules/ ./rules/
COPY vulcan.example.yaml ./

# Install Python dependencies
RUN pip3 install --no-cache-dir --upgrade pip --break-system-packages \
    && pip3 install --no-cache-dir -e .[dev] --break-system-packages

# Create output directory with correct permissions
RUN mkdir -p /output && chown -R vulcan:vulcan /output

# Switch to non-root user
USER vulcan

# Environment variables
ENV JAVA_OPTS="-Xmx3g"
ENV TRIVY_CACHE_DIR="/home/vulcan/.cache/trivy"
ENV PATH="/home/vulcan/.local/bin:${PATH}"

# Entrypoint
ENTRYPOINT ["vulcan"]

# Default command
CMD ["--help"]