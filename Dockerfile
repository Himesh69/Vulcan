# syntax=docker/dockerfile:1

ARG PYTHON_VERSION=3.11
ARG TRIVY_VERSION=0.56.2
ARG SONAR_SCANNER_VERSION=5.0.1.3006
ARG JOERN_VERSION=4.0.708
# jammy = glibc 2.35, older than bookworm's 2.36, so the JRE binaries run on the final image
ARG JRE_IMAGE=eclipse-temurin:17-jre-jammy

# ---------------------------------------------------------------------------
# Source stages (nothing here ends up in the final image except what is COPY'd)
# ---------------------------------------------------------------------------
FROM ${JRE_IMAGE} AS jre
FROM ghcr.io/aquasecurity/trivy:${TRIVY_VERSION} AS trivy

# ---------------------------------------------------------------------------
# Stage: Python app + deps built into a venv (no pip/venv/dev deps in final)
# ---------------------------------------------------------------------------
FROM python:${PYTHON_VERSION}-slim-bookworm AS pybuild
WORKDIR /build

ENV PATH="/opt/venv/bin:${PATH}" \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN python -m venv /opt/venv

COPY pyproject.toml README.md ./
COPY src/ ./src/

# Cache downloaded wheels between builds without including them in the image.
# Use timeout and retries for network resilience.
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --timeout 120 --retries 3 .

# ---------------------------------------------------------------------------
# Stage: download SonarScanner + Joern, prune what MVP does not need
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS tools
ARG SONAR_SCANNER_VERSION
ARG JOERN_VERSION
# Space-separated Joern frontends to keep. MVP = Python only.
# Add more later, e.g. "pysrc2cpg jssrc2cpg javasrc2cpg"
ARG JOERN_FRONTENDS="pysrc2cpg"
# VERIFY this asset name exists on the Joern release page for JOERN_VERSION
ARG JOERN_ASSET="joern-cli-linux-x86_64.zip"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates unzip wget \
    && rm -rf /var/lib/apt/lists/*

RUN wget -q \
        "https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-${SONAR_SCANNER_VERSION}.zip" \
        -O /tmp/sonar.zip \
    && unzip -q /tmp/sonar.zip -d /opt \
    && mv "/opt/sonar-scanner-${SONAR_SCANNER_VERSION}" /opt/sonar-scanner \
    && rm /tmp/sonar.zip

RUN wget -q --tries=3 --waitretry=5 \
        "https://github.com/joernio/joern/releases/download/v${JOERN_VERSION}/${JOERN_ASSET}" \
        -O /tmp/joern.zip \
    && unzip -q /tmp/joern.zip -d /opt \
    && rm /tmp/joern.zip \
    && cd /opt/joern-cli/frontends \
    && for d in *; do \
         case " ${JOERN_FRONTENDS} " in \
           *" $d "*) ;; \
           *) rm -rf "$d" ;; \
         esac; \
       done

# ---------------------------------------------------------------------------
# Final runtime image
# ---------------------------------------------------------------------------
FROM python:${PYTHON_VERSION}-slim-bookworm

LABEL org.opencontainers.image.title="VULCAN" \
      org.opencontainers.image.description="Security Findings Consolidation & Prioritization Pipeline" \
      org.opencontainers.image.authors="Team 08, VVIT Capstone" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/team08/vulcan"

# git only for SonarScanner SCM blame. Drop it if you set sonar.scm.disabled=true.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=jre     /opt/java/openjdk       /opt/java/openjdk
COPY --from=trivy   /usr/local/bin/trivy    /usr/local/bin/trivy
COPY --from=tools   /opt/sonar-scanner      /opt/sonar-scanner
COPY --from=tools   /opt/joern-cli          /opt/joern-cli
COPY --from=pybuild /opt/venv               /opt/venv

COPY joern/ /app/joern/
COPY rules/ /app/rules/
COPY vulcan.example.yaml /app/

ENV JAVA_HOME=/opt/java/openjdk \
    PATH="/opt/venv/bin:/opt/java/openjdk/bin:/opt/joern-cli:/opt/sonar-scanner/bin:${PATH}" \
    JAVA_OPTS="-Xmx3g" \
    VULCAN_HOME=/app \
    TRIVY_CACHE_DIR=/home/vulcan/.cache/trivy \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    # LLM/API env vars (overridden at runtime)
    ANTHROPIC_API_KEY="" \
    OPENAI_API_KEY="" \
    OPENAI_BASE_URL="" \
    OPENROUTER_API_KEY="" \
    SONAR_TOKEN="" \
    SONAR_PROJECT_KEY="" \
    SONAR_ORGANIZATION="" \
    OLLAMA_HOST="http://host.docker.internal:11434"

RUN groupadd -r vulcan \
    && useradd -r -g vulcan -m -d /home/vulcan -s /bin/bash vulcan \
    && mkdir -p /workspace /output /home/vulcan/.cache/trivy \
    && chown -R vulcan:vulcan /workspace /output /home/vulcan

USER vulcan
WORKDIR /workspace

ENTRYPOINT ["vulcan"]
CMD ["--help"]