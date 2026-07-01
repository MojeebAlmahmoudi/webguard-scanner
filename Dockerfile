# ============================================================
# WebGuard Scanner - Dockerfile
# ============================================================
# Minimal, secure, and production-ready container image
# for running the WebGuard Scanner application (CLI & Web UI).
#
# Build: docker build -t webguard-scanner .
# Run:   docker run -p 5000:5000 webguard-scanner
# ============================================================

# ── Base Image ──
FROM python:3.11-slim

# ── Metadata ──
LABEL maintainer="WebGuard Scanner Development Team"
LABEL description="Educational Web Vulnerability Scanner Core & Web UI"
LABEL version="1.0.0"

# ── Environment Variables ──
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    FLASK_ENV=production \
    PORT=5000

# ── Install System Dependencies ──
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        curl \
    && rm -rf /var/lib/apt/lists/*

# ── Working Directory ──
WORKDIR /app

# ── Install Python Dependencies ──
COPY requirements.txt .
RUN pip install --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# ── Copy Application Source ──
COPY . .

# ── Expose Application Port ──
EXPOSE 5000

# ── Container Healthcheck ──
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:5000/health || exit 1

# ── Execute Entrypoint ──
CMD ["python", "web/app.py"]
