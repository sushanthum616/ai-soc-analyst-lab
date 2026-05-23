# ── Stage 1: build / dependency resolution ────────────────────────────────────
FROM python:3.12-slim AS builder

WORKDIR /build

# Only copy dependency spec first — layer is cached unless requirements change
COPY requirements.txt .

RUN pip install --upgrade pip \
 && pip install --no-cache-dir --prefix=/install -r requirements.txt

# ── Stage 2: lean runtime image ───────────────────────────────────────────────
FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="AI SOC Analyst Lab" \
      org.opencontainers.image.description="SOC log-analysis backend with AI analyst layer" \
      org.opencontainers.image.source="https://github.com/sushant-humagain/ai-soclab"

# Create a non-root user for security
RUN useradd --no-create-home --shell /bin/false soclab

WORKDIR /app

# Copy installed packages from builder
COPY --from=builder /install /usr/local

# Copy application code
COPY soc/       ./soc/
COPY web/       ./web/
COPY samples/   ./samples/
COPY api.py     .
COPY main.py    .

# Runtime directories (written to by the app at runtime)
RUN mkdir -p data reports \
 && chown -R soclab:soclab /app

USER soclab

# Uvicorn listens on 8000 inside the container
EXPOSE 8000

# Health-check — Docker / compose can detect unhealthy containers
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"

CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000"]
