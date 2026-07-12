# ── Stage 1: Install dependencies ──
# Base image pinned by tag for readability. For a fully reproducible, tamper-evident
# build, pin by digest instead, e.g.:
#   FROM python:3.12-slim@sha256:<digest> AS builder
# Resolve the current digest with:  docker buildx imagetools inspect python:3.12-slim
FROM python:3.12-slim AS builder

WORKDIR /build
# Copy the loose requirements plus the hash-pinned lockfile when present
# (requirements.lock* is a glob so the build still works if the lock is absent).
COPY requirements.txt requirements.lock* ./
RUN if [ -f requirements.lock ] && grep -q -- '--hash=' requirements.lock; then \
        pip install --no-cache-dir --require-hashes --prefix=/install -r requirements.lock; \
    elif [ -f requirements.lock ]; then \
        pip install --no-cache-dir --prefix=/install -r requirements.lock; \
    else \
        pip install --no-cache-dir --prefix=/install -r requirements.txt; \
    fi

# ── Stage 2: Runtime ──
# See digest-pinning note above; keep this tag in sync with the builder stage.
FROM python:3.12-slim

WORKDIR /app

COPY --from=builder /install /usr/local

COPY gui/ gui/
COPY core/ core/
COPY modules/ modules/
COPY penetrator_api.py .
COPY penetrator.py .
COPY penetrator_cli.py .
COPY .env.example .

RUN useradd --create-home appuser \
    && mkdir -p data/reports \
    && chown -R appuser:appuser data
USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" || exit 1

CMD ["uvicorn", "penetrator_api:app", "--host", "0.0.0.0", "--port", "8000"]
