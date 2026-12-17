# NAICA — Backend (API JSON FastAPI + planificateur)
FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt requirements-pg.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-pg.txt

# Utilisateur applicatif non-root
RUN groupadd --system --gid 10001 naica \
    && useradd --system --uid 10001 --gid naica --home /app --shell /usr/sbin/nologin naica

COPY --chown=naica:naica . .
RUN mkdir -p /app/etc/naica /app/data /app/logs /app/forti \
    && chown -R naica:naica /app/etc/naica /app/data /app/logs /app/forti

ENV NAICA_API_HOST=0.0.0.0 \
    NAICA_API_PORT=8000 \
    NAICA_CONFIG_DIR=/app/etc/naica \
    PYTHONUNBUFFERED=1

USER naica

# API JSON (8000) + collecteur NetFlow (2055/udp)
EXPOSE 8000 2055/udp

# Données persistées hors image : etc/naica (settings + vault), data/, logs/, forti/
VOLUME ["/app/etc/naica", "/app/data", "/app/logs", "/app/forti"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["python", "main.py"]
