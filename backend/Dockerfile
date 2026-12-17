# NAICA v2 — Backend (API JSON FastAPI + planificateur)
FROM python:3.12-slim

# Toutes les libs Python sont en wheels manylinux — pas de build-essential requis.
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV NAICA_API_HOST=0.0.0.0 \
    NAICA_API_PORT=8000 \
    NAICA_CONFIG_DIR=/app/etc/naica \
    PYTHONUNBUFFERED=1

# API JSON (8000) + collecteur NetFlow (2055/udp)
EXPOSE 8000 2055/udp

# Données persistées hors image : etc/naica (settings + vault), data/, logs/, forti/
VOLUME ["/app/etc/naica", "/app/data", "/app/logs", "/app/forti"]

CMD ["python", "main.py"]
