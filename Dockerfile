FROM python:3.12-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATABASE_PATH=/data/sqlite/bookings.db
WORKDIR /app

COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt \
    && mkdir -p /data/sqlite \
    && chown 10001:10001 /data/sqlite \
    && chmod 0700 /data/sqlite
COPY app/ app/

USER 10001:10001
EXPOSE 8000

# The auth gate itself answers this probe; no extra public endpoint is needed.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import http.client; c = http.client.HTTPConnection('127.0.0.1', 8000, timeout=2); c.request('GET', '/booking-requests/1'); raise SystemExit(c.getresponse().status != 401)"]

CMD ["python", "-m", "uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
