FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    PASSGUARD_HOST=0.0.0.0 \
    PASSGUARD_PORT=8000

WORKDIR /app

RUN groupadd --system passguard && useradd --system --gid passguard --create-home passguard

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/
COPY web/ ./web/
COPY data/ ./data/
COPY scripts/ ./scripts/
COPY pyproject.toml .

RUN chown -R passguard:passguard /app

USER passguard

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["uvicorn", "passguard.main:app", "--host", "0.0.0.0", "--port", "8000"]
