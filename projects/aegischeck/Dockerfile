FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --create-home --uid 10001 aegis \
    && mkdir -p /app/data \
    && chown -R aegis:aegis /app

COPY aegischeck ./aegischeck
USER aegis
EXPOSE 8000
CMD ["uvicorn", "aegischeck.main:app", "--host", "0.0.0.0", "--port", "8000"]
