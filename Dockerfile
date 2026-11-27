# Resume Guard API image
#   docker build -t resume-guard .
#   docker run -p 8000:8000 -e RG_API_KEYS=<long-random-key> resume-guard
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY resume_guard ./resume_guard
COPY api ./api

# run as an unprivileged user with a read-only app directory
RUN useradd --create-home --uid 10001 appuser && chown -R root:root /app && chmod -R a-w /app
USER appuser

EXPOSE 8000
CMD ["uvicorn", "api.app:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-server-header"]
