# Optional containerised deployment (see docs/06_deployment_guide.md)
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SSD_ENV=production
WORKDIR /app
COPY requirements.txt requirements-prod.txt ./
RUN pip install --no-cache-dir -r requirements-prod.txt
COPY . .
# Run as an unprivileged user; /app/instance is the only writable location.
RUN useradd --create-home appuser && mkdir -p /app/instance && chown -R appuser /app/instance
USER appuser
EXPOSE 8000
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--threads", "4", "app:app"]
