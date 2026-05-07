# Tiny image for the honeypot. Slim variant keeps the image under ~150 MB.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# install deps first so docker can cache the layer when only code changes
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# logs dir lives inside the container and is mounted as a volume in compose
RUN mkdir -p /app/logs

EXPOSE 5000

# bind to all interfaces *inside the container* — the host port mapping in
# docker-compose.yml is what controls actual exposure
ENV HOST=0.0.0.0 \
    PORT=5000

CMD ["python", "app.py"]
