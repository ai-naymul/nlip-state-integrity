# Reproduce the core result (fix proven + benign-safe + cheap) on a clean Linux image, with NO API key.
#   docker build -t nlip-se .
#   docker run --rm nlip-se            # runs `make verify`
#   docker run --rm nlip-se make demo  # runs the forged-message demo
FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
ENV PYTHONPATH=/app

CMD ["make", "verify"]
