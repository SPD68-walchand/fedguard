	FROM python:3.11-slim
WORKDIR /app

# CPU-only PyTorch keeps the image much smaller
RUN pip install --no-cache-dir torch torchvision --index-url https://download.pytorch.org/whl/cpu \
 && pip install --no-cache-dir numpy requests
 && pip install --no-cache-dir numpy requests cryptography

COPY main.py .
COPY fedguard_client ./fedguard_client
CMD ["python", "main.py"]

