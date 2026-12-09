FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1
ENV CSPM_API_ONLY=true
ENV CSPM_API_HOST=0.0.0.0

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY backend ./backend
COPY network_scanner ./network_scanner
COPY iam-scanner ./iam-scanner
COPY data_scanner ./data_scanner
COPY cloud_credentials.py ./cloud_credentials.py
COPY network_scanner ./network_scanner
COPY iam-scanner ./iam-scanner
COPY data_scanner ./data_scanner
COPY cloud_credentials.py ./cloud_credentials.py
COPY requirements.txt ./requirements.txt

EXPOSE 10000

CMD ["python", "-m", "backend.server"]
