FROM docker.io/library/python:3.13-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /srv/turnstile
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 8100
CMD ["sh", "-c", "for i in $(seq 1 30); do python manage.py db-init >/dev/null 2>&1 && break; sleep 2; done; exec python -m uvicorn app.main:app --host 0.0.0.0 --port 8100"]
