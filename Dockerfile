FROM python:3.14-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY web ./web

ENV PYTHONUNBUFFERED=1
ENV BANKING_WEB_ENV=production
ENV BANKING_WEB_DATABASE=/data/banking_web.db
ENV BANKING_WEB_HOST=0.0.0.0
ENV PORT=5000

VOLUME ["/data"]
EXPOSE 5000

CMD ["sh", "-c", "exec gunicorn --bind 0.0.0.0:${PORT} --workers 2 --timeout 30 'web.app:create_app()'"]
