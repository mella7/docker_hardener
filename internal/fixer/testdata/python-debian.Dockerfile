FROM python:3.12-slim

WORKDIR /app

# system deps
RUN apt-get update && \
    apt-get install -y \
        build-essential \
        libpq-dev

ADD requirements.txt .
RUN pip install -r requirements.txt

ADD . .

EXPOSE 8000
CMD ["gunicorn", "app:app", "-b", "0.0.0.0:8000"]
