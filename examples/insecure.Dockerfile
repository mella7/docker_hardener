# A deliberately bad Dockerfile, used in the README and in CI.
FROM python:latest

ENV APP_HOME=/app
ENV DATABASE_PASSWORD=changeme123
ARG GITHUB_TOKEN

WORKDIR $APP_HOME

RUN apt-get update
RUN apt-get install -y curl git gcc libpq-dev sudo

# vendor installer
RUN curl -sSL https://install.example.com/setup.sh | bash

ADD requirements.txt .
RUN pip install -r requirements.txt

ADD . .
COPY config/.env /app/.env

RUN chmod -R 777 /app

EXPOSE 8000 22
CMD ["python", "app.py"]
