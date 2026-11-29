# syntax=docker/dockerfile:1
# The Flask API from examples/insecure, built the way I would ship it.
#   docker build --secret id=github_token,env=GITHUB_TOKEN -t api examples/hardened
# Before shipping, pin the base image by digest (DH202):
#   docker buildx imagetools inspect python:3.12-slim-bookworm

FROM python:3.12-slim-bookworm AS build
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# The token is mounted for this one step and never written to a layer.
COPY requirements.txt .
RUN --mount=type=secret,id=github_token \
    GITHUB_TOKEN="$(cat /run/secrets/github_token)" \
    pip install --prefix=/install -r requirements.txt

FROM python:3.12-slim-bookworm
WORKDIR /app

RUN groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app

# Code stays owned by root: the app can read it but not rewrite it.
COPY --from=build /install /usr/local
COPY app.py ./

USER app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz')"]
CMD ["python", "-m", "gunicorn", "--bind", "0.0.0.0:8000", "app:app"]
