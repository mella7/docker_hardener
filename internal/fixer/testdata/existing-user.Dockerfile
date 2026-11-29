FROM python:3.12-slim
RUN useradd --create-home --uid 1001 appuser
WORKDIR /home/appuser
COPY . .
CMD gunicorn app:app --bind 0.0.0.0:8000
