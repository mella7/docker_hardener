# A typical "it works on my machine" Dockerfile for a small Flask API.
# Every line here is something I have seen in real repositories.
FROM python:latest

ENV DB_PASSWORD=supersecret123
ARG GITHUB_TOKEN

ADD requirements.txt /app/requirements.txt
ADD . /app
COPY config/.env /app/.env
WORKDIR /app

RUN apt-get update
RUN apt-get install -y curl git openssh-server
RUN sudo pip install -r requirements.txt
RUN curl -fsSL https://get.example.com/install.sh | bash
RUN curl -k https://internal.example.com/ca.crt -o /tmp/ca.crt
RUN git clone https://deploy:hunter2@git.example.com/acme/plugins.git /opt/plugins
RUN chmod -R 777 /app

EXPOSE 22 8000
CMD python app.py
