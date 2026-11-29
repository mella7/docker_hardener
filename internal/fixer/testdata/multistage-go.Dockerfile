# Go service, two stages, mixed formatting on purpose.
FROM golang:1.23 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/api ./cmd/api

FROM debian:12-slim
RUN apt-get update && \
    apt-get install -y ca-certificates tzdata
RUN python3 -m pip install --upgrade awscli
ADD --chown=1000:1000 config/ /etc/api/
COPY --from=build /out/api /usr/local/bin/api

EXPOSE 8080
# the API listens on 8080
ENTRYPOINT /usr/local/bin/api
