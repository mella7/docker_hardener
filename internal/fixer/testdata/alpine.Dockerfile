FROM alpine:3.20
RUN apk --update add curl jq \
 && apk add bash
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
