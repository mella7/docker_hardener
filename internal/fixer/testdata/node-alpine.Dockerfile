FROM node:22-alpine
RUN apk update && apk add git python3 make g++
WORKDIR /usr/src/app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
RUN wget -qO- https://example.com/version.txt | tee VERSION
CMD ["node", "server.js"]
