FROM node:20
WORKDIR /usr/src/app

COPY package*.json ./
RUN npm ci --omit=dev

ADD . .
RUN apt-get update && apt-get install -y imagemagick

EXPOSE 3000
CMD npm start
