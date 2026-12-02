# Celowo zła konfiguracja do pokazu Czujki.
FROM node:14
ARG NPM_TOKEN
ENV API_SECRET=zmien-mnie
WORKDIR /app
ADD https://example.com/narzedzia.tar.gz /tmp/
RUN curl -sSL https://example.com/install.sh | sh
COPY . .
RUN npm install
EXPOSE 3000
CMD ["node", "server.js"]
