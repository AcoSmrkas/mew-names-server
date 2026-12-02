# Mew Names server. Build: docker build -t mew-names-server .
# Settings come from the environment (see .env.example).

FROM node:22-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY tsconfig.json ./
COPY contracts ./contracts
COPY src ./src
RUN npm run build

FROM node:22-alpine
WORKDIR /app
COPY --from=build /src/dist/mew-names-server.mjs ./mew-names-server.mjs
RUN mkdir /data && chown node:node /data
ENV NODE_ENV=production \
    MEW_NAMES_STATE_DIR=/data \
    MEW_NAMES_DNS_LISTEN=0.0.0.0 \
    MEW_NAMES_DNS_PORT=5300 \
    MEW_NAMES_API_HOST=0.0.0.0 \
    MEW_NAMES_API_PORT=3032
USER node
VOLUME ["/data"]
EXPOSE 5300/udp 5300/tcp 3032/tcp
ENTRYPOINT ["node", "/app/mew-names-server.mjs"]
