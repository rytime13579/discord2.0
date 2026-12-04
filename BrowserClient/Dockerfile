FROM node:22-bookworm-slim AS build
WORKDIR /app/SecurityTS
COPY SecurityTS/package*.json ./
RUN npm ci
COPY SecurityTS/src/ src/
WORKDIR /app/BrowserClient
COPY BrowserClient/.npmrc BrowserClient/package*.json ./
RUN npm ci
COPY BrowserClient/index.html BrowserClient/vite.config.ts ./
COPY BrowserClient/src/ src/
RUN npm run build

FROM caddy:2-alpine
COPY BrowserClient/Caddyfile /etc/caddy/Caddyfile
COPY --from=build /app/BrowserClient/dist/ /srv/
