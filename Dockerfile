# ARGUS — immagine Docker (v1.3). Build multi-stage, utente non-root.
# Pubblicazione prevista su GHCR: ghcr.io/khriss1975/argus-osint
FROM node:24-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

FROM node:24-alpine AS build
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY package.json server.js ./
COPY lib ./lib
COPY public ./public
COPY scripts ./scripts
COPY docs/manuale.md ./docs/manuale.md
RUN node scripts/build-manual.js

FROM node:24-alpine AS runtime
ENV NODE_ENV=production HOST=0.0.0.0 PORT=3000
WORKDIR /app
RUN addgroup -S argus && adduser -S argus -G argus
COPY --from=deps /app/node_modules ./node_modules
COPY --from=build /app/package.json /app/server.js ./
COPY --from=build /app/lib ./lib
COPY --from=build /app/public ./public
COPY --from=build /app/scripts ./scripts
COPY --from=build /app/docs ./docs
USER argus
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/healthz || exit 1
CMD ["node", "server.js"]
