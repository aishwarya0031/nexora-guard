# Pinned multi-arch digest for node:20-alpine (20.20 / alpine3.23, built 2026-04-15).
# Note: Node.js 20 reached EOL in April 2026; upstream no longer publishes newer 20-alpine
# base images. Plan a follow-up migration to node:22-alpine LTS for ongoing Node runtime fixes.
FROM node:20-alpine@sha256:fb4cd12c85ee03686f6af5362a0b0d56d50c58a04632e6c0fb8363f609372293 AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

FROM node:20-alpine@sha256:fb4cd12c85ee03686f6af5362a0b0d56d50c58a04632e6c0fb8363f609372293 AS runner
WORKDIR /app
ENV NODE_ENV=production

# Apply patched Alpine 3.23 OS packages and remove global npm/corepack/yarn (unused at runtime;
# gateway, worker, healthcheck, and node-pg-migrate all run via `node` directly).
# Tradeoff: `apk upgrade --no-cache` pulls current Alpine 3.23 security fixes at build time,
# trading strict byte-for-byte OS reproducibility across builds for patched system libraries.
RUN apk upgrade --no-cache \
  && rm -rf \
    /usr/local/lib/node_modules/npm \
    /usr/local/lib/node_modules/corepack \
    /usr/local/bin/npm \
    /usr/local/bin/npx \
    /usr/local/bin/corepack \
    /usr/local/bin/yarn \
    /usr/local/bin/yarnpkg \
    /opt/yarn-*

COPY --from=deps /app/node_modules ./node_modules
COPY package.json policy.example.json ./
COPY src ./src

USER node
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --retries=6 --start-period=10s \
  CMD node -e "fetch('http://127.0.0.1:8080/readyz').then((r)=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "src/server.mjs"]
