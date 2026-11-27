# ============================================================================
# NEXO Backend Dockerfile (Low-Memory <120MB Footprint Optimized for Koyeb)
# ============================================================================
FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json* ./
COPY shared/package.json ./shared/
COPY backend/package.json ./backend/
COPY admin/package.json ./admin/

RUN npm install

COPY shared ./shared
COPY backend ./backend

RUN npm --workspace=shared run build && npm --workspace=backend run build && npm prune --omit=dev

FROM node:22-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=8000
ENV WS_PATH=/ws
ENV CORS_ORIGINS=*
# Strict V8 heap cap (180MB) so Koyeb Nano/Free instances (256MB-512MB) never trigger OOM (exit code 9)
ENV NODE_OPTIONS="--max-old-space-size=180"
ENV JWT_ACCESS_SECRET=cfdec24d17b8459963b40549ef030d9eac4db21c53462cc83c297941856e69de659127f93213cbce6688d0c10a5ff8f2d2e6a0f2f50465120796f37f1fee966f
ENV JWT_REFRESH_SECRET=bc7d65684e7e2ea9045ca6c0d933b168452bdbcd14eae92593266d0e5f2e4953d9f70cc50e22d6c64a644ff6b093957c69c16637bd4874fa5dcb32ddcd6ab30a
ENV ADMIN_JWT_SECRET=ed8698adb42686770f507f3076a1e5f39fba8916313ebe0f805e0fb5cb6d54564d2534315083c3d2bebb61e8df4385b3b8e50c6a7c5b7ea17f5982a90b9e974b
ENV PHONE_HMAC_PEPPER=f23d3cc8c595b291198788fcc5b378201251acef31049963afadc4a5731720a2f50cc009548627cc59f63e143d99122cefd390125999a1a64afbe7a06ddef976
ENV OTP_HMAC_SECRET=3703d5de27ed2ded760ee6ea3d584bde2e5059248ae4cc38ba72c71ee321ddb0571181c03f3792b18ba7ae7984bb0848e5ab352b40bb69972cdbff1cb8771928

COPY --from=builder /app/package.json ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/shared/package.json ./shared/
COPY --from=builder /app/shared/dist ./shared/dist
COPY --from=builder /app/backend/package.json ./backend/
COPY --from=builder /app/backend/dist ./backend/dist

RUN mkdir -p /app/uploads_encrypted && chown -R node:node /app
USER node

EXPOSE 8000
CMD ["node", "backend/dist/server.js"]
