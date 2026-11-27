# ============================================================================
# NEXO Backend Dockerfile (Otimizado para Koyeb)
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

RUN npm --workspace=shared run build && npm --workspace=backend run build

FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=8000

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
