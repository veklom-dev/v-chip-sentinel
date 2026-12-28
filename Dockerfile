# Stage 1: Build React Client Console
FROM node:22-alpine AS ui-builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY index.html tsconfig.json vite.config.ts ./
COPY src ./src
RUN npm run build

# Stage 2: Hardened Edge Appliance Runtime
FROM python:3.12-slim
WORKDIR /app

RUN useradd --create-home --shell /usr/sbin/nologin sentinel

COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

COPY backend ./backend
COPY --from=ui-builder /app/dist ./dist

RUN mkdir -p /data && chown -R sentinel:sentinel /app /data
USER sentinel

ENV SENTINEL_DATA_DIR=/data
ENV SENTINEL_PORT=8200
EXPOSE 8200

CMD ["uvicorn", "backend.server:create_app", "--factory", "--host", "0.0.0.0", "--port", "8200"]
