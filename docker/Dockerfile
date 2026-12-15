FROM node:24-bookworm-slim
WORKDIR /opt/igf
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o node -g node -m 0750 /run/igf /data
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY dist/ dist/
COPY gui/dist/ gui/dist/
COPY agent/dist/ agent/dist/
COPY drizzle/ drizzle/
COPY signatures/signatures.db signatures/
USER node
ENTRYPOINT ["node", "dist/bin.mjs", "serve", "--no-open", "--socket", "/run/igf/web.sock", "--project", "/data"]
