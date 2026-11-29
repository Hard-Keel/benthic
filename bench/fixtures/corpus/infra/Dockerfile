FROM node:22-slim
WORKDIR /app
ENV NODE_ENV=production
ENV API_URL=https://billing.example.com
ENV NPM_CONFIG_LOGLEVEL=warn
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
RUN openssl genrsa -out /app/dev.key 2048  # expect: RSA
CMD ["node", "server.js"]
