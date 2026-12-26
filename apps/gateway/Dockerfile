FROM node:20-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY policy.example.json ./
COPY src ./src
EXPOSE 8080
CMD ["node", "src/server.mjs"]
