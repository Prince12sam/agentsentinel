FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM nginx:1.27-alpine
# The nginx image renders templates/*.template with envsubst (only defined env vars) at start.
COPY templates /etc/nginx/templates
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 5173
