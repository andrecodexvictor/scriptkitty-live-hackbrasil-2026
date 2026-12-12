FROM node:22-alpine AS web
WORKDIR /src
COPY package*.json ./
RUN npm ci --no-audit --no-fund
COPY . ./
ARG SITE_ORIGIN=https://scriptkitty.live
RUN npm run build

FROM nginx:alpine
COPY showcase.conf /etc/nginx/conf.d/default.conf
COPY --from=web /src/dist /usr/share/nginx/html
RUN chmod -R a+rX /usr/share/nginx/html
EXPOSE 80
HEALTHCHECK --interval=25s --timeout=4s CMD wget -q -O - http://127.0.0.1/healthz || exit 1
