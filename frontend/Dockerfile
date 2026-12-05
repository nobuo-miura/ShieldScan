# vite の出力は静的ファイルでアーキに依存しないため、ビルドステージは
# ビルドホスト側で動かす。エミュレーション下で npm ci を走らせずに済む。
FROM --platform=$BUILDPLATFORM node:24-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

# 1.31 系は mainline。安定版ライン（偶数マイナー）の最新を使う。
FROM nginx:1.30.8-alpine
COPY --from=builder /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
