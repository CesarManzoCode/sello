# The Next.js app of sello client nextjs (clients/nextjs), built with the
# frozen lockfile and served by next start on the port it publishes. Build
# context: clients/nextjs.
FROM node:26.13.0-slim
ENV NEXT_TELEMETRY_DISABLED=1
WORKDIR /app
RUN npm install --global pnpm@11.25.0
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY history.ts proxy.ts ./
COPY app ./app
RUN pnpm build
ENV SELLO_HISTORY_DIR=/sello
EXPOSE 53001
CMD ["node_modules/.bin/next", "start", "--port", "53001", "--hostname", "0.0.0.0"]
