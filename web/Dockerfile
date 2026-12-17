FROM node:26-alpine AS build
WORKDIR /app
# Kit 3 validates every env schema during the build's route analysis. Dynamic private env
# values are read at runtime, not inlined, so a build-only placeholder is supplied to the
# build command (the runtime stage sets no SESSION_SECRET; startup fails without it).
COPY package.json package-lock.json ./
RUN npm ci --registry=https://registry.npmjs.org/
COPY . .
RUN SESSION_SECRET=build-time-session-secret-placeholder KEYCLOAK_CLIENT_SECRET=build-time-keycloak-client-secret-placeholder npm run build && npm prune --omit=dev

FROM node:26-alpine
WORKDIR /app
ENV NODE_ENV=production PORT=3000 HOST=0.0.0.0
# Source uploads are gzip tar archives up to 32 MiB; adapter-node defaults to 512K.
ENV BODY_SIZE_LIMIT=36M
COPY --from=build /app/build ./build
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/package.json ./package.json
USER node
EXPOSE 3000
# Shell form: the probe reads the PORT the container runs on, not a baked-in 3000.
HEALTHCHECK --interval=30s --timeout=3s CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "build"]
