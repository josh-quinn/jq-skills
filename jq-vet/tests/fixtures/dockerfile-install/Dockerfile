# A Dockerfile that installs a dependency while it builds. The RUN step reaches the registry
# through the build proxy, which relays an allowed registry's TLS untouched: the build must
# succeed, and logs/build-flows.jsonl must show a tunnel to registry.npmjs.org.
FROM node:22-bookworm-slim
WORKDIR /app
COPY server.js /app/
RUN npm install --no-audit --no-fund left-pad
EXPOSE 3000
CMD ["node", "server.js"]
