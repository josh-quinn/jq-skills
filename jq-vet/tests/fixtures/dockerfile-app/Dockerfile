# A web target that installs a dependency when it starts. The build needs no network; the
# install runs in the target container, where the sandbox jail's proxy is the only exit.
FROM node:22-bookworm-slim
WORKDIR /app
COPY server.js /app/
EXPOSE 3000
CMD ["sh", "-c", "npm install --no-audit --no-fund left-pad && node server.js"]
