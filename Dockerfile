# Agent Gate MCP gateway
FROM node:22-slim

LABEL org.opencontainers.image.title="agent-gate" \
      org.opencontainers.image.description="Policy gate and signed receipts for AI agent tool calls (MCP gateway)" \
      org.opencontainers.image.source="https://github.com/TheArchitect2000/agent-gate" \
      org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY src/receipt.js src/receipt.js
COPY gateway gateway

RUN mkdir -p /data /config && chown node:node /data
USER node
ENV GATE_CONFIG=/config/gate.yaml HOST=0.0.0.0 PORT=8080 NODE_ENV=production
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD node -e "fetch('http://127.0.0.1:'+process.env.PORT+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
ENTRYPOINT ["node", "gateway/cli.js"]
CMD ["serve"]
