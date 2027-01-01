// the gateway: an MCP server in front of your MCP tool servers
import http from 'node:http';
import { timingSafeEqual } from 'node:crypto';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { ListToolsRequestSchema, CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { sha256 } from '../src/receipt.js';
import { decide } from './policy.js';
import { ReceiptLog, gatewayKey } from './receipts.js';

export const version = '0.2.1';
const sep = '__';

// connect to every upstream and collect its tools under "<upstream>__<tool>"
export async function connectUpstreams(cfg, log) {
  const upstreams = {};
  const tools = new Map();
  for (const [name, u] of Object.entries(cfg.upstreams)) {
    const client = new Client({ name: 'agent-gate', version });
    const transport = u.command
      ? new StdioClientTransport({ command: u.command, args: u.args, env: { ...process.env, ...u.env }, stderr: 'inherit' })
      : new StreamableHTTPClientTransport(new URL(u.url), { requestInit: { headers: u.headers } });
    await client.connect(transport);
    upstreams[name] = client;
    let cursor;
    do {
      const page = await client.listTools(cursor ? { cursor } : {});
      for (const t of page.tools) {
        const exposed = u.prefix ? `${name}${sep}${t.name}` : t.name;
        if (tools.has(exposed)) throw new Error(`two upstreams both offer a tool named ${exposed}; turn prefix back on`);
        tools.set(exposed, { upstream: name, name: t.name, def: { ...t, name: exposed } });
      }
      cursor = page.nextCursor;
    } while (cursor);
    log(`agent-gate: upstream ${name} connected, ${[...tools.values()].filter(t => t.upstream === name).length} tools`);
  }
  return { upstreams, tools };
}

export async function createGateway(cfg, { env = process.env, log = console.error } = {}) {
  const key = await gatewayKey(env, cfg.receipts.dir, log);
  const policySha256 = await sha256(cfg.text);
  const receipts = new ReceiptLog(cfg.receipts.dir, key, cfg.policy, policySha256, cfg.receipts.args);
  const { upstreams, tools } = await connectUpstreams(cfg, log);
  const sessions = new Map();
  const stats = { allow: 0, deny: 0, hold: 0, errors: 0 };

  // keep the most recent sessions only, so a flood of session ids can't fill memory
  const counters = s => {
    let c = sessions.get(s);
    if (c) { sessions.delete(s); sessions.set(s, c); return c; }
    c = { calls: 0, perRule: {} };
    sessions.set(s, c);
    if (sessions.size > 10000) sessions.delete(sessions.keys().next().value);
    return c;
  };

  async function callTool(session, toolName, args = {}) {
    const c = counters(session);
    const found = tools.get(toolName);
    const d = found
      ? decide(cfg, toolName, args, c)
      : { decision: 'deny', rule: 'unknown', reason: `no upstream offers a tool named ${toolName}` };
    c.calls++;
    stats[d.decision]++;
    const signed = await receipts.decision({ session, tool: toolName, args, ...d });
    log(`agent-gate: ${d.decision} ${toolName} (${d.rule}) seq=${signed.receipt.seq}`);
    const meta = { 'agent-gate': { decision: d.decision, rule: d.rule, receipt_seq: signed.receipt.seq, receipt_sha256: signed.receipt_sha256 } };
    if (d.decision !== 'allow') {
      const word = d.decision === 'hold' ? 'Held for a person by Agent Gate' : 'Blocked by Agent Gate';
      return { isError: true, content: [{ type: 'text', text: `${word} (rule ${d.rule}): ${d.reason}` }], _meta: meta };
    }
    c.perRule[d.rule] = (c.perRule[d.rule] || 0) + 1;
    try {
      const result = await upstreams[found.upstream].callTool({ name: found.name, arguments: args });
      await receipts.result({ session, tool: toolName, decisionSeq: signed.receipt.seq, result });
      return { ...result, _meta: { ...(result._meta || {}), ...meta } };
    } catch (e) {
      stats.errors++;
      await receipts.result({ session, tool: toolName, decisionSeq: signed.receipt.seq, error: e.message });
      return { isError: true, content: [{ type: 'text', text: `Tool failed: ${e.message}` }], _meta: meta };
    }
  }

  function mcpServer(session) {
    const server = new Server({ name: 'agent-gate', version }, { capabilities: { tools: {} } });
    server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [...tools.values()].map(t => t.def) }));
    server.setRequestHandler(CallToolRequestSchema, async req => callTool(session, req.params.name, req.params.arguments ?? {}));
    return server;
  }

  const info = { name: 'agent-gate', version, kid: key.kid, publicJwk: key.publicJwk, policy: cfg.policy, policy_sha256: policySha256, receipts: receipts.file };

  async function close() {
    for (const c of Object.values(upstreams)) await c.close().catch(() => {});
  }

  return { callTool, mcpServer, info, stats, tools, receipts, close };
}

// one process, one agent, over stdin/stdout
export async function serveStdio(gw) {
  await gw.mcpServer('stdio').connect(new StdioServerTransport());
}

// streamable HTTP on /mcp, stateless: a new MCP server per request, shared upstreams
export function serveHttp(gw, { host = '0.0.0.0', port = 8080, apiKey, trustSessionHeader = false, maxInFlight = 64, log = console.error } = {}) {
  let inFlight = 0;
  const keyBuf = apiKey ? Buffer.from(apiKey) : null;
  const authorised = req => {
    if (!keyBuf) return true;
    const got = Buffer.from((req.headers.authorization || '').replace(/^Bearer\s+/i, ''));
    return got.length === keyBuf.length && timingSafeEqual(got, keyBuf);
  };
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://x');
    const json = (code, body) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
    try {
      if (url.pathname === '/healthz') return json(200, { ok: true });
      if (url.pathname === '/.well-known/agent-gate.json') {
        const { receipts, ...pub } = gw.info;
        return json(200, pub);
      }
      if (url.pathname === '/metrics') {
        res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4' });
        return res.end(Object.entries(gw.stats).map(([k, v]) => `agent_gate_calls_total{decision="${k}"} ${v}`).join('\n') + '\n');
      }
      if (url.pathname !== '/mcp') return json(404, { error: 'not found' });
      if (!authorised(req)) return json(401, { error: 'missing or wrong bearer token' });
      if (req.method !== 'POST') return json(405, { error: 'this gateway is stateless; use POST' });
      if (inFlight >= maxInFlight) return json(503, { error: 'busy, try again' });
      inFlight++;
      res.on('close', () => { inFlight--; });
      const chunks = [];
      let size = 0;
      for await (const ch of req) {
        size += ch.length;
        if (size > 1_000_000) return json(413, { error: 'request body over 1 MB' });
        chunks.push(ch);
      }
      let body;
      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { return json(400, { error: 'body is not JSON' }); }
      // the header is set by the caller, so it only splits limits when the config says to trust it
      const session = trustSessionHeader ? String(req.headers['x-agent-session'] || 'default').slice(0, 128) : 'default';
      const mcp = gw.mcpServer(session);
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
      res.on('close', () => { transport.close(); mcp.close(); });
      await mcp.connect(transport);
      await transport.handleRequest(req, res, body);
    } catch (e) {
      log(`agent-gate: request failed: ${e.message}`);
      if (!res.headersSent) json(500, { error: 'internal error' });
    }
  });
  return new Promise(resolve => server.listen(port, host, () => {
    log(`agent-gate: listening on http://${host}:${server.address().port}/mcp (key ${gw.info.kid})`);
    resolve(server);
  }));
}
