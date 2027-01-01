#!/usr/bin/env node
// agent-gate serve | check | verify | keygen
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import { parseArgs } from 'node:util';
import { loadConfig } from './config.js';
import { createGateway, serveHttp, serveStdio, version } from './server.js';
import { verifyLog } from './receipts.js';
import { toB64, loadKey, sha256 } from '../src/receipt.js';

const help = `agent-gate ${version}

  agent-gate serve  --config gate.yaml [--stdio] [--port 8080] [--host 0.0.0.0] [--insecure]
  agent-gate check  --config gate.yaml
  agent-gate verify receipts.jsonl (--key key.json | --url http://gateway:8080) [--config gate.yaml]
  agent-gate keygen

Environment: GATE_SIGNING_KEY or GATE_SIGNING_KEY_FILE, GATE_API_KEY or GATE_API_KEY_FILE, GATE_CONFIG, GATE_INSECURE=1.`;

const fileOrEnv = (env, name) => env[`${name}_FILE`] ? readFileSync(env[`${name}_FILE`], 'utf8').trim() : env[name];

async function main(argv) {
  const [cmd, ...rest] = argv;
  const { values, positionals } = parseArgs({
    args: rest, allowPositionals: true,
    options: { config: { type: 'string' }, stdio: { type: 'boolean' }, insecure: { type: 'boolean' }, port: { type: 'string' }, host: { type: 'string' }, key: { type: 'string' }, url: { type: 'string' } },
  });
  const configPath = values.config || process.env.GATE_CONFIG;

  if (cmd === 'serve') {
    if (!configPath) throw new Error('--config is required');
    const cfg = loadConfig(configPath);
    const gw = await createGateway(cfg);
    if (values.stdio) return serveStdio(gw);
    const port = Number(values.port || process.env.PORT || 8080);
    const host = values.host || process.env.HOST || '0.0.0.0';
    const apiKey = fileOrEnv(process.env, 'GATE_API_KEY');
    const loopback = ['127.0.0.1', 'localhost', '::1'].includes(host);
    if (!apiKey && !loopback) {
      if (!values.insecure && process.env.GATE_INSECURE !== '1') {
        await gw.close();
        throw new Error('GATE_API_KEY is not set. Set it, bind to 127.0.0.1, or pass --insecure if something else in front already checks callers');
      }
      console.error('agent-gate: warning: no GATE_API_KEY; anyone who can reach this port can call your tools');
    }
    const server = await serveHttp(gw, { host, port, apiKey, trustSessionHeader: cfg.trust_session_header });
    const stop = async () => { server.close(); await gw.close(); process.exit(0); };
    process.on('SIGTERM', stop); process.on('SIGINT', stop);
    return;
  }
  if (cmd === 'check') {
    if (!configPath) throw new Error('--config is required');
    const cfg = loadConfig(configPath);
    console.log(`config ok: policy ${cfg.policy}, default ${cfg.default}, ${cfg.rules.length} rules, upstreams: ${Object.keys(cfg.upstreams).join(', ')}`);
    console.log(`policy sha256: ${await sha256(cfg.text)}`);
    for (const r of cfg.rules) console.log(`  ${r.id.padEnd(10)} ${r.decision.padEnd(5)} ${r.tool}${Object.keys(r.when).length ? ' when ' + JSON.stringify(r.when) : ''}`);
    return;
  }
  if (cmd === 'verify') {
    const file = positionals[0];
    if (!file) throw new Error('give the receipts file');
    let pub;
    if (values.key) pub = JSON.parse(readFileSync(values.key, 'utf8'));
    else if (values.url) pub = await (await fetch(new URL('/.well-known/agent-gate.json', values.url))).json();
    else throw new Error('give --key or --url');
    // only check the policy hash when a policy file is named on the command line
    const policySha256 = values.config ? await sha256(loadConfig(values.config).text) : undefined;
    const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean);
    const r = await verifyLog(lines, { publicJwk: pub.publicJwk, kid: pub.kid, policySha256 });
    console.log(`${r.ok ? 'VALID' : 'INVALID'}: ${r.receipts} receipts, allow ${r.counts.allow || 0}, deny ${r.counts.deny || 0}, hold ${r.counts.hold || 0}, results ${r.counts.result}`);
    for (const p of r.problems) console.log('  ' + p);
    process.exitCode = r.ok ? 0 : 1;
    return;
  }
  if (cmd === 'keygen') {
    const seed = webcrypto.getRandomValues(new Uint8Array(32));
    const key = await loadKey(seed);
    console.error(`key id ${key.kid}. Keep the line below secret (GATE_SIGNING_KEY).`);
    console.log(toB64(seed));
    return;
  }
  console.log(help);
  if (cmd && cmd !== 'help' && cmd !== '--help') process.exitCode = 2;
}

main(process.argv.slice(2)).catch(e => { console.error(`agent-gate: ${e.message}`); process.exit(1); });
