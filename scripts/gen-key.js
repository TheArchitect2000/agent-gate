// make a signing seed for GATE_SIGNING_KEY
//   node scripts/gen-key.js | npx wrangler pages secret put GATE_SIGNING_KEY
import { webcrypto } from 'node:crypto';
const seed = webcrypto.getRandomValues(new Uint8Array(32));
console.log(Buffer.from(seed).toString('base64'));
