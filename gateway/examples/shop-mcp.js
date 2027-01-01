#!/usr/bin/env node
// a small MCP tool server for trying the gateway: a fake shop with four tools
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ListToolsRequestSchema, CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const orders = { '1042': { total: 40, customer: 'C-100' }, '1044': { total: 240, customer: 'C-100' }, '1051': { total: 25, customer: 'C-200' } };
const obj = (props, req) => ({ type: 'object', properties: props, required: req, additionalProperties: false });
const tools = [
  { name: 'lookup_order', description: 'Look up an order by ID.', inputSchema: obj({ order_id: { type: 'string' }, customer_id: { type: 'string' } }, ['order_id', 'customer_id']) },
  { name: 'refund_order', description: 'Refund an order.', inputSchema: obj({ order_id: { type: 'string' }, customer_id: { type: 'string' }, amount_usd: { type: 'number' } }, ['order_id', 'customer_id', 'amount_usd']) },
  { name: 'send_email', description: 'Send an email.', inputSchema: obj({ to: { type: 'string' }, body: { type: 'string' } }, ['to', 'body']) },
  { name: 'export_customers', description: 'Export all customers.', inputSchema: obj({}, []) },
];

const server = new Server({ name: 'demo-shop', version: '0.1.0' }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }));
server.setRequestHandler(CallToolRequestSchema, async ({ params: { name, arguments: a = {} } }) => {
  const text = t => ({ content: [{ type: 'text', text: t }] });
  if (name === 'lookup_order') return text(JSON.stringify(orders[a.order_id] || null));
  if (name === 'refund_order') return text(`refunded $${a.amount_usd} on order ${a.order_id}`);
  if (name === 'send_email') return text(`sent to ${a.to}`);
  if (name === 'export_customers') return text('C-100,C-200,C-300');
  return { isError: true, ...text(`unknown tool ${name}`) };
});
await server.connect(new StdioServerTransport());
