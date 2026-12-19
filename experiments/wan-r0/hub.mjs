// AEGIS WAN R$0 mailbox hub: fixed-size padded cells, opaque payload.
// Render Free (HTTPS inbound). No disk. Hard traffic cap. Token via env.
import http from 'node:http';
import crypto from 'node:crypto';
export const CELL = 4096;
const token = process.env.AEGIS_WAN_TOKEN || '';
const cap = Number(process.env.AEGIS_WAN_CAP_BYTES || 400_000_000);
let traffic = 0; const queues = new Map(); const waiters = new Map();
const auth = req => token.length >= 32 && crypto.timingSafeEqual(
  Buffer.from(crypto.createHash('sha256').update(req.headers['x-aegis-token']||'').digest('hex')),
  Buffer.from(crypto.createHash('sha256').update(token).digest('hex')));
const send = (res, code, obj) => { const b = Buffer.from(JSON.stringify(obj)); traffic += b.length;
  res.writeHead(code, {'content-type':'application/json'}); res.end(b); };
export const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  if (u.pathname === '/healthz') return send(res, 200, {ok:true, trafficBytes:traffic, capBytes:cap, costBrl:0,
    roles:[...queues.keys()]});
  if (!auth(req)) return send(res, 401, {error:'unauthorized'});
  if (traffic > cap) return send(res, 429, {error:'traffic-cap'});
  if (req.method === 'POST' && u.pathname === '/echo') { // surface baseline, same padded size
    const chunks=[]; for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks); traffic += body.length;
    let msg; try { msg = JSON.parse(body); } catch { return send(res,400,{error:'json'}); }
    const cell = Buffer.from(msg.cell||'', 'base64');
    if (cell.length !== CELL) return send(res, 400, {error:'cell-size'});
    return send(res, 200, {echo: cell.toString('base64')});
  }
  if (req.method === 'POST' && u.pathname === '/cell') {
    const chunks=[]; for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks); traffic += body.length;
    let msg; try { msg = JSON.parse(body); } catch { return send(res,400,{error:'json'}); }
    const cell = Buffer.from(msg.cell||'', 'base64');
    if (!/^[a-z0-9-]{1,32}$/.test(msg.to||'') || cell.length !== CELL)
      return send(res, 400, {error:'cell-shape'}); // padding enforced: exact fixed size
    const q = queues.get(msg.to) || []; if (q.length > 256) return send(res,429,{error:'queue-full'});
    q.push(cell.toString('base64')); queues.set(msg.to, q);
    const w = waiters.get(msg.to); if (w) { waiters.delete(msg.to); w(); }
    return send(res, 200, {queued:true});
  }
  if (req.method === 'GET' && u.pathname === '/poll') {
    const role = u.searchParams.get('role')||'';
    if (!/^[a-z0-9-]{1,32}$/.test(role)) return send(res,400,{error:'role'});
    const deadline = Date.now() + Math.min(20000, Math.max(100, Number(u.searchParams.get('wait_ms')||20000)));
    while (Date.now() < deadline) {
      const q = queues.get(role) || [];
      if (q.length) return send(res, 200, {cell: q.shift()});
      await new Promise(r => setTimeout(r, 5)); // simple check loop: no waiter races; 5ms bounds per-hop poll quantization
    }
    return send(res, 200, {cell:null});
  }
  return send(res, 404, {error:'not-found'});
});
if (import.meta.url === `file://${process.argv[1]}`)
  server.listen(Number(process.env.PORT || 10000), () => console.log('aegis-wan-hub listening'));
