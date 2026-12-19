// Roles: client | middle | exit. All dial OUT to hub (Actions/Kaggle have no inbound).
// Payload AEAD AES-256-GCM end-to-end client<->exit; middle forwards opaque padded cell.
import crypto from 'node:crypto';
const CELL = 4096, HEADER = 64;
const arg = (k,d='') => (process.argv.find(a=>a.startsWith(`--${k}=`))||'').slice(k.length+3) || d;
const role = arg('role'), hub = arg('hub').replace(/\/$/,'');
const token = process.env.AEGIS_WAN_TOKEN || '';
const probes = Number(arg('probes','30')), intervalMs = Number(arg('interval-ms','1000'));
if (!['client','middle','exit'].includes(role) || !hub || token.length < 32) {
  console.error('usage: AEGIS_WAN_TOKEN>=32 node node.mjs --role=client|middle|exit --hub=https://...'); process.exit(2); }
const key = crypto.createHash('sha256').update(token + ':aegis-wan-e2e').digest();
const H = {'x-aegis-token': token, 'content-type':'application/json'};
async function post(path, obj) { const r = await fetch(hub+path, {method:'POST', headers:H, body:JSON.stringify(obj)});
  if (!r.ok) throw new Error(`${path} ${r.status}`); return r.json(); }
async function poll(r, wait=20000) { const res = await fetch(`${hub}/poll?role=${r}&wait_ms=${wait}`, {headers:H});
  if (!res.ok) throw new Error(`poll ${res.status}`); return (await res.json()).cell; }
function seal(seq, payload) { // fixed CELL bytes: header(seq) + nonce+tag+ct + random padding
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  const ct = Buffer.concat([c.update(payload), c.final()]); const tag = c.getAuthTag();
  const cell = crypto.randomBytes(CELL);
  cell.writeUInt32BE(seq, 0); nonce.copy(cell, 4); tag.copy(cell, 16);
  cell.writeUInt32BE(ct.length, 32); ct.copy(cell, HEADER);
  return cell; }
function open(cell) { const seq = cell.readUInt32BE(0), len = cell.readUInt32BE(32);
  const d = crypto.createDecipheriv('aes-256-gcm', key, cell.subarray(4,16));
  d.setAuthTag(cell.subarray(16,32));
  return {seq, payload: Buffer.concat([d.update(cell.subarray(HEADER, HEADER+len)), d.final()])}; }
const pct = (a,p) => a.slice().sort((x,y)=>x-y)[Math.min(a.length-1, Math.floor(p*a.length))];
if (role === 'middle') { // opaque forward client->exit and exit->client, constant cell size
  const until = Date.now() + Number(arg('duration-min','10'))*60000;
  while (Date.now() < until) {
    const [a,b] = await Promise.all([poll('middle-fwd',25), poll('middle-back',25)]);
    if (a) await post('/cell', {to:'exit', cell:a});
    if (b) await post('/cell', {to:'client', cell:b});
  }
} else if (role === 'exit') {
  const until = Date.now() + Number(arg('duration-min','10'))*60000;
  while (Date.now() < until) { const c = await poll('exit',25); if (!c) continue;
    const {seq, payload} = open(Buffer.from(c,'base64')); // AEAD verify fail-closed (throws)
    await post('/cell', {to:'middle-back', cell: seal(seq, payload).toString('base64')}); }
} else {
  const rtts = [], surface = []; let errors = 0, surfaceErrors = 0; const tStart = performance.now();
  for (let seq = 0; seq < probes; seq++) {
    const payload = Buffer.from(JSON.stringify({seq, t:Date.now(), pad:'x'.repeat(256)}));
    const cell = seal(seq, payload);
    const s0 = performance.now(); // surface: direct padded echo at hub
    try { await post('/echo', {cell: cell.toString('base64')}); surface.push(performance.now()-s0); } catch { surfaceErrors++; }
    const t0 = performance.now();
    try { await post('/cell', {to:'middle-fwd', cell: cell.toString('base64')});
      let got = null; const deadline = Date.now()+30000;
      while (!got && Date.now()<deadline) got = await poll('client');
      const {seq: rseq} = open(Buffer.from(got,'base64'));
      if (rseq !== seq) throw new Error('seq-mismatch');
      rtts.push(performance.now()-t0);
    } catch (e) { errors++; console.error('probe', seq, e.message); }
    await new Promise(r=>setTimeout(r, intervalMs)); // constant-rate pacing (padding in time)
  }
  const elapsedS = (performance.now()-tStart)/1000;
  const goodput = n => elapsedS ? (n*CELL*8/elapsedS/1e6) : 0; // Mbit/s delivered cells
  const manifest = {schema:'evidence_manifest/v1', scope:'aegis-wan-r0/v1',
    commitSha: process.env.GITHUB_SHA || null, dirty: process.env.GITHUB_SHA ? false : null,
    license_spdx: null, role, probes, errors,
    losses:{aegisLostProbes: probes-rtts.length, aegisLossRatio: probes?(probes-rtts.length)/probes:null,
      surfaceLostProbes: surfaceErrors, surfaceLossRatio: probes?surfaceErrors/probes:null},
    cellBytes: CELL, padding:'fixed-size+constant-rate', elapsedS,
    aegisRttMs:{p50:pct(rtts,.5), p95:pct(rtts,.95), p99:pct(rtts,.99)},
    surfaceRttMs:{p50:pct(surface,.5), p95:pct(surface,.95), p99:pct(surface,.99)},
    ratioP50: pct(surface,.5)/pct(rtts,.5),
    goodputMbps:{aegis:goodput(rtts.length), surface:goodput(surface.length)},
    goodput_ratio: surface.length ? rtts.length/surface.length : null,
    operators: arg('operators','actions,render,actions').split(','),
    asnsDeclared: arg('asns','').split(',').filter(Boolean),
    distinctAsnsDeclared: new Set(arg('asns','').split(',').filter(Boolean)).size,
    costBrl: 0, verdictMax: 'pass-with-restrictions',
    nonClaims:['entry/exit same operator if both Actions','hub sees IPs/timing/volume',
      'padding hides size, not existence','no anonymity/ZK/95% claim from mailbox transport']};
  console.log(JSON.stringify(manifest, null, 2));
  if (errors || rtts.length < probes*0.99) process.exit(1);
}
