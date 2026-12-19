// Roles: client | middle | exit. All dial OUT to hub (Actions/Kaggle have no inbound).
// Payload AEAD AES-256-GCM client<->exit; middle forwards the padded cell without
// opening it, BUT the key is derived from the shared token every role holds, so a
// curious middle could decrypt: AEAD here protects vs hub/network, not vs middle.
import crypto from 'node:crypto';
import fs from 'node:fs';
const CELL = 4096, HEADER = 64;
const arg = (k,d='') => (process.argv.find(a=>a.startsWith(`--${k}=`))||'').slice(k.length+3) || d;
const role = arg('role'), hub = arg('hub').replace(/\/$/,'');
const token = process.env.AEGIS_WAN_TOKEN || '';
const probes = Number(arg('probes','30')), intervalMs = Number(arg('interval-ms','1000'));
const probeTimeoutMs = Number(arg('probe-timeout-ms','30000'));
// Queue names are run-scoped: the hub is persistent, so an unscoped queue lets a
// stale cell from a previous run poison the next run's first probe. All jobs of
// one workflow run share GITHUB_RUN_ID; local runs pass --run-id.
const runId = arg('run-id', process.env.GITHUB_RUN_ID || 'local');
const q = name => `${name}-${runId}`;
if (!['client','middle','exit'].includes(role) || !hub || token.length < 32
    || !/^[a-z0-9-]{1,16}$/.test(runId)
    || !Number.isInteger(probes) || probes < 1 || probes > 1000
    || !(intervalMs >= 0 && intervalMs <= 60000)
    || !(probeTimeoutMs >= 100 && probeTimeoutMs <= 120000)) {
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
const pct = (a,p) => a.length ? a.slice().sort((x,y)=>x-y)[Math.max(0, Math.ceil(p*a.length)-1)] : null; // nearest-rank
const sleep = ms => new Promise(r=>setTimeout(r,ms));
if (role === 'middle') { // opaque forward, constant cell size; independent long-poll
  // loops per direction: a shared Promise.all poll would delay forwarding until
  // BOTH polls return, and short polls quantize RTT to the hub clamp (100ms).
  const until = Date.now() + Number(arg('duration-min','10'))*60000;
  const fwd = async (from, to) => { while (Date.now() < until) {
    try { const c = await poll(q(from), 5000); if (c) await post('/cell', {to:q(to), cell:c}); }
    catch (e) { console.error('middle', from, e.message); await sleep(250); } } };
  await Promise.all([fwd('middle-fwd','exit'), fwd('middle-back','client')]);
} else if (role === 'exit') {
  const until = Date.now() + Number(arg('duration-min','10'))*60000;
  while (Date.now() < until) { try { const c = await poll(q('exit'),5000); if (!c) continue;
    let opened; try { opened = open(Buffer.from(c,'base64')); } // AEAD verify fail-closed per cell
    catch { console.error('exit: dropping undecryptable cell'); continue; } // one bad cell must not kill the run
    await post('/cell', {to:q('middle-back'), cell: seal(opened.seq, opened.payload).toString('base64')});
  } catch (e) { console.error('exit', e.message); await sleep(250); } }
} else {
  const rtts = [], surface = []; let errors = 0, surfaceErrors = 0, discardedStale = 0, discardedInvalid = 0; const tStart = performance.now();
  for (let seq = 0; seq < probes; seq++) {
    const payload = Buffer.from(JSON.stringify({seq, t:Date.now(), pad:'x'.repeat(256)}));
    const cell = seal(seq, payload);
    const s0 = performance.now(); // surface: direct padded echo at hub
    try { await post('/echo', {cell: cell.toString('base64')}); surface.push(performance.now()-s0); } catch { surfaceErrors++; }
    const t0 = performance.now();
    try { await post('/cell', {to:q('middle-fwd'), cell: cell.toString('base64')});
      const deadline = Date.now()+probeTimeoutMs; let done = false;
      while (!done && Date.now()<deadline) {
        const got = await poll(q('client'), Math.max(100, deadline-Date.now()));
        if (!got) continue;
        let rseq; try { rseq = open(Buffer.from(got,'base64')).seq; }
        catch { discardedInvalid++; continue; } // drop garbage, keep waiting for our reply
        if (rseq !== seq) { discardedStale++; continue; } // late reply to an earlier probe: not a cascade
        done = true;
      }
      if (!done) throw new Error('probe-timeout');
      rtts.push(performance.now()-t0);
    } catch (e) { errors++; console.error('probe', seq, e.message); }
    await new Promise(r=>setTimeout(r, intervalMs)); // constant-rate pacing (padding in time)
  }
  const elapsedS = (performance.now()-tStart)/1000;
  const goodput = n => elapsedS ? (n*CELL*8/elapsedS/1e6) : 0; // Mbit/s delivered cells
  const manifest = {schema:'evidence_manifest/v1', scope:'aegis-wan-r0/v1',
    commitSha: process.env.GITHUB_SHA || null, dirty: process.env.GITHUB_SHA ? false : null,
    license_spdx: null, role, runId, probes, errors, discardedStale, discardedInvalid, probeTimeoutMs,
    losses:{aegisLostProbes: probes-rtts.length, aegisLossRatio: probes?(probes-rtts.length)/probes:null,
      surfaceLostProbes: surfaceErrors, surfaceLossRatio: probes?surfaceErrors/probes:null},
    cellBytes: CELL, padding:'fixed-size+constant-rate', elapsedS, intervalMs,
    samples:{aegis:rtts.length, surface:surface.length},
    percentileMethod:'nearest-rank ceil(p*n); at n=30 p50=15th, p95=29th (2nd max), p99=max (weak tail estimate)',
    aegisRttMs:{p50:pct(rtts,.5), p95:pct(rtts,.95), p99:pct(rtts,.99)},
    surfaceRttMs:{p50:pct(surface,.5), p95:pct(surface,.95), p99:pct(surface,.99)},
    ratioP50: (pct(surface,.5) && pct(rtts,.5)) ? pct(surface,.5)/pct(rtts,.5) : null,
    // Pacing-limited by construction: elapsed includes intervalMs sleep per probe
    // plus the serial surface echo, so this is delivered-cells/time under the
    // constant-rate schedule, NOT link capacity. Ratio reduces to count ratio.
    goodputMbps:{aegis:goodput(rtts.length), surface:goodput(surface.length)},
    goodputNote:'pacing-limited (intervalMs sleep + serial surface echo in elapsed); not capacity',
    goodput_ratio: surface.length ? rtts.length/surface.length : null,
    operators: arg('operators','actions,render,actions').split(','),
    topologyNote:'operators/asns are declared inputs, not measured; hub is an extra observer, middle/exit run where dispatched',
    asnsDeclared: arg('asns','').split(',').filter(Boolean),
    distinctAsnsDeclared: new Set(arg('asns','').split(',').filter(Boolean)).size,
    costBrl: 0, verdictMax: 'pass-with-restrictions',
    nonClaims:['entry/exit same operator if both Actions','hub sees IPs/timing/volume',
      'middle holds the shared token-derived key and could decrypt; AEAD is vs hub/network only',
      'padding hides size, not existence','no anonymity/ZK/95% claim from mailbox transport']};
  const text = JSON.stringify(manifest, null, 2);
  console.log(text);
  // Publish to the job summary so numbers are readable on the public run page;
  // artifact download requires auth, which hid run 50397219833 results.
  if (process.env.GITHUB_STEP_SUMMARY) {
    try { fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY,
      `## AEGIS WAN R0 manifest\n\n\`\`\`json\n${text}\n\`\`\`\n`); }
    catch (e) { console.error('WARN: could not publish manifest to GITHUB_STEP_SUMMARY:', e.message); }
  }
  if (errors || rtts.length < probes*0.99) process.exit(1);
}
