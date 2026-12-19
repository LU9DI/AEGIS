// Loopback integration test: hub + middle + exit + client on 127.0.0.1.
// Phase 1 (happy): manifest carries p50/p95/p99, goodput, losses, samples,
//   honest non-claims, and is published to GITHUB_STEP_SUMMARY.
// Phase 2 (negative, loss): run-id with no middle/exit -> all probes lost,
//   exit 1, null percentiles/ratio, zero aegis goodput, surface still counted.
// Phase 3 (negative, garbage): undecryptable cells seeded into the exit and
//   client queues must be dropped, not kill the exit or cascade seq-mismatch.
// Phase 4 (negative, usage): --probes=0 is rejected (exit 2), no manifest.
// Run: node experiments/wan-r0/test-manifest.mjs
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert';

const dir = path.dirname(new URL(import.meta.url).pathname);
const token = 'test-token-0123456789-0123456789-ab'; // local fixture, not a secret
const port = 20000 + Math.floor(Math.random() * 20000);
const env = { ...process.env, AEGIS_WAN_TOKEN: token, PORT: String(port) };
delete env.GITHUB_RUN_ID; // run-ids below are explicit; do not inherit CI's
const summary = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'wan-')), 'summary.md');
const hub = `http://127.0.0.1:${port}`;
const H = { 'x-aegis-token': token, 'content-type': 'application/json' };
const procs = [];
const run = (file, args, extraEnv = {}) => {
  const p = spawn('node', [path.join(dir, file), ...args], { env: { ...env, ...extraEnv } });
  procs.push(p); return p;
};
const waitExit = p => new Promise((res, rej) => {
  let out = '', err = '';
  p.stdout.on('data', d => out += d); p.stderr.on('data', d => err += d);
  p.on('exit', code => res({ code, out, err })); p.on('error', rej);
});
const sleep = ms => new Promise(r => setTimeout(r, ms));
const seedGarbage = to => fetch(`${hub}/cell`, { method: 'POST', headers: H,
  body: JSON.stringify({ to, cell: Buffer.alloc(4096, 7).toString('base64') }) });
const client = (runId, extra = []) => waitExit(run('node.mjs',
  ['--role=client', `--hub=${hub}`, `--run-id=${runId}`, '--interval-ms=10',
   '--operators=local,local,local', '--asns=0,0,0', ...extra],
  { GITHUB_STEP_SUMMARY: summary }));

try {
  run('hub.mjs', []);
  for (let i = 0; ; i++) { // wait for hub instead of a fixed sleep
    try { if ((await fetch(`${hub}/healthz`)).ok) break; } catch {}
    if (i > 50) throw new Error('hub did not start');
    await sleep(100);
  }

  // Phase 1: happy path, 15 probes (n=5 p50 is warmup-dominated).
  run('node.mjs', ['--role=middle', `--hub=${hub}`, '--run-id=t1', '--duration-min=0.5']);
  run('node.mjs', ['--role=exit', `--hub=${hub}`, '--run-id=t1', '--duration-min=0.5']);
  await sleep(400);
  let { code, out, err } = await client('t1', ['--probes=15']);
  assert.equal(code, 0, `phase1 client exit ${code}: ${err}`);
  const m = JSON.parse(out);
  assert.equal(m.runId, 't1');
  assert.equal(m.errors, 0);
  assert.deepEqual(m.samples, { aegis: 15, surface: 15 });
  for (const k of ['p50', 'p95', 'p99']) {
    assert.equal(typeof m.aegisRttMs[k], 'number', `aegisRttMs.${k}`);
    assert.equal(typeof m.surfaceRttMs[k], 'number', `surfaceRttMs.${k}`);
  }
  assert.ok(m.aegisRttMs.p50 <= m.aegisRttMs.p95 && m.aegisRttMs.p95 <= m.aegisRttMs.p99);
  // No absolute loopback RTT assert: shared-host jitter dominates (surface p95
  // spikes too); p50 is reported, not gated. Quantization fix is structural
  // (independent long-poll loops), verified by the reported numbers in docs.
  assert.equal(m.losses.aegisLostProbes, 0);
  assert.equal(m.losses.aegisLossRatio, 0);
  assert.equal(m.losses.surfaceLostProbes, 0);
  assert.ok(m.goodputMbps.aegis > 0 && m.goodputMbps.surface > 0);
  assert.equal(m.goodput_ratio, 1);
  assert.ok(m.goodputNote.includes('pacing-limited'));
  assert.ok(m.percentileMethod.includes('p99=max'));
  assert.ok(m.nonClaims.some(s => s.includes('could decrypt')));
  assert.ok(m.nonClaims.some(s => s.includes('no anonymity/ZK/95%')));
  const published = fs.readFileSync(summary, 'utf8');
  assert.ok(published.includes('"aegisRttMs"') && published.includes('"goodputMbps"'),
    'manifest must be published to GITHUB_STEP_SUMMARY');
  console.log('phase1 happy: PASS', JSON.stringify(
    { aegisP50: +m.aegisRttMs.p50.toFixed(2), aegisP95: +m.aegisRttMs.p95.toFixed(2),
      aegisP99: +m.aegisRttMs.p99.toFixed(2), surfaceP50: +m.surfaceRttMs.p50.toFixed(2),
      goodputMbps: +m.goodputMbps.aegis.toFixed(3), samples: m.samples }));

  // Phase 2: loss negative control. Run-id t2 has no middle/exit (also proves
  // run-scoped queues: t1's live middle/exit must not serve t2).
  ({ code, out, err } = await client('t2', ['--probes=2', '--probe-timeout-ms=700']));
  assert.equal(code, 1, `phase2 client exit ${code}: ${err}`);
  const m2 = JSON.parse(out);
  assert.equal(m2.errors, 2);
  assert.deepEqual(m2.samples, { aegis: 0, surface: 2 });
  assert.deepEqual(m2.losses, { aegisLostProbes: 2, aegisLossRatio: 1,
    surfaceLostProbes: 0, surfaceLossRatio: 0 });
  assert.deepEqual(m2.aegisRttMs, { p50: null, p95: null, p99: null });
  assert.equal(m2.ratioP50, null);
  assert.equal(m2.goodputMbps.aegis, 0);
  assert.equal(m2.goodput_ratio, 0);
  console.log('phase2 loss negative: PASS', JSON.stringify(
    { errors: m2.errors, losses: m2.losses, elapsedS: +m2.elapsedS.toFixed(2) }));

  // Phase 3: garbage negative control. Seed undecryptable cells into the exit
  // and client queues of run t3 before its roles start.
  assert.ok((await seedGarbage('exit-t3')).ok);
  assert.ok((await seedGarbage('client-t3')).ok);
  run('node.mjs', ['--role=middle', `--hub=${hub}`, '--run-id=t3', '--duration-min=0.5']);
  const exit3 = run('node.mjs', ['--role=exit', `--hub=${hub}`, '--run-id=t3', '--duration-min=0.5']);
  await sleep(400);
  ({ code, out, err } = await client('t3', ['--probes=3']));
  assert.equal(code, 0, `phase3 client exit ${code}: ${err}`);
  const m3 = JSON.parse(out);
  assert.equal(m3.errors, 0);
  assert.deepEqual(m3.samples, { aegis: 3, surface: 3 });
  assert.ok(m3.discardedInvalid >= 1, 'garbage in client queue must be discarded+counted');
  assert.equal(exit3.exitCode, null, 'exit must survive an undecryptable cell');
  console.log('phase3 garbage negative: PASS', JSON.stringify(
    { samples: m3.samples, discardedInvalid: m3.discardedInvalid, discardedStale: m3.discardedStale }));

  // Phase 4: usage negative control.
  ({ code, out } = await client('t4', ['--probes=0']));
  assert.equal(code, 2, `phase4 client exit ${code}`);
  assert.ok(!out.includes('evidence_manifest'), 'probes=0 must not emit a manifest');
  console.log('phase4 probes=0 negative: PASS');
  console.log('wan-r0 manifest test: PASS (4 phases)');
} finally {
  for (const p of procs) p.kill('SIGKILL');
}
