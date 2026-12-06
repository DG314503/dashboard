// Storage providers end to end against MOCK servers on 127.0.0.1 provided by
// `rclone serve` (WebDAV, S3, SFTP, FTP) and an append-only restic REST
// server. No real cloud account, credential or repository is used.
//   BACKUP_TEST_RESTIC=… BACKUP_TEST_RCLONE=… node --test test/backup-providers.test.js
'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const http = require('http');
const crypto = require('crypto');
const { spawn, spawnSync } = require('child_process');

const AGENT = path.resolve(__dirname, '..');
const FAKE = path.join(__dirname, 'fixtures', 'fake-docker.js');
const GUARD = path.join(__dirname, 'helpers', 'no-network.js').replace(/\\/g, '/');
const RESTIC = process.env.BACKUP_TEST_RESTIC || '';
const RCLONE = process.env.BACKUP_TEST_RCLONE || '';
const OPENSSL = spawnSync('openssl', ['version'], { encoding: 'utf-8' }).status === 0;
const SKIP = !RESTIC || !RCLONE || !fs.existsSync(RESTIC) || !fs.existsSync(RCLONE) ? 'set BACKUP_TEST_RESTIC and BACKUP_TEST_RCLONE to run provider tests' : false;
const TOKEN = crypto.randomBytes(16).toString('hex');
const LINK = crypto.randomUUID();
const isWin = process.platform === 'win32';

const freePort = () => new Promise(r => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });
const sleep = ms => new Promise(r => setTimeout(r, ms));
let root, port, api, src;
const servers = [];

// rclone serve sftp generates its host key in --cache-dir: a different cache
// directory = a different server identity.
async function serve(kind, args, readyPort, identity = 'a') {
  const p = spawn(RCLONE, ['serve', kind, ...args, '--config', path.join(root, 'empty-rclone.conf'), '--cache-dir', path.join(root, `cache-${kind}-${readyPort}-${identity}`)], { stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  p.stdout.on('data', d => { log += d; });
  p.stderr.on('data', d => { log += d; });
  servers.push(p);
  for (let i = 0; i < 100; i++) {
    const ok = await new Promise(r => { const s = net.connect(readyPort, '127.0.0.1', () => { s.end(); r(true); }); s.on('error', () => r(false)); });
    if (ok) return p;
    if (p.exitCode != null) throw new Error(`rclone serve ${kind} exited: ${log}`);
    await sleep(100);
  }
  throw new Error(`rclone serve ${kind} did not start: ${log}`);
}

function startApi() {
  const env = {
    PORT: String(port), AGENT_BIND_HOST: '127.0.0.1', AGENT_LOCAL_TOKEN: TOKEN, SERVER_ROOT: path.join(root, 'server'), AGENT_DATA_DIR: path.join(root, 'data'),
    AGENT_DOCKER_BIN: `"${process.execPath}" "${FAKE}"`, FAKE_DOCKER_STATE: path.join(root, 'docker'), HOME: path.join(root, 'home'), USERPROFILE: path.join(root, 'home'),
    NODE_OPTIONS: `--require "${GUARD}"`, STATS_SAMPLE_MS: '3600000', PATH: process.env.PATH, AGENT_RESTIC_BIN: RESTIC, AGENT_RCLONE_BIN: RCLONE,
    AGENT_BACKUP_SCHEDULER: 'false', AGENT_BACKUP_TOOLS_DIR: path.join(root, 'no-tools'),
  };
  for (const k of ['SystemRoot', 'windir', 'ComSpec', 'PATHEXT', 'TEMP', 'TMP']) if (process.env[k]) env[k] = process.env[k];
  return new Promise((resolve, reject) => {
    const p = spawn(process.execPath, [path.join(AGENT, 'server.js')], { env, stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
    let out = '';
    p.stdout.on('data', d => { out += d; });
    p.stderr.on('data', d => { out += d; });
    p.on('message', m => { if (m && m.type === 'ready') resolve(p); });
    p.on('exit', code => reject(new Error(`exited ${code}: ${out}`)));
    p.logs = () => out;
  });
}

function req(method, p, { body, stepUp = false } = {}) {
  return new Promise((resolve, reject) => {
    const h = { 'x-agent-local-token': TOKEN, 'x-agent-link-id': LINK };
    let data = null;
    if (body !== undefined || stepUp) {
      data = JSON.stringify({ ...(body || {}), _hub: { stepUp, userId: '1', email: 't@example.test' } });
      h['content-type'] = 'application/json'; h['content-length'] = Buffer.byteLength(data);
    }
    const r = http.request({ host: '127.0.0.1', port, method, path: p, headers: h }, res => {
      let t = ''; res.on('data', d => { t += d; }); res.on('end', () => { let j = null; try { j = JSON.parse(t); } catch {} resolve({ status: res.statusCode, json: j, text: t }); });
    });
    r.on('error', reject);
    if (data) r.write(data);
    r.end();
  });
}

async function waitOp(id, ms = 180_000) {
  const deadline = Date.now() + ms;
  for (;;) {
    const r = await req('GET', `/api/backup/operations/${id}`);
    if (r.json && ['succeeded', 'partial', 'failed', 'cancelled', 'interrupted', 'timed_out'].includes(r.json.status)) return r.json;
    if (Date.now() > deadline) throw new Error(`operation ${id} did not finish: ${JSON.stringify(r.json)}`);
    await sleep(200);
  }
}

// Create a destination, test it, back up the synthetic source to it, restore
// and compare. Returns { dest, snapshotId }.
async function roundTrip(name, destBody) {
  const d = await req('POST', '/api/backup/destinations', { body: { name, ...destBody } });
  assert.equal(d.status, 200, `${name}: ${d.text}`);
  const t = await req('POST', `/api/backup/destinations/${d.json.id}/test`, { body: {} });
  assert.equal(t.status, 200, t.text);
  assert.equal(t.json.ok, true, `${name} connection test: ${JSON.stringify(t.json)}`);
  const j = await req('POST', '/api/backup/jobs', { body: { name: `Job ${name}`, destinationIds: [d.json.id], sources: { paths: [src] }, method: { verify: 'full' }, retention: { mode: 'policy', keepLast: 3 } } });
  assert.equal(j.status, 200, j.text);
  const op = await waitOp((await req('POST', `/api/backup/jobs/${j.json.id}/run`, { body: {} })).json.id);
  assert.equal(op.status, 'succeeded', `${name}: ${JSON.stringify(op)}`);
  const target = path.join(root, 'restore', name.replace(/\W/g, '_'));
  const r = await waitOp((await req('POST', '/api/backup/restore', { body: { snapshotId: op.results[0].snapshotId, destinationId: d.json.id, target: { type: 'alternate', path: target }, conflict: 'skip' } })).json.id);
  assert.ok(['succeeded', 'partial'].includes(r.status), `${name} restore: ${JSON.stringify(r)}`);
  const restored = isWin ? path.join(target, src[0].toUpperCase(), src.slice(3)) : path.join(target, src);
  assert.equal(fs.readFileSync(path.join(restored, 'hello.txt'), 'utf-8'), 'provider round trip\n');
  assert.ok(fs.readFileSync(path.join(restored, 'random.bin')).equals(fs.readFileSync(path.join(src, 'random.bin'))));
  return { dest: d.json, job: j.json, snapshotId: op.results[0].snapshotId };
}

before(async () => {
  if (SKIP) return;
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-providers-'));
  for (const d of ['server', 'data', 'docker', 'home', 'restore', 'store/webdav', 'store/s3/bucket1', 'store/sftp', 'store/ftp', 'store/rest']) fs.mkdirSync(path.join(root, d), { recursive: true });
  fs.writeFileSync(path.join(root, 'empty-rclone.conf'), '');
  fs.writeFileSync(path.join(root, 'server', 'docker-compose.yml'), 'name: proj-prov\nservices: {}\n');
  src = path.join(root, 'source');
  fs.mkdirSync(src);
  fs.writeFileSync(path.join(src, 'hello.txt'), 'provider round trip\n');
  fs.writeFileSync(path.join(src, 'random.bin'), crypto.randomBytes(300 * 1024));
  port = await freePort();
  api = await startApi();
});
after(async () => {
  for (const s of servers) { try { s.kill(); } catch {} }
  if (api && api.exitCode == null) { if (isWin) spawnSync('taskkill', ['/pid', String(api.pid), '/T', '/F'], { stdio: 'ignore' }); else api.kill('SIGKILL'); }
  await sleep(500);
  if (root) { try { fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 }); } catch (err) { console.warn(`could not remove ${root}: ${err.code}`); } }
});

test('WebDAV: wrong password is reported without leaking it; correct one round-trips', { skip: SKIP }, async () => {
  const p = await freePort();
  await serve('webdav', [path.join(root, 'store', 'webdav'), '--addr', `127.0.0.1:${p}`, '--user', 'davuser', '--pass', 'dav-secret-123'], p);
  const bad = await req('POST', '/api/backup/destinations/test', { body: { type: 'webdav', name: 'x', config: { url: `http://127.0.0.1:${p}`, user: 'davuser', allowHttp: true }, secrets: { password: 'WRONG-pass-999' } } });
  assert.equal(bad.status, 200);
  assert.equal(bad.json.ok, false);
  assert.ok(!bad.text.includes('WRONG-pass-999'), 'password not echoed in the error');
  await roundTrip('WebDAV', { type: 'webdav', config: { url: `http://127.0.0.1:${p}`, user: 'davuser', allowHttp: true }, secrets: { password: 'dav-secret-123' }, remotePath: 'backups/server-a' });
  assert.ok(fs.existsSync(path.join(root, 'store', 'webdav', 'backups', 'server-a', 'config')), 'restic repository created under the remote directory only');
});

test('S3-compatible storage round-trips; storage files are encrypted at rest', { skip: SKIP }, async () => {
  const p = await freePort();
  await serve('s3', [path.join(root, 'store', 's3'), '--addr', `127.0.0.1:${p}`, '--auth-key', 'AKIDMOCKACCESS,mock-secret-key-xyz'], p);
  await roundTrip('S3', { type: 's3compat', config: { provider: 'Other', endpoint: `http://127.0.0.1:${p}`, bucket: 'bucket1', region: 'us-east-1', allowHttp: true }, secrets: { accessKeyId: 'AKIDMOCKACCESS', secretAccessKey: 'mock-secret-key-xyz' }, remotePath: 'srv1' });
  // Client-side encryption: no plaintext from the source appears in stored objects.
  const files = [];
  const walk = d => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const f = path.join(d, e.name); if (e.isDirectory()) walk(f); else files.push(f); } };
  walk(path.join(root, 'store', 's3', 'bucket1'));
  assert.ok(files.length > 3);
  for (const f of files) assert.ok(!fs.readFileSync(f).includes(Buffer.from('provider round trip')), `${f} contains plaintext`);
});

test('SFTP: host key must be confirmed; a changed key is refused', { skip: SKIP }, async () => {
  const p = await freePort();
  const server = await serve('sftp', [path.join(root, 'store', 'sftp'), '--addr', `127.0.0.1:${p}`, '--user', 'sftpuser', '--pass', 'sftp-secret-456'], p);
  const d = await req('POST', '/api/backup/destinations', { body: { type: 'sftp', name: 'SFTP', config: { host: '127.0.0.1', port: p, user: 'sftpuser' }, secrets: { password: 'sftp-secret-456' }, remotePath: 'repo' } });
  assert.equal(d.status, 200, d.text);
  const t = await req('POST', `/api/backup/destinations/${d.json.id}/test`, { body: {} });
  assert.equal(t.json.ok, false);
  assert.match(t.json.hostKey.fingerprint, /^SHA256:/);
  const run0 = await req('POST', '/api/backup/jobs', { body: { name: 'SFTP job', destinationIds: [d.json.id], sources: { paths: [src] }, retention: { mode: 'keep-all' } } });
  const blocked = await waitOp((await req('POST', `/api/backup/jobs/${run0.json.id}/run`, { body: {} })).json.id);
  assert.equal(blocked.status, 'failed', 'no backup before the host key is confirmed');
  assert.match(JSON.stringify(blocked.errors), /host key/i);
  const hk = await req('POST', `/api/backup/destinations/${d.json.id}/host-key`, { body: { hostKey: t.json.hostKey.line } });
  assert.equal(hk.status, 200, hk.text);
  const ok = await waitOp((await req('POST', `/api/backup/jobs/${run0.json.id}/run`, { body: {} })).json.id);
  assert.equal(ok.status, 'succeeded', JSON.stringify(ok));
  // Same address, different server key (interception) → refused.
  server.kill();
  await sleep(700);
  await serve('sftp', [path.join(root, 'store', 'sftp'), '--addr', `127.0.0.1:${p}`, '--user', 'sftpuser', '--pass', 'sftp-secret-456'], p, 'impostor');
  const mitm = await waitOp((await req('POST', `/api/backup/jobs/${run0.json.id}/run`, { body: {} })).json.id);
  assert.equal(mitm.status, 'failed', 'connection with a different host key must fail');
  assert.ok(!JSON.stringify(mitm).includes('sftp-secret-456'));
  // Replacing a pinned key needs step-up — through either route.
  const otherKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl';
  assert.equal((await req('POST', `/api/backup/destinations/${d.json.id}/host-key`, { body: { hostKey: otherKey } })).status, 403);
  assert.equal((await req('PUT', `/api/backup/destinations/${d.json.id}`, { body: { config: { hostKey: otherKey } } })).status, 403, 'editing the connection cannot silently swap the pinned key');
});

test('plain FTP is refused by default; allowed only after explicit opt-ins', { skip: SKIP }, async () => {
  const p = await freePort();
  await serve('ftp', [path.join(root, 'store', 'ftp'), '--addr', `127.0.0.1:${p}`, '--user', 'ftpuser', '--pass', 'ftp-secret-789', '--passive-port', `${p + 1}-${p + 20}`], p);
  const body = { type: 'ftp', name: 'Plain FTP', config: { host: '127.0.0.1', port: p, user: 'ftpuser', tls: 'none', allowUnencrypted: true }, secrets: { password: 'ftp-secret-789' } };
  assert.equal((await req('POST', '/api/backup/destinations', { body })).status, 400);
  const s = (await req('GET', '/api/backup/settings')).json.settings;
  assert.equal((await req('PUT', '/api/backup/settings', { body: { ...s, security: { ...s.security, allowUnencryptedFtp: true } } })).status, 403, 'weakening security needs step-up');
  assert.equal((await req('PUT', '/api/backup/settings', { stepUp: true, body: { ...s, security: { ...s.security, allowUnencryptedFtp: true } } })).status, 200);
  await roundTrip('FTP', body);
});

test('append-only REST server: backups work, deletion is impossible (ransomware resistance)', { skip: SKIP || (!OPENSSL && 'openssl not available') }, async () => {
  const p = await freePort();
  const certDir = path.join(root, 'tls');
  fs.mkdirSync(certDir);
  const gen = spawnSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2', '-subj', '/CN=127.0.0.1',
    '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', path.join(certDir, 'key.pem'), '-out', path.join(certDir, 'cert.pem')], { encoding: 'utf-8' });
  assert.equal(gen.status, 0, gen.stderr);
  await serve('restic', [path.join(root, 'store', 'rest'), '--addr', `127.0.0.1:${p}`, '--append-only', '--user', 'restuser', '--pass', 'rest-secret-000',
    '--cert', path.join(certDir, 'cert.pem'), '--key', path.join(certDir, 'key.pem')], p);
  const cacert = fs.readFileSync(path.join(certDir, 'cert.pem'), 'utf-8').trim();
  const rt = await roundTrip('REST append-only', { type: 'rest', config: { url: `https://127.0.0.1:${p}/repo1`, user: 'restuser', cacert }, secrets: { password: 'rest-secret-000' }, options: { appendOnly: true } });
  const jobs = (await req('GET', '/api/backup/jobs')).json.jobs;
  const job = jobs.find(j => j.id === rt.job.id);
  assert.equal(job.state.lastRun.status, 'succeeded');
  const del = await req('POST', `/api/backup/restore-points/${rt.dest.id}/delete`, { stepUp: true, body: { ids: [rt.snapshotId] } });
  assert.equal(del.status, 409, 'the agent refuses deletion on append-only storage');
  // Even bypassing the agent, the server itself refuses to delete.
  const kit = await req('POST', `/api/backup/destinations/${rt.dest.id}/recovery-kit`, { stepUp: true, body: {} });
  const env = { ...process.env, RESTIC_REPOSITORY: `rest:https://127.0.0.1:${p}/repo1/`, RESTIC_PASSWORD: kit.json.repositoryPassword, RESTIC_REST_USERNAME: 'restuser', RESTIC_REST_PASSWORD: 'rest-secret-000', RESTIC_CACHE_DIR: path.join(root, 'kitcache') };
  const forget = spawnSync(RESTIC, ['forget', '--cacert', path.join(certDir, 'cert.pem'), rt.snapshotId], { env, encoding: 'utf-8' });
  assert.notEqual(forget.status, 0, 'append-only server refuses deletion');
});

test('backup receiver: another server stores backups directly, append-only, TLS-pinned', { skip: SKIP || (!OPENSSL && 'openssl not available') }, async () => {
  // The "receiving server" is a second link on this agent; the sender is LINK.
  const RECV = crypto.randomUUID();
  const recvReq = (method, p, o = {}) => new Promise((resolve, reject) => {
    const h = { 'x-agent-local-token': TOKEN, 'x-agent-link-id': RECV };
    const data = JSON.stringify({ ...(o.body || {}), _hub: { stepUp: Boolean(o.stepUp), userId: '1' } });
    h['content-type'] = 'application/json'; h['content-length'] = Buffer.byteLength(data);
    const r = http.request({ host: '127.0.0.1', port, method, path: p, headers: h }, res => { let t = ''; res.on('data', d => { t += d; }); res.on('end', () => { let j = null; try { j = JSON.parse(t); } catch {} resolve({ status: res.statusCode, json: j, text: t }); }); });
    r.on('error', reject); r.write(data); r.end();
  });
  const rport = await freePort();
  assert.equal((await recvReq('POST', '/api/backup/internal/receivers', { body: { publicHost: '127.0.0.1', port: rport, listenAddress: '127.0.0.1', sourceName: 'sender' } })).status, 403, 'opening a port needs step-up');
  const created = await recvReq('POST', '/api/backup/internal/receivers', { stepUp: true, body: { publicHost: '127.0.0.1', port: rport, listenAddress: '127.0.0.1', sourceName: 'sender' } });
  assert.equal(created.status, 200, created.text);
  assert.ok(created.json.password.length >= 40 && /BEGIN CERTIFICATE/.test(created.json.cacert));
  const listed = await recvReq('GET', '/api/backup/receivers');
  assert.equal(listed.json.receivers[0].status.running, true);
  assert.ok(!listed.text.includes(created.json.password), 'receiver password is never listed');
  const rt = await roundTrip('Receiver', { type: 'server', config: { url: created.json.url, user: created.json.user, cacert: created.json.cacert, peerName: 'receiving server' }, secrets: { password: created.json.password } });
  assert.equal(rt.dest.options.appendOnly, true, 'server destinations default to append-only');
  // A wrong certificate (impersonated receiver) is refused.
  const other = spawnSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=x', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', path.join(root, 'k2.pem'), '-out', path.join(root, 'c2.pem')], { encoding: 'utf-8' });
  assert.equal(other.status, 0);
  const t = await req('POST', '/api/backup/destinations/test', { body: { type: 'server', name: 'x', config: { url: created.json.url, user: created.json.user, cacert: fs.readFileSync(path.join(root, 'c2.pem'), 'utf-8') }, secrets: { password: created.json.password }, options: { connectTimeoutSec: 10 } } });
  assert.equal(t.json.ok, false, 'certificate pinning rejects a different certificate');
  // Removing the receiver needs step-up; data is kept unless asked.
  const rid = listed.json.receivers[0].id;
  assert.equal((await recvReq('POST', `/api/backup/receivers/${rid}/delete`, { body: {} })).status, 403);
  assert.equal((await recvReq('POST', `/api/backup/receivers/${rid}/delete`, { stepUp: true, body: {} })).status, 200);
  assert.ok(fs.existsSync(listed.json.receivers[0].storagePath), 'stored backups kept');
});

test('custom rclone backend and connection secrets stay out of every response', { skip: SKIP }, async () => {
  const p = await freePort();
  await serve('webdav', [path.join(root, 'store', 'webdav'), '--addr', `127.0.0.1:${p}`, '--user', 'custom', '--pass', 'custom-secret-111'], p);
  const rt = await roundTrip('Custom rclone', { type: 'rclone', config: { backend: 'webdav', options: { url: `http://127.0.0.1:${p}`, vendor: 'other', user: 'custom' }, secretOptionNames: ['pass'], obscuredOptionNames: ['pass'] }, secrets: { options: { pass: 'custom-secret-111' } }, remotePath: 'custom-repo' });
  const all = [await req('GET', '/api/backup/destinations'), await req('GET', `/api/backup/destinations/${rt.dest.id}`), await req('GET', '/api/backup/activity'), await req('GET', '/api/backup/operations'), await req('GET', '/api/backup/overview')];
  for (const r of all) {
    for (const secret of ['custom-secret-111', 'dav-secret-123', 'mock-secret-key-xyz', 'sftp-secret-456', 'ftp-secret-789', 'rest-secret-000']) {
      assert.ok(!r.text.includes(secret), `a response contains ${secret}`);
    }
  }
  assert.ok(!api.logs().match(/secret-(111|123|456|789|000)|mock-secret-key/), 'agent logs contain no secrets');
});
