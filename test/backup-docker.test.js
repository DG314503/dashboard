// OPT-IN: application-consistent database backups against REAL Docker.
//
// Starts its OWN throwaway database containers (unique "bkt-…" names, a test
// label, no published ports, images that must already exist locally —
// `--pull never`, nothing is downloaded), backs them up through the agent
// API with the real restic binary, destroys the synthetic data, restores it
// and checks it came back. Only the containers this test created are
// removed. Existing containers are never touched.
//
//   BACKUP_TEST_DOCKER=1 BACKUP_TEST_RESTIC=/path/restic \
//   [BACKUP_TEST_PG_IMAGE=postgres:16-alpine] [BACKUP_TEST_MARIADB_IMAGE=mariadb:10.11] \
//   node --test test/backup-docker.test.js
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
const GUARD = path.join(__dirname, 'helpers', 'no-network.js').replace(/\\/g, '/');
const RESTIC = process.env.BACKUP_TEST_RESTIC || '';
const DOCKER = process.env.BACKUP_TEST_DOCKER_BIN || 'docker';
const PG_IMAGE = process.env.BACKUP_TEST_PG_IMAGE || 'postgres:16-alpine';
const MDB_IMAGE = process.env.BACKUP_TEST_MARIADB_IMAGE || 'mariadb:10.11';
const SKIP = process.env.BACKUP_TEST_DOCKER !== '1' || !RESTIC || !fs.existsSync(RESTIC)
  ? 'set BACKUP_TEST_DOCKER=1 and BACKUP_TEST_RESTIC to run real-Docker database tests' : false;
const TOKEN = crypto.randomBytes(16).toString('hex');
const LINK = crypto.randomUUID();
const SFX = crypto.randomBytes(4).toString('hex');
const PG = `bkt-pg-${SFX}`;
const MDB = `bkt-mariadb-${SFX}`;
const sleep = ms => new Promise(r => setTimeout(r, ms));
const freePort = () => new Promise(r => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });

function docker(args, { input } = {}) {
  const r = spawnSync(DOCKER, args, { encoding: 'utf-8', input, timeout: 120_000 });
  return { code: r.status, out: (r.stdout || '').trim(), err: (r.stderr || '').trim() };
}
const created = [];
function removeOurs() {
  for (const name of created.splice(0)) {
    if (!/^bkt-(pg|mariadb)-[0-9a-f]{8}$/.test(name)) continue; // only containers this test made
    docker(['rm', '-f', '-v', name]);
  }
}

let root, port, api;
function startApi() {
  const env = {
    PORT: String(port), AGENT_BIND_HOST: '127.0.0.1', AGENT_LOCAL_TOKEN: TOKEN,
    SERVER_ROOT: path.join(root, 'server'), AGENT_DATA_DIR: path.join(root, 'data'), HOME: path.join(root, 'home'),
    AGENT_DOCKER_BIN: DOCKER, AGENT_RESTIC_BIN: RESTIC, AGENT_RCLONE_BIN: path.join(root, 'no-rclone'),
    AGENT_BACKUP_SCHEDULER: 'false', AGENT_BACKUP_TOOLS_DIR: path.join(root, 'no-tools'),
    NODE_OPTIONS: `--require "${GUARD}"`, STATS_SAMPLE_MS: '3600000', PATH: process.env.PATH,
  };
  for (const k of ['DOCKER_HOST', 'XDG_RUNTIME_DIR', 'SystemRoot', 'TEMP', 'TMP']) if (process.env[k]) env[k] = process.env[k];
  return new Promise((resolve, reject) => {
    const p = spawn(process.execPath, [path.join(AGENT, 'server.js')], { env, stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
    let out = '';
    p.stdout.on('data', d => { out += d; }); p.stderr.on('data', d => { out += d; });
    p.on('message', m => { if (m && m.type === 'ready') resolve(p); });
    p.on('exit', code => reject(new Error(`exited ${code}: ${out}`)));
    p.logs = () => out;
  });
}
function req(method, p, { body, stepUp = false } = {}) {
  return new Promise((resolve, reject) => {
    const h = { 'x-agent-local-token': TOKEN, 'x-agent-link-id': LINK };
    let data = null;
    if (body !== undefined || stepUp) { data = JSON.stringify({ ...(body || {}), _hub: { stepUp, userId: '1' } }); h['content-type'] = 'application/json'; h['content-length'] = Buffer.byteLength(data); }
    const r = http.request({ host: '127.0.0.1', port, method, path: p, headers: h }, res => {
      const chunks = []; res.on('data', d => chunks.push(d));
      res.on('end', () => { const b = Buffer.concat(chunks); let j = null; try { j = JSON.parse(b.toString()); } catch {} resolve({ status: res.statusCode, json: j, text: b.toString(), buf: b }); });
    });
    r.on('error', reject); if (data) r.write(data); r.end();
  });
}
async function waitOp(id, ms = 300_000) {
  const deadline = Date.now() + ms;
  for (;;) {
    const r = await req('GET', `/api/backup/operations/${id}`);
    if (r.json && ['succeeded', 'partial', 'failed', 'cancelled', 'interrupted', 'timed_out'].includes(r.json.status)) return r.json;
    if (Date.now() > deadline) throw new Error(`operation ${id} did not finish: ${r.text}`);
    await sleep(300);
  }
}
async function waitReady(check, what) {
  for (let i = 0; i < 90; i++) { if (check()) return; await sleep(1000); }
  throw new Error(`${what} did not become ready`);
}
const psql = sql => docker(['exec', PG, 'psql', '-U', 'bktuser', '-d', 'postgres', '-tAc', sql]);
const mariadb = sql => docker(['exec', MDB, 'sh', '-c', `mariadb -uroot -p"$MARIADB_ROOT_PASSWORD" -N -e "${sql}"`]);

before(async () => {
  if (SKIP) return;
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-docker-'));
  for (const d of ['server', 'data', 'home', 'repo']) fs.mkdirSync(path.join(root, d), { recursive: true });
  fs.writeFileSync(path.join(root, 'server', 'docker-compose.yml'), 'name: bkt\nservices: {}\n');
  const common = ['run', '-d', '--pull', 'never', '--label', 'dashboard-backup-test=1', '--memory', '512m'];
  let r = docker([...common, '--name', PG, '-e', 'POSTGRES_USER=bktuser', '-e', `POSTGRES_PASSWORD=${crypto.randomBytes(12).toString('hex')}`, PG_IMAGE]);
  if (r.code !== 0) throw new Error(`could not start ${PG_IMAGE} (it must exist locally): ${r.err}`);
  created.push(PG);
  r = docker([...common, '--name', MDB, '-e', `MARIADB_ROOT_PASSWORD=${crypto.randomBytes(12).toString('hex')}`, MDB_IMAGE]);
  if (r.code !== 0) throw new Error(`could not start ${MDB_IMAGE} (it must exist locally): ${r.err}`);
  created.push(MDB);
  await waitReady(() => psql('select 1').out === '1', 'PostgreSQL');
  await waitReady(() => mariadb('select 1').out === '1', 'MariaDB');
  assert.equal(psql("create table synthetic(id int primary key, note text); insert into synthetic values (1,'alpha'),(2,'beta');").code, 0);
  assert.equal(mariadb('create database bkt; create table bkt.synthetic(id int primary key, note text); insert into bkt.synthetic values (1,\'gamma\'),(2,\'delta\');').code, 0);
  port = await freePort();
  api = await startApi();
});
after(async () => {
  if (api) api.kill('SIGKILL');
  removeOurs();
  await sleep(300);
  if (root) fs.rmSync(root, { recursive: true, force: true });
});

let destId, jobId, snapshotId;

test('real containers are detected with their database engines', { skip: SKIP }, async () => {
  const r = await req('GET', '/api/backup/docker');
  assert.equal(r.status, 200, r.text);
  const engines = Object.fromEntries(r.json.containers.map(c => [c.name, c.dbEngine]));
  assert.equal(engines[PG], 'postgres');
  assert.equal(engines[MDB], 'mysql');
});

test('backup dumps both databases consistently into one verified restore point', { skip: SKIP }, async () => {
  const d = await req('POST', '/api/backup/destinations', { body: { type: 'local', name: 'Repo', config: { path: path.join(root, 'repo') } } });
  assert.equal(d.status, 200, d.text);
  destId = d.json.id;
  const j = await req('POST', '/api/backup/jobs', { body: { name: 'Databases', destinationIds: [destId], sources: { databases: [{ container: PG, engine: 'postgres' }, { container: MDB, engine: 'mysql' }] }, method: { verify: 'full' }, retention: { mode: 'keep-all' } } });
  assert.equal(j.status, 200, j.text);
  jobId = j.json.id;
  const op = await waitOp((await req('POST', `/api/backup/jobs/${jobId}/run`, { body: {} })).json.id);
  assert.equal(op.status, 'succeeded', JSON.stringify(op));
  snapshotId = op.results[0].snapshotId;
  for (const [name, needle] of [[`${PG}.sql`, 'alpha'], [`${MDB}.sql`, 'gamma']]) {
    const m = await req('GET', `/api/backup/restore-points/${destId}/search?q=${name}&snapshot=${snapshotId}`);
    assert.equal(m.json.matches.length, 1, `${name} in the restore point`);
    const dl = await req('GET', `/api/backup/restore-points/${destId}/${snapshotId}/download?path=${encodeURIComponent(m.json.matches[0].path)}`);
    assert.equal(dl.status, 200);
    assert.ok(dl.buf.toString().includes(needle), `${name} contains the synthetic rows`);
    assert.ok(!/POSTGRES_PASSWORD|MARIADB_ROOT_PASSWORD/.test(dl.buf.toString()), 'no container secrets in the dump');
  }
});

test('database restore brings dropped data back (PostgreSQL and MariaDB)', { skip: SKIP }, async () => {
  assert.equal(psql('drop table synthetic;').code, 0);
  assert.equal(mariadb('drop database bkt;').code, 0);
  for (const [container, engine] of [[PG, 'postgres'], [MDB, 'mysql']]) {
    const m = await req('GET', `/api/backup/restore-points/${destId}/search?q=${container}.sql&snapshot=${snapshotId}`);
    const body = { snapshotId, destinationId: destId, target: { type: 'alternate', path: path.join(root, 'unused') }, database: { container, engine, dumpPath: m.json.matches[0].path } };
    assert.equal((await req('POST', '/api/backup/restore', { body })).status, 403, 'database restore needs step-up');
    const op = await waitOp((await req('POST', '/api/backup/restore', { stepUp: true, body })).json.id);
    assert.equal(op.status, 'succeeded', `${engine}: ${JSON.stringify(op.errors)}`);
  }
  assert.equal(psql('select note from synthetic order by id;').out, 'alpha\nbeta');
  assert.equal(mariadb('select note from bkt.synthetic order by id;').out, 'gamma\ndelta');
});

test('a stopped database container fails the backup instead of creating an empty restore point', { skip: SKIP }, async () => {
  assert.equal(docker(['stop', PG]).code, 0);
  const op = await waitOp((await req('POST', `/api/backup/jobs/${jobId}/run`, { body: {} })).json.id);
  assert.equal(op.status, 'failed');
  assert.match(JSON.stringify(op.errors), /not running/);
  const snaps = (await req('GET', `/api/backup/restore-points?destinationId=${destId}&fresh=true`)).json.destinations[0].snapshots;
  assert.equal(snaps.length, 1, 'no new restore point');
});
