// Backup & restore engine through the agent's local API, against the REAL
// restic binary on synthetic data in temporary directories (never real
// server files). Skipped when restic is not available:
//   BACKUP_TEST_RESTIC=/path/to/restic [BACKUP_TEST_RCLONE=/path/to/rclone] npm test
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
const SKIP = !RESTIC || !fs.existsSync(RESTIC) ? 'set BACKUP_TEST_RESTIC to a restic binary to run backup engine tests' : false;
const TOKEN = crypto.randomBytes(16).toString('hex');
const LINK_A = crypto.randomUUID();
const LINK_B = crypto.randomUUID();
const isWin = process.platform === 'win32';

const freePort = () => new Promise(r => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });
const sleep = ms => new Promise(r => setTimeout(r, ms));
const sha = f => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');

let root, port, api, src, repoDir;

function startApi(extra = {}) {
  const env = {
    PORT: String(port), AGENT_BIND_HOST: '127.0.0.1', AGENT_LOCAL_TOKEN: TOKEN,
    SERVER_ROOT: path.join(root, 'server'), AGENT_DATA_DIR: path.join(root, 'data'),
    AGENT_DOCKER_BIN: `"${process.execPath}" "${FAKE}"`, FAKE_DOCKER_STATE: path.join(root, 'docker'),
    HOME: path.join(root, 'home'), USERPROFILE: path.join(root, 'home'), NODE_OPTIONS: `--require "${GUARD}"`,
    STATS_SAMPLE_MS: '3600000', PATH: process.env.PATH, AGENT_RESTIC_BIN: RESTIC, AGENT_RCLONE_BIN: RCLONE || path.join(root, 'no-rclone'),
    AGENT_BACKUP_SCHEDULER: 'false', AGENT_BACKUP_TOOLS_DIR: path.join(root, 'no-tools'), ...extra,
  };
  for (const k of ['SystemRoot', 'windir', 'ComSpec', 'PATHEXT', 'TEMP', 'TMP']) if (process.env[k]) env[k] = process.env[k];
  return new Promise((resolve, reject) => {
    const p = spawn(process.execPath, [path.join(AGENT, 'server.js')], { env, stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
    let out = '';
    p.stdout.on('data', d => { out += d; });
    p.stderr.on('data', d => { out += d; if (process.env.TEST_VERBOSE) process.stderr.write(d); });
    p.on('message', m => { if (m && m.type === 'ready') resolve(p); });
    p.on('exit', code => reject(new Error(`exited ${code}: ${out}`)));
    p.logs = () => out;
  });
}

function req(method, p, { link = LINK_A, body, stepUp = false, raw = false } = {}) {
  return new Promise((resolve, reject) => {
    const h = { 'x-agent-local-token': TOKEN };
    if (link) h['x-agent-link-id'] = link;
    let data = null;
    if (body !== undefined || stepUp) {
      data = JSON.stringify({ ...(body || {}), _hub: { stepUp, userId: '1', email: 'tester@example.test' } });
      h['content-type'] = 'application/json'; h['content-length'] = Buffer.byteLength(data);
    }
    const r = http.request({ host: '127.0.0.1', port, method, path: p, headers: h }, res => {
      const chunks = [];
      res.on('data', d => chunks.push(d));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        let json = null; try { json = JSON.parse(buf.toString('utf-8')); } catch {}
        resolve({ status: res.statusCode, json, text: buf.toString('utf-8'), buf, headers: res.headers });
      });
    });
    r.on('error', reject);
    if (data) r.write(data);
    r.end();
  });
}

async function waitOp(id, { link = LINK_A, ms = 120_000 } = {}) {
  const deadline = Date.now() + ms;
  for (;;) {
    const r = await req('GET', `/api/backup/operations/${id}`, { link });
    if (r.json && ['succeeded', 'partial', 'failed', 'cancelled', 'interrupted', 'timed_out'].includes(r.json.status)) return r.json;
    if (Date.now() > deadline) throw new Error(`operation ${id} did not finish: ${JSON.stringify(r.json)}`);
    await sleep(150);
  }
}

function writeTree(base) {
  const files = {
    'docs/readme.txt': 'hello backup\n',
    'docs/nested/deep/report.csv': 'a,b,c\n1,2,3\n',
    'docs/space name & ünïcødé.txt': 'unicode content ✓\n',
    'app/config.yml': 'key: value\n',
    'app/cache.tmp': 'temporary — must be excluded\n',
    'app/logs/app.log': 'log line\n',
    'skipme/secret.bin': 'excluded directory content\n',
  };
  for (const [rel, content] of Object.entries(files)) {
    const p = path.join(base, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content);
  }
  fs.writeFileSync(path.join(base, 'app', 'blob.bin'), crypto.randomBytes(256 * 1024));
}

let destId, jobId, firstSnap, secondSnap;

before(async () => {
  if (SKIP) return;
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-backup-'));
  for (const d of ['server', 'data', 'docker', 'home', 'restores']) fs.mkdirSync(path.join(root, d), { recursive: true });
  fs.writeFileSync(path.join(root, 'server', 'docker-compose.yml'), 'name: proj-backup\nservices: {}\n');
  src = path.join(root, 'source');
  repoDir = path.join(root, 'repos', 'local-a');
  writeTree(src);
  port = await freePort();
  api = await startApi();
});
after(async () => {
  if (api && api.exitCode == null) {
    if (isWin) spawnSync('taskkill', ['/pid', String(api.pid), '/T', '/F'], { stdio: 'ignore' }); else api.kill('SIGKILL');
  }
  await sleep(500);
  // Windows can hold handles briefly (antivirus scans); leftovers are only
  // synthetic test data in the OS temp directory.
  if (root) { try { fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 }); } catch (err) { console.warn(`could not remove ${root}: ${err.code}`); } }
});

test('requests must carry the link id set by the tunnel', { skip: SKIP }, async () => {
  const r = await req('GET', '/api/backup/status', { link: null });
  assert.equal(r.status, 403);
  const bad = await req('GET', '/api/backup/status', { link: '../../etc' });
  assert.equal(bad.status, 403);
  const ok = await req('GET', '/api/backup/status');
  assert.equal(ok.status, 200);
  assert.equal(ok.json.engine.restic.available, true);
  assert.equal(ok.json.features.pauseResume, false, 'pause/resume is not advertised (restic cannot pause)');
  assert.equal(ok.json.features.bareMetal, false, 'bare-metal recovery is not claimed');
});

test('storage connection: created, tested, secrets never returned or stored in plain text', { skip: SKIP }, async () => {
  const r = await req('POST', '/api/backup/destinations', { body: { type: 'local', name: 'Local disk', config: { path: repoDir }, encryption: { mode: 'passphrase', passphrase: 'correct horse battery staple 42' } } });
  assert.equal(r.status, 200, r.text);
  destId = r.json.id;
  assert.equal(r.json.hasRepoPassword, true);
  assert.ok(!r.text.includes('correct horse battery staple'), 'passphrase not echoed');
  const t = await req('POST', `/api/backup/destinations/${destId}/test`, { body: {} });
  assert.equal(t.status, 200);
  assert.equal(t.json.ok, true, JSON.stringify(t.json));
  const linkDir = path.join(root, 'data', 'backup', 'links', LINK_A);
  const all = fs.readdirSync(linkDir).filter(f => f.endsWith('.json')).map(f => fs.readFileSync(path.join(linkDir, f), 'utf-8')).join('\n');
  assert.ok(!all.includes('correct horse battery staple'), 'no state file contains the passphrase in plain text');
  assert.ok(JSON.parse(fs.readFileSync(path.join(linkDir, 'vault.json'), 'utf-8')).alg === 'aes-256-gcm');
});

test('invalid input is rejected (paths, types, unencrypted FTP, http endpoints)', { skip: SKIP }, async () => {
  const cases = [
    { type: 'local', name: 'x', config: { path: 'relative/dir' } },
    { type: 'local', name: 'x', config: { path: `${repoDir}/../escape` } },
    { type: 'nope', name: 'x', config: {} },
    { type: 'ftp', name: 'x', config: { host: 'ftp.example.test', user: 'u', tls: 'none', allowUnencrypted: true }, secrets: { password: 'p' } },
    { type: 's3compat', name: 'x', config: { endpoint: 'http://storage.example.test', bucket: 'b1b' } },
    { type: 'webdav', name: 'x', config: { url: 'https://user:pw@dav.example.test/' } },
    { type: 'rclone', name: 'x', config: { backend: 'local', options: {} } },
    { type: 'rclone', name: 'x', config: { backend: 's3', options: { 'bad key': 'v' } } },
  ];
  for (const body of cases) {
    const r = await req('POST', '/api/backup/destinations', { body });
    assert.equal(r.status, 400, `${JSON.stringify(body)} → ${r.status} ${r.text}`);
  }
  const fsList = await req('GET', '/api/backup/fs/list?path=..%2F..%2Fetc');
  assert.equal(fsList.status, 400);
});

test('first backup: succeeds, is verified, honours exclusions', { skip: SKIP }, async () => {
  const j = await req('POST', '/api/backup/jobs', { body: {
    name: 'Synthetic data', destinationIds: [destId], sources: { paths: [src] },
    exclusions: { extensions: ['tmp'], directories: [path.join(src, 'skipme')], presets: { logs: true } },
    method: { mode: 'snapshot', compression: 'auto', verify: 'full' },
    retention: { mode: 'policy', keepLast: 1 },
    schedules: [{ type: 'daily', time: '03:00', timezone: 'Australia/Adelaide' }],
  } });
  assert.equal(j.status, 200, j.text);
  jobId = j.json.id;
  assert.ok(j.json.state.nextRunAt > Date.now(), 'next scheduled run is computed');
  const run = await req('POST', `/api/backup/jobs/${jobId}/run`, { body: {} });
  assert.equal(run.status, 200, run.text);
  const dup = await req('POST', `/api/backup/jobs/${jobId}/run`, { body: {} });
  assert.equal(dup.status, 409, 'overlapping run of the same job is refused');
  const op = await waitOp(run.json.id);
  assert.equal(op.status, 'succeeded', JSON.stringify(op));
  assert.equal(op.results[0].verification.status, 'passed');
  assert.ok(op.results[0].summary.totalFiles >= 4);
  firstSnap = op.results[0].snapshotId;
  // The operation keeps a readable log of what it did, also after it finished.
  const log = op.log.map(e => e.message);
  for (const re of [/^Requested \(manual\) by tester@example\.test/, /^Preparing sources$/, /^Backing up /, /^Engine finished on .*new, .*changed and .*unchanged files/, /verified \(full check passed\)/, /^Completed$/]) {
    assert.ok(log.some(m => re.test(m)), `log has ${re}: ${JSON.stringify(log)}`);
  }
  assert.ok(op.log.every(e => e.at && ['info', 'progress', 'warning', 'error'].includes(e.level)));
  // Lists leave the log out (it is fetched per operation).
  const listed = (await req('GET', '/api/backup/activity?limit=5')).json.operations.find(o => o.id === op.id);
  assert.equal(listed.log, undefined);
  assert.equal(listed.logEntries, op.log.length);
  const recent = (await req('GET', '/api/backup/operations')).json.recent.find(o => o.id === op.id);
  assert.equal(recent.log, undefined);
  const rp = await req('GET', `/api/backup/restore-points?destinationId=${destId}&fresh=true`);
  const snaps = rp.json.destinations[0].snapshots;
  assert.equal(snaps.length, 1);
  assert.equal(snaps[0].jobName, 'Synthetic data');
  assert.equal(snaps[0].verification.status, 'passed');
  assert.equal(snaps[0].encrypted, true);
  // Exclusions
  const search = await req('GET', `/api/backup/restore-points/${destId}/search?q=cache.tmp`);
  assert.equal(search.json.matches.length, 0, 'excluded extension not backed up');
  const s2 = await req('GET', `/api/backup/restore-points/${destId}/search?q=secret.bin`);
  assert.equal(s2.json.matches.length, 0, 'excluded directory not backed up');
  const s3 = await req('GET', `/api/backup/restore-points/${destId}/search?q=app.log`);
  assert.equal(s3.json.matches.length, 0, 'log preset excluded');
  const s4 = await req('GET', `/api/backup/restore-points/${destId}/search?q=report.csv`);
  assert.equal(s4.json.matches.length, 1);
});

test('second backup: browse, compare and retention preview with protection', { skip: SKIP }, async () => {
  fs.writeFileSync(path.join(src, 'docs', 'readme.txt'), 'hello backup — changed\n');
  fs.writeFileSync(path.join(src, 'docs', 'new-file.txt'), 'brand new\n');
  fs.rmSync(path.join(src, 'docs', 'nested', 'deep', 'report.csv'));
  // Protect the first restore point BEFORE the next run applies keepLast=1.
  const prot = await req('POST', `/api/backup/restore-points/${destId}/${firstSnap}/protect`, { body: { protected: true } });
  assert.equal(prot.status, 200, prot.text);
  firstSnap = prot.json.id; // tagging rewrites the snapshot id
  const run = await req('POST', `/api/backup/jobs/${jobId}/run`, { body: {} });
  const op = await waitOp(run.json.id);
  assert.equal(op.status, 'succeeded', JSON.stringify(op));
  secondSnap = op.results[0].snapshotId;
  const snaps = (await req('GET', `/api/backup/restore-points?destinationId=${destId}&fresh=true`)).json.destinations[0].snapshots;
  assert.equal(snaps.length, 2, 'protected restore point survived keepLast=1');
  assert.ok(snaps.find(s => s.id === firstSnap).protected);

  const diff = await req('GET', `/api/backup/restore-points/${destId}/diff?from=${firstSnap}&to=${secondSnap}`);
  assert.equal(diff.status, 200, diff.text);
  const kinds = Object.fromEntries(diff.json.changes.map(c => [path.posix.basename(c.path), c.change]));
  assert.equal(kinds['readme.txt'], 'modified');
  assert.equal(kinds['new-file.txt'], 'added');
  assert.equal(kinds['report.csv'], 'removed');

  const snapRoot = snaps[0].paths[0];
  const dir = isWin ? `/${snapRoot[0].toUpperCase()}/${snapRoot.slice(3).replace(/\\/g, '/')}` : snapRoot;
  const br = await req('GET', `/api/backup/restore-points/${destId}/${secondSnap}/browse?path=${encodeURIComponent(`${dir}/docs`)}`);
  assert.equal(br.status, 200, br.text);
  assert.deepEqual(br.json.entries.map(e => e.name).sort(), ['nested', 'new-file.txt', 'readme.txt', 'space name & ünïcødé.txt'].sort());

  const prev = await req('POST', `/api/backup/jobs/${jobId}/retention/preview`, { body: { retention: { mode: 'policy', keepLast: 1 } } });
  assert.equal(prev.status, 200, prev.text);
  const d = prev.json.destinations[0];
  assert.equal(d.remove.length, 0, 'protected restore point is never in the removal list');
  assert.equal(d.protectedKept, 1);

  // Unprotecting requires step-up.
  const unprot = await req('POST', `/api/backup/restore-points/${destId}/${firstSnap}/protect`, { body: { protected: false } });
  assert.equal(unprot.status, 403);
  assert.equal(unprot.json.code, 'reauth_required');
});

test('download a single file and label a restore point', { skip: SKIP }, async () => {
  const snaps = (await req('GET', `/api/backup/restore-points?destinationId=${destId}`)).json.destinations[0].snapshots;
  const snapRoot = snaps[0].paths[0];
  const base = isWin ? `/${snapRoot[0].toUpperCase()}/${snapRoot.slice(3).replace(/\\/g, '/')}` : snapRoot;
  const dl = await req('GET', `/api/backup/restore-points/${destId}/${secondSnap}/download?path=${encodeURIComponent(`${base}/docs/readme.txt`)}`);
  assert.equal(dl.status, 200);
  assert.equal(dl.buf.toString('utf-8'), 'hello backup — changed\n');
  assert.match(dl.headers['content-disposition'], /attachment; filename="readme.txt"/);
  const lab = await req('POST', `/api/backup/restore-points/${destId}/${secondSnap}/label`, { body: { label: 'Before upgrade' } });
  assert.equal(lab.status, 200, lab.text);
  secondSnap = lab.json.id;
  const again = (await req('GET', `/api/backup/restore-points?destinationId=${destId}&fresh=true`)).json.destinations[0].snapshots;
  assert.equal(again.find(s => s.id === secondSnap).label, 'Before upgrade');
  assert.equal(again.find(s => s.id === secondSnap).verification.status, 'passed', 'verification result follows the new id');
});

test('restore to an alternate directory reproduces the files exactly; conflict modes behave', { skip: SKIP }, async () => {
  const target = path.join(root, 'restores', 'alt');
  const pv = await req('POST', '/api/backup/restore/preview', { body: { snapshotId: secondSnap, destinationId: destId, target: { type: 'alternate', path: target }, conflict: 'skip' } });
  assert.equal(pv.status, 200, pv.text);
  assert.ok(pv.json.counts.restored >= 4);
  assert.equal(pv.json.requiresConfirmation, false);
  assert.ok(pv.json.availableBytes > 0);
  const r = await req('POST', '/api/backup/restore', { body: { snapshotId: secondSnap, destinationId: destId, target: { type: 'alternate', path: target }, conflict: 'skip' } });
  assert.equal(r.status, 200, r.text);
  const op = await waitOp(r.json.id);
  assert.ok(['succeeded', 'partial'].includes(op.status), JSON.stringify(op));
  const restoredRoot = isWin ? path.join(target, src[0].toUpperCase(), src.slice(3)) : path.join(target, src);
  for (const rel of ['docs/readme.txt', 'docs/new-file.txt', 'docs/space name & ünïcødé.txt', 'app/blob.bin', 'app/config.yml']) {
    assert.equal(sha(path.join(restoredRoot, rel)), sha(path.join(src, rel)), `${rel} restored byte-for-byte`);
  }
  assert.ok(!fs.existsSync(path.join(restoredRoot, 'app', 'cache.tmp')));

  // Conflicts: change a restored file locally, then restore again.
  const readme = path.join(restoredRoot, 'docs', 'readme.txt');
  fs.writeFileSync(readme, 'LOCAL EDIT\n');
  fs.rmSync(path.join(restoredRoot, 'docs', 'new-file.txt'));

  const missing = await waitOp((await req('POST', '/api/backup/restore', { body: { snapshotId: secondSnap, destinationId: destId, target: { type: 'alternate', path: target }, conflict: 'missing' } })).json.id);
  assert.ok(['succeeded', 'partial'].includes(missing.status), JSON.stringify(missing));
  assert.equal(fs.readFileSync(readme, 'utf-8'), 'LOCAL EDIT\n', '"missing only" never touches existing files');
  assert.ok(fs.existsSync(path.join(restoredRoot, 'docs', 'new-file.txt')), '"missing only" recreated the deleted file');

  const rename = await waitOp((await req('POST', '/api/backup/restore', { body: { snapshotId: secondSnap, destinationId: destId, target: { type: 'alternate', path: target }, conflict: 'rename' } })).json.id);
  assert.ok(['succeeded', 'partial'].includes(rename.status), JSON.stringify(rename));
  assert.equal(fs.readFileSync(readme, 'utf-8'), 'LOCAL EDIT\n', 'rename keeps the existing file');
  const renamed = fs.readdirSync(path.dirname(readme)).filter(n => /^readme\.restored-.*\.txt$/.test(n));
  assert.equal(renamed.length, 1, 'restored copy saved under a new name');
  assert.equal(fs.readFileSync(path.join(path.dirname(readme), renamed[0]), 'utf-8'), 'hello backup — changed\n');

  const noStep = await req('POST', '/api/backup/restore', { body: { snapshotId: secondSnap, destinationId: destId, target: { type: 'alternate', path: target }, conflict: 'overwrite' } });
  assert.equal(noStep.status, 403, 'overwriting needs step-up confirmation');
  const ow = await waitOp((await req('POST', '/api/backup/restore', { stepUp: true, body: { snapshotId: secondSnap, destinationId: destId, target: { type: 'alternate', path: target }, conflict: 'overwrite' } })).json.id);
  assert.ok(['succeeded', 'partial'].includes(ow.status), JSON.stringify(ow));
  assert.equal(fs.readFileSync(readme, 'utf-8'), 'hello backup — changed\n');
});

test('restore requests cannot traverse paths or write through symlinks', { skip: SKIP }, async () => {
  const bad = [
    // String concatenation on purpose: path.join would normalise ".." away.
    { target: { type: 'alternate', path: `${root}${path.sep}restores${path.sep}..${path.sep}x` } },
    { target: { type: 'alternate', path: 'relative' } },
    { paths: ['/etc/../root'], target: { type: 'alternate', path: path.join(root, 'restores', 'y') } },
    { paths: ['relative/path'], target: { type: 'alternate', path: path.join(root, 'restores', 'y') } },
    { snapshotId: '../../config', target: { type: 'alternate', path: path.join(root, 'restores', 'y') } },
  ];
  for (const b of bad) {
    const r = await req('POST', '/api/backup/restore', { stepUp: true, body: { snapshotId: secondSnap, destinationId: destId, conflict: 'skip', ...b } });
    assert.equal(r.status, 400, `${JSON.stringify(b)} → ${r.status} ${r.text}`);
  }
  if (!isWin) {
    const link = path.join(root, 'restores', 'link-out');
    fs.symlinkSync(path.join(root, 'home'), link);
    const r = await req('POST', '/api/backup/restore', { body: { snapshotId: secondSnap, destinationId: destId, conflict: 'skip', target: { type: 'alternate', path: path.join(link, 'sub') } } });
    const op = r.status === 200 ? await waitOp(r.json.id) : null;
    assert.ok(r.status === 400 || (op && op.status === 'failed'), 'target through a symlink is refused');
    assert.ok(!fs.existsSync(path.join(root, 'home', 'sub')));
    const sys = await req('POST', '/api/backup/restore', { stepUp: true, body: { snapshotId: secondSnap, destinationId: destId, conflict: 'skip', target: { type: 'alternate', path: '/etc' } } });
    const sop = sys.status === 200 ? await waitOp(sys.json.id) : null;
    assert.ok(sys.status === 400 || (sop && sop.status === 'failed'), 'system directories are not restore targets');
  }
});

test('server isolation: another link sees nothing and cannot use foreign ids', { skip: SKIP }, async () => {
  for (const p of ['/api/backup/destinations', '/api/backup/jobs', '/api/backup/restore-points', '/api/backup/activity']) {
    const r = await req('GET', p, { link: LINK_B });
    assert.equal(r.status, 200);
    assert.ok(!r.text.includes(destId) && !r.text.includes(jobId) && !r.text.includes('Synthetic data'), `${p} leaks nothing`);
  }
  assert.equal((await req('GET', `/api/backup/destinations/${destId}`, { link: LINK_B })).status, 404);
  assert.equal((await req('POST', `/api/backup/jobs/${jobId}/run`, { link: LINK_B, body: {} })).status, 404);
  assert.equal((await req('GET', `/api/backup/restore-points/${destId}/${secondSnap}/browse`, { link: LINK_B })).status, 404);
  assert.equal((await req('POST', '/api/backup/restore', { link: LINK_B, stepUp: true, body: { snapshotId: secondSnap, destinationId: destId, conflict: 'skip', target: { type: 'alternate', path: path.join(root, 'restores', 'z') } } })).status, 404);
  const ev = await req('GET', '/api/backup/internal/events', { link: LINK_B });
  assert.equal(ev.json.events.length, 0);
});

test('recovery kit needs step-up and allows standalone restic recovery', { skip: SKIP }, async () => {
  const no = await req('POST', `/api/backup/destinations/${destId}/recovery-kit`, { body: {} });
  assert.equal(no.status, 403);
  const kit = await req('POST', `/api/backup/destinations/${destId}/recovery-kit`, { stepUp: true, body: {} });
  assert.equal(kit.status, 200, kit.text);
  assert.equal(kit.json.repositoryPassword, 'correct horse battery staple 42');
  assert.ok(Array.isArray(kit.json.instructions) && kit.json.instructions.length > 5);
  // Use ONLY the kit (no agent, no dashboard) to list and restore.
  const env = { ...process.env, RESTIC_REPOSITORY: kit.json.repository.location, RESTIC_PASSWORD: kit.json.repositoryPassword, RESTIC_CACHE_DIR: path.join(root, 'kit-cache') };
  const ls = spawnSync(RESTIC, ['snapshots', '--json', '--tag', `job:${jobId}`], { env, encoding: 'utf-8' });
  assert.equal(ls.status, 0, ls.stderr);
  assert.equal(JSON.parse(ls.stdout).length, 2);
});

test('existing repository discovery and import (disaster recovery on a "new server")', { skip: SKIP }, async () => {
  const LINK_C = crypto.randomUUID();
  const wrong = await req('POST', '/api/backup/destinations', { link: LINK_C, body: { type: 'local', name: 'Old backups', config: { path: repoDir }, import: { password: 'wrong password 123' } } });
  assert.equal(wrong.status, 409);
  const ok = await req('POST', '/api/backup/destinations', { link: LINK_C, body: { type: 'local', name: 'Old backups', config: { path: repoDir }, import: { password: 'correct horse battery staple 42' } } });
  assert.equal(ok.status, 200, ok.text);
  const rp = await req('GET', '/api/backup/restore-points?fresh=true', { link: LINK_C });
  const snaps = rp.json.destinations[0].snapshots;
  assert.equal(snaps.length, 2, 'imported repository shows the old server\'s restore points');
  assert.ok(snaps.every(s => s.foreign), 'they are marked as coming from another server');
  const del = await req('POST', `/api/backup/restore-points/${ok.json.id}/delete`, { link: LINK_C, stepUp: true, body: { ids: [snaps[0].id] } });
  assert.notEqual(del.status, 200, 'restore points of another server cannot be deleted from the importing server');
  // A non-importing creation at an existing repository with a new key fails safely.
  const LINK_D = crypto.randomUUID();
  const dst = await req('POST', '/api/backup/destinations', { link: LINK_D, body: { type: 'local', name: 'Clash', config: { path: repoDir } } });
  const init = await req('POST', `/api/backup/destinations/${dst.json.id}/init`, { link: LINK_D, body: {} });
  assert.equal(init.status, 409, 'an existing repository is never re-initialised or overwritten');
  const disc = await req('POST', `/api/backup/destinations/${dst.json.id}/discover`, { link: LINK_D, body: {} });
  assert.equal(disc.json.repositories.length, 1);
});

test('database dumps are application-consistent files inside the restore point', { skip: SKIP }, async () => {
  const state = { containers: [{ ID: 'aaaabbbbcccc1111', Names: 'pgdb', project: 'proj-backup', service: 'pgdb', State: 'running', Status: 'Up', Image: 'postgres:16', mounts: [] }], volumes: {}, networks: ['bridge'], databases: { pgdb: 'CREATE TABLE synthetic (id int);' } };
  fs.writeFileSync(path.join(root, 'docker', 'state.json'), JSON.stringify(state));
  const j = await req('POST', '/api/backup/jobs', { body: { name: 'DB', destinationIds: [destId], sources: { databases: [{ container: 'pgdb', engine: 'postgres' }] }, retention: { mode: 'keep-all' } } });
  assert.equal(j.status, 200, j.text);
  const op = await waitOp((await req('POST', `/api/backup/jobs/${j.json.id}/run`, { body: {} })).json.id);
  assert.equal(op.status, 'succeeded', JSON.stringify(op));
  const m = await req('GET', `/api/backup/restore-points/${destId}/search?q=pgdb.sql&snapshot=${op.results[0].snapshotId}`);
  assert.equal(m.json.matches.length, 1);
  // Database restore requires step-up and pipes the dump into the container.
  const body = { snapshotId: op.results[0].snapshotId, destinationId: destId, target: { type: 'alternate', path: path.join(root, 'restores', 'db') }, database: { container: 'pgdb', engine: 'postgres', dumpPath: m.json.matches[0].path } };
  assert.equal((await req('POST', '/api/backup/restore', { body })).status, 403);
  const rop = await waitOp((await req('POST', '/api/backup/restore', { stepUp: true, body })).json.id);
  assert.equal(rop.status, 'succeeded', JSON.stringify(rop));
  const st = JSON.parse(fs.readFileSync(path.join(root, 'docker', 'state.json'), 'utf-8'));
  assert.match(st.restoredDatabases.pgdb, /CREATE TABLE synthetic/);
  // A failing dump fails the backup instead of producing an empty restore point.
  state.failDump = ['pgdb'];
  fs.writeFileSync(path.join(root, 'docker', 'state.json'), JSON.stringify(state));
  const bad = await waitOp((await req('POST', `/api/backup/jobs/${j.json.id}/run`, { body: {} })).json.id);
  assert.equal(bad.status, 'failed');
  assert.match(JSON.stringify(bad.errors), /dump of pgdb failed/);
});

test('the agent never backs up its own vault, key, credentials or the repository itself', { skip: SKIP }, async () => {
  fs.writeFileSync(path.join(root, 'data', 'agent.json'), '[{"serverId":"x","agentSecret":"synthetic-secret"}]');
  const j = await req('POST', '/api/backup/jobs', { body: { name: 'Whole test root', destinationIds: [destId], sources: { paths: [root] }, exclusions: { directories: [path.join(root, 'restores')] }, retention: { mode: 'keep-all' } } });
  assert.equal(j.status, 200, j.text);
  const op = await waitOp((await req('POST', `/api/backup/jobs/${j.json.id}/run`, { body: {} })).json.id);
  assert.ok(['succeeded', 'partial'].includes(op.status), JSON.stringify(op));
  const snap = op.results[0].snapshotId;
  for (const name of ['vault.json', 'master.key', 'agent.json', 'events.jsonl']) {
    const m = await req('GET', `/api/backup/restore-points/${destId}/search?q=${name}&snapshot=${snap}`);
    assert.equal(m.json.matches.length, 0, `${name} must not be in backups`);
  }
  const repoFiles = await req('GET', `/api/backup/restore-points/${destId}/search?q=*local-a*&snapshot=${snap}`);
  assert.equal(repoFiles.json.matches.length, 0, 'the backup repository is not backed up into itself');
  const ok = await req('GET', `/api/backup/restore-points/${destId}/search?q=readme.txt&snapshot=${snap}`);
  assert.ok(ok.json.matches.length >= 1, 'ordinary files are included');
  await req('POST', `/api/backup/jobs/${j.json.id}/delete`, { body: {} });
});

test('cancelling a running backup leaves no restore point', { skip: SKIP }, async () => {
  const big = path.join(root, 'bigsource');
  fs.mkdirSync(big, { recursive: true });
  for (let i = 0; i < 60; i++) fs.writeFileSync(path.join(big, `f${i}.bin`), crypto.randomBytes(2 * 1024 * 1024));
  const j = await req('POST', '/api/backup/jobs', { body: { name: 'Big', destinationIds: [destId], sources: { paths: [big] }, retention: { mode: 'keep-all' } } });
  const before = (await req('GET', `/api/backup/restore-points?destinationId=${destId}&fresh=true`)).json.destinations[0].snapshots.length;
  const run = await req('POST', `/api/backup/jobs/${j.json.id}/run`, { body: {} });
  for (let i = 0; i < 100; i++) { const o = (await req('GET', `/api/backup/operations/${run.json.id}`)).json; if (o.status === 'running' && /Backing up/.test(o.phase)) break; await sleep(50); }
  const c = await req('POST', `/api/backup/operations/${run.json.id}/cancel`, { body: {} });
  assert.equal(c.status, 200, c.text);
  const op = await waitOp(run.json.id);
  assert.equal(op.status, 'cancelled', JSON.stringify(op));
  const after = (await req('GET', `/api/backup/restore-points?destinationId=${destId}&fresh=true`)).json.destinations[0].snapshots.length;
  assert.equal(after, before, 'no partial restore point');
});

// A bandwidth-limited repository and fresh random data, so a backup is
// certainly still running while the test looks at it.
async function throttledJob(name) {
  const dir = path.join(root, `src-${name}`);
  fs.mkdirSync(dir, { recursive: true });
  for (let i = 0; i < 16; i++) fs.writeFileSync(path.join(dir, `r${i}.bin`), crypto.randomBytes(2 * 1024 * 1024));
  const d = await req('POST', '/api/backup/destinations', { body: { type: 'local', name: `Throttled ${name}`, config: { path: path.join(root, 'repos', `throttled-${name}`) }, options: { uploadKiB: 256 } } });
  assert.equal(d.status, 200, d.text);
  const j = await req('POST', '/api/backup/jobs', { body: { name: `Throttled ${name}`, destinationIds: [d.json.id], sources: { paths: [dir] }, retention: { mode: 'keep-all' } } });
  assert.equal(j.status, 200, j.text);
  return j.json.id;
}

async function restartApi(extra) {
  if (isWin) spawnSync('taskkill', ['/pid', String(api.pid), '/T', '/F'], { stdio: 'ignore' }); else api.kill('SIGKILL');
  await sleep(800);
  api = await startApi(extra);
}

test('a running backup shows live progress and its log in the operations list', { skip: SKIP }, async () => {
  await restartApi({ AGENT_BACKUP_PROGRESS_NOTE_MS: '1000' });
  const jid = await throttledJob('live');
  const run = await req('POST', `/api/backup/jobs/${jid}/run`, { body: {} });
  assert.equal(run.status, 200, run.text);
  let live = null;
  for (let i = 0; i < 300; i++) {
    const list = (await req('GET', '/api/backup/operations')).json;
    live = list.running.find(o => o.id === run.json.id);
    if (live && live.progress && live.progress.finishing && live.log.some(e => e.level === 'progress')) break;
    await sleep(100);
  }
  assert.ok(live, 'the running backup is listed');
  assert.equal(live.jobId, jid);
  assert.ok(live.progress && live.progress.totalFiles === 16, `progress reported: ${JSON.stringify(live.progress)}`);
  assert.ok(live.progress.bytesDone >= 0 && live.progress.totalBytes >= 32 * 1024 * 1024);
  const msgs = live.log.map(e => e.message);
  assert.ok(msgs.some(m => /^Reading files and uploading new data/.test(m)), JSON.stringify(msgs));
  assert.ok(msgs.includes('Counted 16 files, 32.0 MB in total.'), JSON.stringify(msgs));
  // Reading is done long before the throttled upload: reported as such, not as a stuck 100%.
  assert.match(live.phase, /^Finishing the upload to Throttled live$/);
  assert.ok(msgs.some(m => /^Every file has been read./.test(m)), JSON.stringify(msgs));
  assert.ok(live.log.some(e => e.level === 'progress' && /^Still uploading the remaining data/.test(e.message)), JSON.stringify(msgs));
  const c = await req('POST', `/api/backup/operations/${run.json.id}/cancel`, { body: {} });
  assert.equal(c.status, 200, c.text);
  const op = await waitOp(run.json.id);
  assert.equal(op.status, 'cancelled');
  assert.ok(op.log.some(e => e.message === 'Cancel requested by tester@example.test.'), JSON.stringify(op.log));
  assert.equal(op.log[op.log.length - 1].message, 'Cancelled');
});

test('stopping the agent interrupts a running backup: reported as interrupted, not cancelled', { skip: SKIP || (isWin ? 'needs POSIX signals' : false) }, async () => {
  const jid = await throttledJob('stop');
  const run = await req('POST', `/api/backup/jobs/${jid}/run`, { body: {} });
  for (let i = 0; i < 300; i++) { const o = (await req('GET', `/api/backup/operations/${run.json.id}`)).json; if (o.status === 'running' && /Backing up/.test(o.phase)) break; await sleep(100); }
  await sleep(500);
  const exited = new Promise(r => api.once('exit', r));
  api.kill('SIGTERM');
  await exited;
  api = await startApi();
  let rec = null;
  for (let i = 0; i < 60 && !rec; i++) {
    rec = (await req('GET', '/api/backup/activity?limit=200')).json.operations.find(o => o.id === run.json.id);
    if (!rec) await sleep(250);
  }
  assert.ok(rec, 'the run is in the history after the restart');
  assert.equal(rec.status, 'interrupted');
  const ev = (await req('GET', '/api/backup/internal/events')).json.events.filter(e => e.operationId === run.json.id);
  assert.ok(ev.some(e => e.type === 'backup.interrupted'), JSON.stringify(ev));
  assert.ok(!ev.some(e => e.type === 'backup.cancelled'), 'not reported as cancelled by the user');
});

test('an agent crash mid-backup is reported as interrupted after restart', { skip: SKIP }, async () => {
  // Fresh random data to a bandwidth-limited repository, so the backup is
  // certainly still running when the agent "crashes" (fast machines would
  // otherwise finish first).
  const crashSrc = path.join(root, 'crashsource');
  fs.mkdirSync(crashSrc, { recursive: true });
  for (let i = 0; i < 20; i++) fs.writeFileSync(path.join(crashSrc, `c${i}.bin`), crypto.randomBytes(2 * 1024 * 1024));
  const slow = await req('POST', '/api/backup/destinations', { body: { type: 'local', name: 'Slow repo', config: { path: path.join(root, 'repos', 'slow') }, options: { uploadKiB: 256 } } });
  assert.equal(slow.status, 200, slow.text);
  const j = await req('POST', '/api/backup/jobs', { body: { name: 'Crash', destinationIds: [slow.json.id], sources: { paths: [crashSrc] }, retention: { mode: 'keep-all' } } });
  const run = await req('POST', `/api/backup/jobs/${j.json.id}/run`, { body: {} });
  for (let i = 0; i < 300; i++) { const o = (await req('GET', `/api/backup/operations/${run.json.id}`)).json; if (o.status === 'running' && /Backing up/.test(o.phase)) break; await sleep(100); }
  await sleep(1000);
  const cacheDir = path.join(root, 'data', 'backup', 'links', LINK_A, 'cache');
  if (isWin) spawnSync('taskkill', ['/pid', String(api.pid), '/T', '/F'], { stdio: 'ignore' }); else api.kill('SIGKILL');
  await sleep(800);
  api = await startApi({ AGENT_BACKUP_SCHEDULER: 'true', AGENT_BACKUP_TICK_MS: '500' });
  let rec = null;
  for (let i = 0; i < 60 && !rec; i++) {
    const h = (await req('GET', '/api/backup/activity?limit=200')).json;
    rec = h.operations.find(o => o.id === run.json.id && o.status === 'interrupted');
    if (!rec) await sleep(250);
  }
  assert.ok(rec, 'interrupted operation recorded after restart');
  const ev = (await req('GET', '/api/backup/internal/events')).json;
  assert.ok(ev.events.some(e => e.type === 'backup.interrupted' && e.operationId === run.json.id));
  assert.ok(ev.epoch && ev.latestSeq >= ev.events.length);
  if (process.platform === 'linux') {
    // A restic process that outlived the crashed agent is identified as ours
    // and stopped by the restarted agent.
    const ours = () => fs.readdirSync('/proc').filter(p => /^\d+$/.test(p)).filter(p => {
      try { return fs.readFileSync(`/proc/${p}/environ`, 'utf-8').split('\0').includes(`RESTIC_CACHE_DIR=${cacheDir}`) && /restic/.test(fs.readFileSync(`/proc/${p}/cmdline`, 'utf-8')); } catch { return false; }
    });
    for (let i = 0; i < 40 && ours().length; i++) await sleep(250);
    assert.deepEqual(ours(), [], 'no orphaned restic process left');
  }
  // The repositories are still consistent and usable.
  for (const id of [destId, slow.json.id]) {
    const chk = await waitOp((await req('POST', `/api/backup/destinations/${id}/check`, { body: { readDataPercent: 10 } })).json.id);
    assert.equal(chk.status, 'succeeded', JSON.stringify(chk));
  }
});

test('retention apply needs step-up and only removes this job\'s unprotected restore points', { skip: SKIP }, async () => {
  assert.equal((await req('POST', `/api/backup/jobs/${jobId}/retention/apply`, { body: {} })).status, 403);
  // Unprotect the first (step-up) so keepLast=1 can now remove it.
  const un = await req('POST', `/api/backup/restore-points/${destId}/${firstSnap}/protect`, { stepUp: true, body: { protected: false } });
  assert.equal(un.status, 200, un.text);
  const otherJobsBefore = (await req('GET', `/api/backup/restore-points?destinationId=${destId}&fresh=true`)).json.destinations[0].snapshots.filter(s => s.jobId !== jobId).length;
  const op = await waitOp((await req('POST', `/api/backup/jobs/${jobId}/retention/apply`, { stepUp: true, body: {} })).json.id);
  assert.equal(op.status, 'succeeded', JSON.stringify(op));
  const snaps = (await req('GET', `/api/backup/restore-points?destinationId=${destId}&fresh=true`)).json.destinations[0].snapshots;
  assert.equal(snaps.filter(s => s.jobId === jobId).length, 1);
  assert.equal(snaps.filter(s => s.jobId !== jobId).length, otherJobsBefore, 'other jobs untouched');
});

test('deleting a connection requires step-up; deleting data removes only the repository', { skip: SKIP }, async () => {
  // A repository is never created in a folder that already holds other files.
  const busy = path.join(root, 'repos', 'busy');
  fs.mkdirSync(busy, { recursive: true });
  fs.writeFileSync(path.join(busy, 'someone-elses.txt'), 'x');
  const b = await req('POST', '/api/backup/destinations', { body: { type: 'local', name: 'Busy dir', config: { path: busy } } });
  const bi = await req('POST', `/api/backup/destinations/${b.json.id}/init`, { body: {} });
  assert.equal(bi.status, 409, bi.text);
  assert.match(bi.json.error, /not empty/);
  if (!isWin) assert.equal((await req('POST', '/api/backup/destinations', { body: { type: 'local', name: 'x', config: { path: '/etc/backups' } } })).status, 400, 'system locations refused');

  const other = path.join(root, 'repos', 'shared');
  fs.mkdirSync(other, { recursive: true });
  const d = await req('POST', '/api/backup/destinations', { body: { type: 'local', name: 'Shared dir', config: { path: other } } });
  await req('POST', `/api/backup/destinations/${d.json.id}/init`, { body: {} });
  assert.ok(fs.existsSync(path.join(other, 'config')));
  // Files someone puts next to the repository later must survive its deletion.
  fs.writeFileSync(path.join(other, 'unrelated.txt'), 'not ours');
  assert.equal((await req('POST', `/api/backup/destinations/${d.json.id}/delete`, { body: { deleteData: true } })).status, 403);
  const del = await req('POST', `/api/backup/destinations/${d.json.id}/delete`, { stepUp: true, body: { deleteData: true } });
  assert.equal(del.status, 200, del.text);
  assert.ok(!fs.existsSync(path.join(other, 'config')) && !fs.existsSync(path.join(other, 'data')));
  assert.equal(fs.readFileSync(path.join(other, 'unrelated.txt'), 'utf-8'), 'not ours', 'unrelated files survive');
  // A connection still used by a job cannot be removed.
  assert.equal((await req('POST', `/api/backup/destinations/${destId}/delete`, { stepUp: true, body: {} })).status, 409);
});

test('logs and events never contain secrets', { skip: SKIP }, async () => {
  const linkDir = path.join(root, 'data', 'backup', 'links', LINK_A);
  const text = ['history.jsonl', 'events.jsonl', 'state.json', 'config.json'].map(f => { try { return fs.readFileSync(path.join(linkDir, f), 'utf-8'); } catch { return ''; } }).join('\n') + api.logs();
  assert.ok(!text.includes('correct horse battery staple'), 'repository password absent');
  assert.ok(fs.readdirSync(path.join(linkDir, 'tmp')).length === 0, 'no leftover temporary credential files');
});
