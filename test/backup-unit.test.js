// Unit tests for the backup modules that need no external programs:
// schedules (cron, time zones, DST), the scheduler's missed/overlap/window/
// retry rules, input validation, secret redaction, error classification and
// mount-table analysis.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const cron = require('../backup-cron');
const model = require('../backup-model');
const { Scheduler } = require('../backup-scheduler');
const { redactor, classify, hostToSnapshotPath } = require('../backup-engine');
const bfs = require('../backup-fs');

const iso = t => new Date(t).toISOString();
const MIN = 60_000, HOUR = 3_600_000, DAY = 86_400_000;

test('cron: parsing, ranges, steps, names and errors', () => {
  const c = cron.parseCron('*/15 9-17 * jan-mar mon-fri');
  assert.deepEqual([...c.minutes], [0, 15, 30, 45]);
  assert.deepEqual([...c.hours], [9, 10, 11, 12, 13, 14, 15, 16, 17]);
  assert.deepEqual([...c.months], [1, 2, 3]);
  assert.deepEqual([...c.dow].sort(), [1, 2, 3, 4, 5]);
  assert.equal(cron.parseCron('@daily').source, '0 0 * * *');
  assert.ok(cron.parseCron('0 0 * * 7').dow.has(0), 'day 7 means Sunday');
  for (const bad of ['', '* * * *', '60 * * * *', '* 24 * * *', '* * 0 * *', '* * * 13 *', '*/0 * * * *', '1-2-3 * * * *', 'a b c d e', '* * * * * *', '$(reboot) * * * *']) {
    assert.throws(() => cron.parseCron(bad), /./, `"${bad}" must be rejected`);
  }
});

test('cron: next runs in a time zone, Vixie day-of-month/day-of-week OR', () => {
  const s = cron.normalizeSchedule({ type: 'cron', expression: '0 12 1 * mon', timezone: 'UTC' });
  // 2026-12-06 is a Sunday → next is Monday 7th (dow) before the 1st (dom).
  assert.equal(iso(cron.nextRunFor(s, { afterMs: Date.UTC(2026, 11, 6, 0) })), '2026-12-07T12:00:00.000Z');
  const first = cron.nextRunFor(cron.normalizeSchedule({ type: 'cron', expression: '0 12 1 * *' }), { afterMs: Date.UTC(2026, 11, 6) });
  assert.equal(iso(first), '2027-01-01T12:00:00.000Z');
  const tokyo = cron.normalizeSchedule({ type: 'daily', time: '09:00', timezone: 'Asia/Tokyo' });
  assert.equal(iso(cron.nextRunFor(tokyo, { afterMs: Date.UTC(2026, 11, 6, 0) })), '2026-12-07T00:00:00.000Z');
  const last = cron.normalizeSchedule({ type: 'monthly', dayOfMonth: 'last', time: '23:30', timezone: 'UTC' });
  assert.equal(iso(cron.nextRunFor(last, { afterMs: Date.UTC(2028, 1, 1) })), '2028-02-29T23:30:00.000Z', 'leap year');
  const d31 = cron.normalizeSchedule({ type: 'monthly', dayOfMonth: 31, time: '00:00', timezone: 'UTC' });
  assert.equal(iso(cron.nextRunFor(d31, { afterMs: Date.UTC(2027, 3, 1) })), '2027-05-31T00:00:00.000Z', 'months without day 31 are skipped');
  const weekly = cron.normalizeSchedule({ type: 'weekly', days: [6, 0], time: '05:00', timezone: 'Europe/London' });
  assert.equal(iso(cron.nextRunFor(weekly, { afterMs: Date.UTC(2026, 11, 7) })), '2026-12-12T05:00:00.000Z');
});

test('cron: daylight-saving gaps are skipped and repeated times run once', () => {
  const s = cron.normalizeSchedule({ type: 'daily', time: '02:30', timezone: 'America/New_York' });
  // 2027-03-14: 02:00 → 03:00 (no 02:30). 2027-11-07: 02:00 → 01:00 (01:xx twice).
  const runs = [];
  let t = Date.UTC(2027, 2, 12, 12), last = null;
  for (let i = 0; i < 3; i++) { t = cron.nextRunFor(s, { afterMs: t, lastRunAt: last }); last = t; runs.push(iso(t)); }
  assert.deepEqual(runs, ['2027-03-13T07:30:00.000Z', '2027-03-15T06:30:00.000Z', '2027-03-16T06:30:00.000Z']);
  const fb = cron.normalizeSchedule({ type: 'daily', time: '01:30', timezone: 'America/New_York' });
  const fall = [];
  t = Date.UTC(2027, 10, 6, 12); last = null;
  for (let i = 0; i < 3; i++) { t = cron.nextRunFor(fb, { afterMs: t, lastRunAt: last }); last = t; fall.push(iso(t)); }
  assert.deepEqual(fall, ['2027-11-07T05:30:00.000Z', '2027-11-08T06:30:00.000Z', '2027-11-09T06:30:00.000Z'], '01:30 on the fall-back day runs once');
  assert.throws(() => cron.normalizeSchedule({ type: 'once', at: '2027-03-14T02:30', timezone: 'America/New_York' }), /does not exist/);
});

test('schedules: validation of every type', () => {
  assert.throws(() => cron.normalizeSchedule({ type: 'interval', everyMinutes: 1 }), /between 5 minutes/);
  assert.throws(() => cron.normalizeSchedule({ type: 'daily', time: '25:00' }), /HH:MM/);
  assert.throws(() => cron.normalizeSchedule({ type: 'weekly', time: '01:00', days: [] }), /day of the week/);
  assert.throws(() => cron.normalizeSchedule({ type: 'hourly', minute: 5, everyHours: 5 }), /divide 24/);
  assert.throws(() => cron.normalizeSchedule({ type: 'daily', time: '01:00', timezone: 'Mars/Olympus' }), /time zone/);
  assert.throws(() => cron.normalizeSchedule({ type: 'shell', command: 'rm -rf /' }), /Unknown schedule type/);
  const once = cron.normalizeSchedule({ type: 'once', at: '2027-01-01T10:00', timezone: 'UTC' });
  assert.equal(cron.nextRunFor(once, { afterMs: Date.UTC(2026, 0, 1) }), Date.UTC(2027, 0, 1, 10));
  assert.equal(cron.nextRunFor(once, { afterMs: Date.UTC(2027, 0, 2), lastRunAt: Date.UTC(2027, 0, 1, 10) }), null, 'one-off schedules fire once');
  const every = cron.normalizeSchedule({ type: 'interval', everyMinutes: 45 });
  assert.equal(cron.nextRunFor(every, { afterMs: 1000 * MIN, lastRunAt: 1000 * MIN }), 1045 * MIN);
});

test('maintenance windows, including ones spanning midnight', () => {
  const w = cron.normalizeWindow({ start: '22:00', end: '04:00', timezone: 'UTC', days: [5] }); // Friday night
  assert.equal(cron.inWindow(w, Date.UTC(2026, 11, 4, 23)), true, 'Fri 23:00');
  assert.equal(cron.inWindow(w, Date.UTC(2026, 11, 5, 3, 59)), true, 'Sat 03:59 belongs to Friday\'s window');
  assert.equal(cron.inWindow(w, Date.UTC(2026, 11, 5, 4)), false);
  assert.equal(cron.inWindow(w, Date.UTC(2026, 11, 3, 23)), false, 'Thursday');
  assert.equal(iso(cron.nextWindowStart(w, Date.UTC(2026, 11, 5, 12))), '2026-12-11T22:00:00.000Z');
});

// ─── Scheduler ───────────────────────────────────────────────────────────────
function fakeRuntime(job, { running = false, state = null } = {}) {
  const st = state || { jobs: {}, running: {}, verification: {}, destinations: {} };
  const rt = {
    starts: [], events: [], checks: [],
    link: { state: st, updateState: async fn => { await fn(st); } },
    config: { jobs: [job], destinations: [] },
    settings: { timezone: 'UTC', verification: { enabled: false } },
    runningForJob: () => (running ? { id: 'op-x' } : null),
    startBackup(id, o) { this.starts.push({ id, ...o }); return {}; },
    startCheck(id, o) { this.checks.push({ id, ...o }); },
    emit: async e => { rt.events.push(e); },
  };
  return rt;
}

function makeJob(over = {}) {
  return {
    id: 'job-aaaaaa', name: 'Nightly', enabled: true, paused: false, createdAt: '2026-12-01T10:00:00.000Z', updatedAt: '2026-12-01T10:00:00.000Z',
    schedules: [cron.normalizeSchedule({ id: 'sch-aaaaaa', type: 'daily', time: '03:00', timezone: 'UTC' })],
    scheduleOptions: { runMissed: true, retry: { enabled: true, intervalMinutes: 15, maxAttempts: 3 }, maxDurationMinutes: null, window: null },
    ...over,
  };
}

test('scheduler: runs once when due, never twice for the same occurrence', async () => {
  const job = makeJob();
  const rt = fakeRuntime(job);
  const s = new Scheduler({ store: { linkIds: () => [] }, runtimeFor: () => rt });
  await s.tickLink(rt, Date.UTC(2026, 11, 2, 2, 59));
  assert.equal(rt.starts.length, 0);
  await s.tickLink(rt, Date.UTC(2026, 11, 2, 3, 0, 20));
  assert.equal(rt.starts.length, 1);
  assert.equal(rt.starts[0].trigger, 'schedule');
  await s.tickLink(rt, Date.UTC(2026, 11, 2, 3, 0, 40));
  assert.equal(rt.starts.length, 1, 'same occurrence not repeated');
  assert.equal(rt.link.state.jobs[job.id].nextRunAt, Date.UTC(2026, 11, 3, 3));
});

test('scheduler: missed runs after downtime → one catch-up run and a notification', async () => {
  const job = makeJob();
  const rt = fakeRuntime(job);
  const s = new Scheduler({ store: { linkIds: () => [] }, runtimeFor: () => rt });
  await s.tickLink(rt, Date.UTC(2026, 11, 5, 12)); // three nights missed
  assert.equal(rt.starts.length, 1, 'only ONE catch-up, not one per missed night');
  assert.equal(rt.starts[0].trigger, 'missed');
  assert.equal(rt.events.filter(e => e.type === 'backup.missed').length, 1);
  await s.tickLink(rt, Date.UTC(2026, 11, 5, 12, 1));
  assert.equal(rt.starts.length, 1);

  const job2 = makeJob({ scheduleOptions: { ...makeJob().scheduleOptions, runMissed: false } });
  const rt2 = fakeRuntime(job2);
  await s.tickLink(rt2, Date.UTC(2026, 11, 5, 12));
  assert.equal(rt2.starts.length, 0, 'catch-up disabled');
  assert.equal(rt2.events[0].type, 'backup.missed', 'still reported');
});

test('scheduler: overlap is prevented and reported', async () => {
  const job = makeJob();
  const rt = fakeRuntime(job, { running: true });
  const s = new Scheduler({ store: { linkIds: () => [] }, runtimeFor: () => rt });
  await s.tickLink(rt, Date.UTC(2026, 11, 2, 3, 0, 10));
  assert.equal(rt.starts.length, 0);
  assert.equal(rt.events[0].type, 'backup.skipped');
});

test('scheduler: maintenance window defers, then runs (not as "missed")', async () => {
  const job = makeJob({ scheduleOptions: { ...makeJob().scheduleOptions, window: cron.normalizeWindow({ start: '04:00', end: '05:00', timezone: 'UTC' }) } });
  const rt = fakeRuntime(job);
  const s = new Scheduler({ store: { linkIds: () => [] }, runtimeFor: () => rt });
  await s.tickLink(rt, Date.UTC(2026, 11, 2, 3, 0, 10));
  assert.equal(rt.starts.length, 0);
  assert.equal(rt.events[0].type, 'backup.deferred');
  await s.tickLink(rt, Date.UTC(2026, 11, 2, 4, 0, 5));
  assert.equal(rt.starts.length, 1);
  assert.equal(rt.starts[0].trigger, 'schedule');
});

test('scheduler: pending retries run; paused jobs never run', async () => {
  const state = { jobs: { 'job-aaaaaa': { retry: { attempt: 2, at: Date.UTC(2026, 11, 2, 1) } } }, running: {}, verification: {}, destinations: {} };
  const rt = fakeRuntime(makeJob(), { state });
  const s = new Scheduler({ store: { linkIds: () => [] }, runtimeFor: () => rt });
  await s.tickLink(rt, Date.UTC(2026, 11, 2, 1, 0, 30));
  assert.deepEqual(rt.starts.map(x => [x.trigger, x.attempt]), [['retry', 2]]);
  assert.equal(state.jobs['job-aaaaaa'].retry, null);

  const paused = fakeRuntime(makeJob({ paused: true }));
  await s.tickLink(paused, Date.UTC(2026, 11, 5, 12));
  assert.equal(paused.starts.length, 0);
  assert.equal(paused.link.state.jobs['job-aaaaaa'].nextRunAt, null);
});

// ─── Model validation ────────────────────────────────────────────────────────
test('model: paths, remote paths and snapshot paths reject traversal and injection', () => {
  const abs = process.platform === 'win32' ? 'C:\\data' : '/data';
  assert.equal(model.absPath(abs), abs);
  for (const bad of ['relative', '../x', `${abs}/../etc`, `${abs}/./x`, '', 'C:', `${abs}\u0000x`, `${abs}\nx`]) {
    assert.throws(() => model.absPath(bad), /./, JSON.stringify(bad));
  }
  assert.equal(model.remotePath('backups//server-1/'), 'backups/server-1');
  assert.throws(() => model.remotePath('backups/../../other-bucket'));
  assert.throws(() => model.snapshotPath('/a/../b'));
  assert.throws(() => model.snapshotPath('a/b'));
  assert.equal(model.snapshotPath('/srv/www/'), '/srv/www');
});

test('model: secrets are write-only and tokens are reduced to known fields', () => {
  const d = model.normalizeDestination({ type: 's3', name: 'S3', config: { region: 'eu-west-1', bucket: 'my-backups' } });
  const pub = model.publicDestination(d, { accessKeyId: 'AKIAEXAMPLE', secretAccessKey: 'shh', repoPassword: 'pw' });
  assert.deepEqual(pub.secretsSet, { accessKeyId: true, secretAccessKey: true });
  assert.ok(!JSON.stringify(pub).includes('shh') && !JSON.stringify(pub).includes('AKIAEXAMPLE'));
  const s = model.normalizeSecrets('gdrive', { token: JSON.stringify({ access_token: 'a', refresh_token: 'r', expiry: '2030-01-01T00:00:00Z', evil: 'x' }) });
  assert.deepEqual(Object.keys(JSON.parse(s.token)).sort(), ['access_token', 'expiry', 'refresh_token', 'token_type']);
  assert.throws(() => model.normalizeSecrets('gdrive', { token: 'not json' }), /JSON/);
  assert.throws(() => model.normalizeDestination({ type: 'sftp', name: 'x', config: { host: 'h.example', user: 'u', hostKey: 'ssh-rsa $(id)' } }), /Host key/);
  assert.throws(() => model.normalizeDestination({ type: 'sftp', name: 'x', config: { host: 'evil.example;rm -rf /', user: 'u' } }), /Host/);
});

test('model: jobs need sources and existing destinations; retention needs a rule', () => {
  const dests = [{ id: 'dst-aaaaaa' }];
  const abs = process.platform === 'win32' ? 'C:\\srv' : '/srv';
  assert.throws(() => model.normalizeJob({ name: 'x', destinationIds: ['dst-aaaaaa'], sources: {} }, { destinations: dests }), /Select at least one/);
  assert.throws(() => model.normalizeJob({ name: 'x', destinationIds: ['dst-bbbbbb'], sources: { paths: [abs] } }, { destinations: dests }), /does not exist/);
  assert.throws(() => model.normalizeJob({ name: 'x', destinationIds: ['dst-aaaaaa'], sources: { databases: [{ container: 'db; rm -rf /', engine: 'postgres' }] } }, { destinations: dests }), /container/);
  assert.throws(() => model.normalizeRetention({ mode: 'policy' }), /at least one rule/);
  const sizeOnly = model.normalizeRetention({ mode: 'policy', maxSizeGB: 10 });
  assert.equal(sizeOnly.keepLast, 1, 'size-only policies always keep the newest backup');
  const j = model.normalizeJob({ name: 'ok', destinationIds: ['dst-aaaaaa'], sources: { paths: [abs] }, retention: { mode: 'policy', keepDaily: 7, keepWeekly: 4, keepMonthly: 12, keepYearly: 3, keepHourly: 24 } }, { destinations: dests });
  assert.equal(j.retention.keepHourly, 24);
  assert.equal(j.method.verify, 'metadata');
  assert.equal(j.scheduleOptions.retry.maxAttempts, 3);
});

test('model: unencrypted FTP needs the setting AND an explicit confirmation', () => {
  const base = { type: 'ftp', name: 'f', config: { host: 'ftp.example.test', user: 'u', tls: 'none', allowUnencrypted: true } };
  assert.throws(() => model.normalizeDestination(base, { settings: { security: { allowUnencryptedFtp: false } } }), /disabled/);
  assert.throws(() => model.normalizeDestination({ ...base, config: { ...base.config, allowUnencrypted: false } }, { settings: { security: { allowUnencryptedFtp: true } } }), /Confirm/);
  assert.equal(model.normalizeDestination(base, { settings: { security: { allowUnencryptedFtp: true } } }).config.tls, 'none');
  assert.equal(model.normalizeDestination({ type: 'ftp', name: 'f', config: { host: 'ftp.example.test', user: 'u' } }).config.tls, 'explicit', 'FTPS is the default');
});

// ─── Engine helpers ──────────────────────────────────────────────────────────
test('redaction removes secrets, URL credentials and tokens', () => {
  const r = redactor(['hunter2-password', 'AKIA1234SECRET']);
  const out = r('failed: https://bob:pw@host/x key=AKIA1234SECRET password: hunter2-password {"access_token":"ya29.xyz","refresh_token":"1//abc"} Authorization: Bearer abc.def');
  for (const leak of ['hunter2-password', 'AKIA1234SECRET', 'bob:pw', 'ya29.xyz', '1//abc', 'abc.def']) assert.ok(!out.includes(leak), `leaked ${leak}: ${out}`);
});

test('engine errors are classified (retryable vs. needs the user)', () => {
  assert.equal(classify(12, '').kind, 'repo_password');
  assert.equal(classify(10, '').kind, 'repo_missing');
  assert.equal(classify(1, 'dial tcp: i/o timeout').retryable, true);
  assert.equal(classify(1, 'oauth2: "invalid_grant"').kind, 'auth_expired');
  assert.equal(classify(1, 'googleapi: Error 429: userRateLimitExceeded').kind, 'rate_limited');
  assert.equal(classify(1, 'write: no space left on device').kind, 'disk_full');
  assert.equal(classify(1, 'Error 507 Insufficient Storage').kind, 'storage_full');
  assert.equal(classify(1, 'AccessDenied: Access Denied status code: 403').retryable, false);
});

test('mount table: virtual and network filesystems are recognised', () => {
  const info = [
    '22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw',
    '23 22 0:21 / /proc rw - proc proc rw',
    '24 22 0:22 / /sys rw - sysfs sysfs rw',
    '25 22 0:5 / /dev rw - devtmpfs udev rw',
    '26 22 0:23 / /run rw - tmpfs tmpfs rw',
    '27 22 0:40 / /mnt/nas rw - nfs4 nas:/export rw',
    '28 22 8:17 / /mnt/usb\\040drive rw - ext4 /dev/sdb1 rw',
    '29 22 0:50 / /var/lib/docker/overlay2/abc/merged rw - overlay overlay rw',
  ].join('\n');
  const m = bfs.parseMountInfo(info);
  assert.equal(m.find(x => x.mountPoint === '/mnt/usb drive').fsType, 'ext4', 'escaped spaces decoded');
  const kinds = Object.fromEntries(m.map(x => [x.mountPoint, bfs.classifyMount(x)]));
  assert.equal(kinds['/proc'], 'virtual');
  assert.equal(kinds['/run'], 'virtual');
  assert.equal(kinds['/mnt/nas'], 'network');
  assert.equal(kinds['/mnt/usb drive'], 'disk');
  assert.equal(kinds['/var/lib/docker/overlay2/abc/merged'], 'virtual');
  assert.equal(bfs.detectDbEngine('postgres:16-alpine'), 'postgres');
  assert.equal(bfs.detectDbEngine('mariadb:11'), 'mysql');
  assert.equal(bfs.detectDbEngine('library/mongo:7'), 'mongodb');
  assert.equal(bfs.detectDbEngine('nginx:latest'), null);
  if (process.platform === 'win32') assert.equal(hostToSnapshotPath('C:\\data\\x'), '/C/data/x');
});
