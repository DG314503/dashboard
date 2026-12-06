'use strict';
// Backup operations for one dashboard link (= one server id): backups,
// verification, retention, restores and repository maintenance.
//
// Guarantees
//  • Operations run in this agent process, independent of the dashboard: a
//    closed browser, a logged-out user or an offline hub does not stop them.
//    Their live state is kept in memory and summarised in state.json, so the
//    dashboard can reconnect and an interrupted run is detected after a crash.
//  • A backup is only "succeeded" when restic reported a complete snapshot
//    AND the configured verification passed. Partial snapshots (unreadable
//    files) and unverified ones are reported as such, never as valid.
//  • Retention runs only after the newest backup of the job was verified,
//    only touches snapshots tagged with this job and this server, always
//    keeps protected snapshots, and never runs on append-only storage.
//  • Restores never follow symlinks out of an alternate target directory and
//    never write outside it; "rename" and "missing only" restores are staged
//    and merged with lstat checks.

const fsSync = require('fs');
const fs = fsSync.promises;
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { PassThrough } = require('stream');
const model = require('./backup-model');
const { Engine, EngineError, detectTools, hostToSnapshotPath, snapshotToHostPath, IS_WIN } = require('./backup-engine');
const bfs = require('./backup-fs');
const { Mutex } = require('./backup-store');

const PROTECTED_TAG = 'protected';
const LABEL_PREFIX = 'label:';
const TERMINAL = new Set(['succeeded', 'partial', 'failed', 'cancelled', 'interrupted', 'timed_out', 'skipped']);
const OP_LOG_MAX = 150;                // log entries kept while an operation runs
const PROGRESS_NOTE_MS = parseInt(process.env.AGENT_BACKUP_PROGRESS_NOTE_MS, 10) || 60_000;

class OpError extends Error {
  constructor(message, status = 400, extra = {}) { super(message); this.status = status; this.expose = true; Object.assign(this, extra); }
}

const b64url = s => Buffer.from(String(s), 'utf-8').toString('base64url');
const unb64url = s => { try { return Buffer.from(String(s), 'base64url').toString('utf-8'); } catch { return ''; } };
const nowIso = () => new Date().toISOString();

// ─── Host-wide concurrency ───────────────────────────────────────────────────
class Slots {
  constructor(n) { this.n = n; this.used = 0; this.waiters = []; }
  async acquire(signal) {
    if (this.used < this.n) { this.used++; return; }
    await new Promise((resolve, reject) => {
      const w = { resolve, reject };
      this.waiters.push(w);
      if (signal) signal.addEventListener('abort', () => {
        const i = this.waiters.indexOf(w);
        if (i >= 0) { this.waiters.splice(i, 1); reject(new OpError('Cancelled while queued.', 409, { kind: 'cancelled' })); }
      }, { once: true });
    });
    this.used++;
  }
  release() {
    this.used = Math.max(0, this.used - 1);
    const w = this.waiters.shift();
    if (w) w.resolve();
  }
}
const hostSlots = new Slots(Math.max(1, parseInt(process.env.AGENT_BACKUP_MAX_PARALLEL, 10) || 2));

// ─── Helpers ─────────────────────────────────────────────────────────────────
function escapeGlob(p) {
  return IS_WIN ? p : p.replace(/[\\*?[\]]/g, m => `\\${m}`);
}

function summarizeError(err) {
  return { message: String(err && err.message || err).slice(0, 800), kind: err && err.kind || 'unknown', retryable: Boolean(err && err.retryable) };
}

// History keeps the outline of a run's log: every phase, warning and error,
// plus its last few progress notes.
function historyLog(log = []) {
  const progress = new Set(log.filter(e => e.level === 'progress').slice(-5));
  return log.filter(e => e.level !== 'progress' || progress.has(e)).slice(-60);
}

function fmtBytes(b) {
  if (b == null || !Number.isFinite(Number(b))) return '?';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let v = Number(b), i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${i === 0 ? v : v.toFixed(v >= 100 ? 0 : 1)} ${units[i]}`;
}

function fmtDurationShort(sec) {
  const s = Math.max(0, Math.round(Number(sec) || 0));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  return h < 48 ? `${h}h ${m % 60}m` : `${Math.floor(h / 24)}d ${h % 24}h`;
}

function pickLabel(tags = []) {
  const t = tags.find(x => x.startsWith(LABEL_PREFIX));
  return t ? unb64url(t.slice(LABEL_PREFIX.length)) : '';
}

function tagValue(tags = [], prefix) {
  const t = tags.find(x => x.startsWith(prefix));
  return t ? t.slice(prefix.length) : null;
}

class LinkRuntime {
  constructor({ store, ctx, linkId, emitNudge }) {
    this.link = store.forLink(linkId);
    this.linkId = linkId;
    this.ctx = ctx;               // server.js helpers (DOCKER, execCmd, shQuote, …)
    this.ops = new Map();         // live operations
    this.slots = null;
    this.destMutex = new Map();   // per-destination exclusive operations
    this.snapshotCache = new Map();
    this.emitNudge = emitNudge || (() => {});
    this.docker = bfs.dockerTools(ctx);
  }

  // The first load after the agent starts also reconciles operations that
  // were running when it stopped — before any new operation can begin.
  async load() {
    await this.link.load();
    if (!this.slots) this.slots = new Slots(this.settings.limits.maxConcurrentJobs);
    if (!this._recovery) this._recovery = this.recoverInterrupted().catch(err => { console.error(`[agent][backup] recovery failed: ${err.message}`); });
    await this._recovery;
    return this;
  }
  get config() { return this.link.config; }
  get settings() { return this.link.config.settings; }
  engine() { return new Engine({ link: this.link, settings: this.settings }); }

  destination(id) {
    const d = this.config.destinations.find(x => x.id === id);
    if (!d) throw new OpError('Storage connection not found.', 404);
    return d;
  }
  job(id) {
    const j = this.config.jobs.find(x => x.id === id);
    if (!j) throw new OpError('Backup job not found.', 404);
    return j;
  }
  destLock(id) { let m = this.destMutex.get(id); if (!m) { m = new Mutex(); this.destMutex.set(id, m); } return m; }

  async emit(e) {
    const ev = await this.link.emit(e);
    this.emitNudge();
    return ev;
  }

  // ─── Operation lifecycle ──────────────────────────────────────────────────
  newOp(type, fields = {}) {
    const op = {
      id: model.newId('op'), type, status: 'queued', trigger: fields.trigger || 'manual',
      initiatedBy: fields.initiatedBy || null, jobId: fields.jobId || null, jobName: fields.jobName || null,
      destinationIds: fields.destinationIds || [], currentDestinationId: null, attempt: fields.attempt || 1,
      progress: null, results: [], warnings: [], errors: [], log: [], startedAt: null, queuedAt: nowIso(), finishedAt: null,
      cancellable: true, detail: fields.detail || null,
    };
    // Every phase change is also written to the operation's log.
    let phase = 'Waiting for a free slot';
    Object.defineProperty(op, 'phase', {
      enumerable: true, configurable: true,
      get: () => phase,
      set: v => { if (v && v !== phase) { phase = v; this.note(op, v); } },
    });
    const who = op.initiatedBy && op.initiatedBy.email ? ` by ${op.initiatedBy.email}` : '';
    this.note(op, `Requested (${op.trigger}${op.attempt > 1 ? `, attempt ${op.attempt}` : ''})${who}. Waiting for a free slot.`);
    op._abort = new AbortController();
    this.ops.set(op.id, op);
    return op;
  }

  publicOp(op) {
    const { _abort, _child, _shutdown, ...rest } = op;
    return rest;
  }

  // The operation's log: timestamped notes shown live on the dashboard and
  // kept (in outline) with its history. When the log is full the oldest
  // progress note goes first, so phases, warnings and errors stay visible.
  note(op, message, level = 'info') {
    const log = op.log || (op.log = []);
    log.push({ at: nowIso(), level, message: String(message).slice(0, 400) });
    if (log.length > OP_LOG_MAX) {
      const i = log.findIndex(e => e.level === 'progress');
      log.splice(i >= 0 ? i : 0, 1);
    }
  }

  // Logs engine progress: when the engine starts reporting, when it has
  // counted everything there is to do (it says so, or the total stops
  // growing), and then once a minute.
  progressNoter(op, kind) {
    let lastAt = 0, counted = false, total = null, totalSince = 0;
    return (p, { counted: countedNow = false, finishingSince = 0 } = {}) => {
      const now = Date.now();
      if (!lastAt) {
        lastAt = now;
        this.note(op, kind === 'restore' ? 'Restoring files…' : 'Reading files and uploading new data (still counting the total)…');
      }
      if (!counted && p.totalFiles != null) {
        if (p.totalFiles !== total) { total = p.totalFiles; totalSince = now; }
        if (countedNow || now - totalSince >= 10_000) {
          counted = true;
          this.note(op, `Counted ${p.totalFiles.toLocaleString('en')} files, ${fmtBytes(p.totalBytes)} in total.`);
        }
      }
      if (now - lastAt < PROGRESS_NOTE_MS) return;
      lastAt = now;
      if (finishingSince) {
        this.note(op, `Still uploading the remaining data and saving the restore point (${fmtDurationShort((now - finishingSince) / 1000)} since every file was read).`, 'progress');
        return;
      }
      const parts = [
        p.percent != null && p.totalBytes ? `${p.percent}%` : null,
        p.totalBytes ? `${fmtBytes(p.bytesDone)} of ${fmtBytes(p.totalBytes)}` : `${fmtBytes(p.bytesDone)} so far`,
        `${(p.filesDone || 0).toLocaleString('en')}${p.totalFiles != null ? ` of ${p.totalFiles.toLocaleString('en')}` : ''} files`,
        p.bytesPerSec ? `${fmtBytes(p.bytesPerSec)}/s` : null,
        p.etaSec ? `about ${fmtDurationShort(p.etaSec)} left` : null,
      ].filter(Boolean);
      this.note(op, parts.join(' · '), 'progress');
    };
  }

  listOps() { return [...this.ops.values()].map(o => this.publicOp(o)); }

  runningForJob(jobId) { return [...this.ops.values()].find(o => o.jobId === jobId && !TERMINAL.has(o.status) && ['backup'].includes(o.type)); }

  cancel(opId, by = null) {
    const op = this.ops.get(opId);
    if (!op || TERMINAL.has(op.status)) throw new OpError('That operation is not running.', 404);
    if (!op.cancellable) throw new OpError('This step cannot be interrupted safely; it will finish shortly.', 409);
    this.note(op, `Cancel requested${by && by.email ? ` by ${by.email}` : ''}.`, 'warning');
    op.phase = 'Cancelling…';
    op._abort.abort();
    return this.publicOp(op);
  }

  // The agent is stopping (service restart, agent update, server shutdown).
  // The run is interrupted, not cancelled: it stays recorded as running so
  // the next start reports it as interrupted and schedules its retry.
  interruptForShutdown() {
    for (const op of this.ops.values()) {
      if (TERMINAL.has(op.status)) continue;
      op._shutdown = true;
      try { op._abort.abort(); } catch {}
    }
  }

  // Run fn(op) inside concurrency slots, persist start/finish, emit events.
  async execute(op, fn, { exclusiveDest = null, eventOnFinish = null } = {}) {
    const signal = op._abort.signal;
    try {
      await this.slots.acquire(signal);
      try {
        await hostSlots.acquire(signal);
      } catch (e) { this.slots.release(); throw e; }
    } catch (err) {
      if (op._shutdown) return this.markInterrupted(op);
      return this.finish(op, 'cancelled', err, eventOnFinish);
    }
    op.status = 'running';
    op.startedAt = nowIso();
    op.phase = 'Starting';
    await this.link.updateState(s => { s.running[op.id] = { type: op.type, jobId: op.jobId, startedAt: op.startedAt, trigger: op.trigger, attempt: op.attempt, pid: null }; });
    try {
      const run = () => fn(op, signal);
      const outcome = exclusiveDest ? await this.destLock(exclusiveDest).run(run) : await run();
      return await this.finish(op, (outcome && outcome.status) || 'succeeded', null, eventOnFinish);
    } catch (err) {
      if (op._shutdown) return this.markInterrupted(op);
      const status = signal.aborted ? 'cancelled' : err && err.kind === 'timeout' ? 'timed_out' : 'failed';
      return await this.finish(op, status, err, eventOnFinish);
    } finally {
      hostSlots.release();
      this.slots.release();
    }
  }

  // In memory only: the running entry in the state file is left in place, so
  // recoverInterrupted() records the run, its event and its retry on the next
  // start (there may not be time to write them before the process exits).
  markInterrupted(op) {
    op.status = 'interrupted';
    op.finishedAt = nowIso();
    op.cancellable = false;
    this.note(op, 'Interrupted: the agent is stopping (service restart, agent update or server shutdown).', 'error');
    op.phase = 'Interrupted';
    return this.publicOp(op);
  }

  async finish(op, status, err, eventOnFinish) {
    op.status = status;
    op.finishedAt = nowIso();
    op.cancellable = false;
    if (err && status !== 'cancelled') {
      const msg = summarizeError(err).message;
      if (!op.log.some(e => e.message.includes(msg))) this.note(op, msg, 'error');
    }
    op.phase = { succeeded: 'Completed', partial: 'Completed with problems', failed: 'Failed', cancelled: 'Cancelled', timed_out: 'Stopped: maximum duration exceeded', skipped: 'Skipped' }[status] || status;
    if (err && !op.errors.some(e => e.message === err.message)) op.errors.push(summarizeError(err));
    await this.link.updateState(s => { delete s.running[op.id]; }).catch(() => {});
    const record = { ...this.publicOp(op), log: historyLog(op.log) };
    await this.link.appendHistory(record).catch(() => {});
    if (eventOnFinish) { try { await eventOnFinish(op, err); } catch {} }
    // Keep finished operations visible for a while, then drop them from memory.
    setTimeout(() => { if (this.ops.get(op.id) === op) this.ops.delete(op.id); }, 10 * 60_000).unref?.();
    return record;
  }

  // ─── Recovery after a crash / restart ─────────────────────────────────────
  async recoverInterrupted() {
    await this.link.load();
    const left = Object.fromEntries(Object.entries(this.link.state.running || {}).filter(([id]) => !this.ops.has(id)));
    if (!Object.keys(left).length) return [];
    const out = [];
    for (const [id, r] of Object.entries(left)) {
      // A restic process may outlive a crashed agent. Interrupt it only after
      // proving the pid is still OUR restic (pids are reused).
      if (r.pid && this.isOwnEngineProcess(r.pid)) { try { process.kill(r.pid, 'SIGINT'); } catch {} }
      const job = r.jobId ? this.config.jobs.find(j => j.id === r.jobId) : null;
      const record = {
        id, type: r.type, status: 'interrupted', trigger: r.trigger, jobId: r.jobId, jobName: job ? job.name : null,
        startedAt: r.startedAt, finishedAt: nowIso(), attempt: r.attempt || 1, results: [], warnings: [],
        errors: [{ message: 'The agent stopped while this operation was running (server restart or agent update). No restore point was recorded for the interrupted part.', kind: 'interrupted' }],
        log: [
          ...(r.startedAt ? [{ at: r.startedAt, level: 'info', message: `Started (${r.trigger || 'manual'}).` }] : []),
          { at: nowIso(), level: 'error', message: 'Interrupted: the agent stopped while this was running (service restart, agent update or server shutdown). The detailed log of the interrupted run was not kept.' },
        ],
      };
      await this.link.appendHistory(record);
      await this.emit({ type: r.type === 'restore' ? 'restore.failed' : 'backup.interrupted', severity: 'error', jobId: r.jobId, jobName: record.jobName, operationId: id, message: `${r.type === 'restore' ? 'Restore' : 'Backup'} ${record.jobName ? `"${record.jobName}" ` : ''}was interrupted by an agent restart.` });
      if (job && r.type === 'backup' && job.scheduleOptions.retry.enabled && (r.attempt || 1) <= job.scheduleOptions.retry.maxAttempts) {
        await this.link.updateState(s => {
          s.jobs[job.id] = s.jobs[job.id] || {};
          s.jobs[job.id].retry = { attempt: (r.attempt || 1) + 1, at: Date.now() + 60_000, reason: 'interrupted' };
        });
      }
      out.push(record);
    }
    await this.link.updateState(s => { for (const id of Object.keys(left)) delete s.running[id]; });
    // Stale repository locks left by the killed process are removed lazily
    // (restic unlock) before the next operation on each destination.
    for (const d of this.config.destinations) this.link.state.destinations[d.id] = { ...(this.link.state.destinations[d.id] || {}), needsUnlock: true };
    await this.link.saveState();
    // Abandoned temporary files from the crashed run.
    for (const dir of [this.link.tmpDir, this.link.stagingDir]) {
      for (const name of await fs.readdir(dir).catch(() => [])) await fs.rm(path.join(dir, name), { recursive: true, force: true }).catch(() => {});
    }
    return out;
  }

  isOwnEngineProcess(pid) {
    if (IS_WIN || !Number.isInteger(pid) || pid <= 1) return false;
    try {
      const cmd = fsSync.readFileSync(`/proc/${pid}/cmdline`, 'utf-8');
      if (!/restic/.test(cmd)) return false;
      const env = fsSync.readFileSync(`/proc/${pid}/environ`, 'utf-8').split('\0');
      return env.includes(`RESTIC_CACHE_DIR=${this.link.cacheDir}`);
    } catch { return false; }
  }

  async maybeUnlock(rctx) {
    const st = this.link.state.destinations[rctx.dest.id];
    if (!st || !st.needsUnlock) return;
    // `restic unlock` only removes STALE locks (dead processes / older than 30 min).
    await rctx.restic(['unlock'], { limits: false, timeoutMs: 120_000 }).catch(() => {});
    await this.link.updateState(s => { if (s.destinations[rctx.dest.id]) s.destinations[rctx.dest.id].needsUnlock = false; });
  }

  // ─── Repository setup ─────────────────────────────────────────────────────
  // Probe a repository: { exists, passwordOk, version, repoId }.
  async probeRepository(rctx, { timeoutMs = 120_000 } = {}) {
    const r = await rctx.restic(['cat', 'config', '--no-lock'], { collectStdout: true, limits: false, timeoutMs });
    if (r.code === 0) {
      let cfg = {}; try { cfg = JSON.parse(r.stdout); } catch {}
      return { exists: true, passwordOk: true, version: cfg.version || null, repoId: cfg.id || null };
    }
    if (r.code === 12) return { exists: true, passwordOk: false };
    if (r.code === 10) return { exists: false, passwordOk: false };
    const { engineFailure } = require('./backup-engine');
    throw engineFailure(r, r.stderrTail);
  }

  // Create the repository for a destination on first use (or adopt an
  // existing one when importing with its password).
  async ensureRepository(dest, { allowCreate = true } = {}) {
    if (dest.repo && dest.repo.initialized) return dest;
    return this.destLock(dest.id).run(async () => {
      const fresh = this.destination(dest.id);
      if (fresh.repo.initialized) return fresh;
      const secrets = await this.link.destinationSecrets(dest.id);
      if (!secrets.repoPassword) throw new OpError('This storage connection has no encryption key yet.', 409);
      const info = await this.engine().withRepo(fresh, async rctx => {
        const probe = await this.probeRepository(rctx);
        if (probe.exists && probe.passwordOk) return { repoId: probe.repoId, version: probe.version, imported: true };
        if (probe.exists && !probe.passwordOk) throw new OpError('A backup repository already exists at this location but the encryption key does not open it. Use "Import existing repository" with its password, or choose another directory.', 409);
        if (!allowCreate) throw new OpError('No backup repository exists at this location.', 404);
        if (fresh.type === 'local' || fresh.type === 'external') {
          // Only ever create a repository in an EMPTY folder, so the folder
          // holds nothing but the repository and deleting it is always safe.
          const own = new Set(['config', 'data', 'index', 'keys', 'locks', 'snapshots']);
          const names = await fs.readdir(fresh.config.path).catch(() => []);
          const foreign = names.filter(n => !own.has(n) && !n.startsWith('.dashboard-write-test'));
          if (foreign.length) throw new OpError(`${fresh.config.path} is not empty (${foreign.slice(0, 3).join(', ')}${foreign.length > 3 ? ', …' : ''}). Choose an empty folder or a new sub-folder for the backup repository.`, 409, { kind: 'config' });
          await fs.mkdir(fresh.config.path, { recursive: true, mode: 0o700 }).catch(() => {});
        }
        const { lines } = await this.engine().resticJson(rctx, ['init', '--repository-version', '2'], { limits: false, timeoutMs: 300_000 });
        const initLine = lines.find(l => l && l.message_type === 'initialized') || {};
        return { repoId: initLine.id || null, version: 2, imported: false };
      });
      await this.link.updateConfig(cfg => {
        const d = cfg.destinations.find(x => x.id === dest.id);
        if (d) d.repo = { initialized: true, imported: info.imported, repoId: info.repoId, version: info.version, initializedAt: nowIso() };
      });
      return this.destination(dest.id);
    });
  }

  // ─── Connection test ──────────────────────────────────────────────────────
  async testConnection(dest) {
    const tools = detectTools();
    const report = { ok: false, checks: [], storage: null, repository: null, hostKey: null };
    const add = (name, ok, message) => report.checks.push({ name, ok, message });
    if (!tools.restic.available || !tools.restic.supported) { add('Backup engine', false, 'restic is not installed (or too old) on this server.'); return report; }
    add('Backup engine', true, `restic ${tools.restic.version}${tools.rclone.available ? `, rclone ${tools.rclone.version}` : ''}`);
    const kind = model.DEST_TYPES[dest.type].engine;

    if (dest.type === 'sftp' && !dest.config.hostKey) {
      try {
        report.hostKey = await fetchSshHostKey(dest.config.host, dest.config.port, (dest.options.connectTimeoutSec || 30) * 1000);
        add('Server identity', false, `Confirm the server's host key fingerprint ${report.hostKey.fingerprint} to continue.`);
      } catch (err) { add('Connectivity', false, `Could not reach ${dest.config.host}:${dest.config.port} (${err.message}).`); }
      return report;
    }

    try {
      await this.engine().withRepo(dest, async rctx => {
        if (kind === 'local') {
          const p = dest.config.path;
          await fs.mkdir(p, { recursive: true, mode: 0o700 });
          const probe = path.join(p, `.dashboard-write-test-${crypto.randomBytes(4).toString('hex')}`);
          await fs.writeFile(probe, 'ok', { mode: 0o600 });
          await fs.rm(probe, { force: true });
          add('Write access', true, `Can write to ${p}`);
          const space = await bfs.diskSpace(p);
          if (space) report.storage = { totalBytes: space.totalBytes, freeBytes: space.freeBytes, usedBytes: space.totalBytes - space.freeBytes };
        } else if (kind === 'rclone') {
          const target = `dst:${rctx.remotePath || ''}`;
          const ls = await rctx.rclone(['lsjson', target, '--max-depth', '1'], { collectStdout: true });
          let listing = [];
          if (ls.code === 0) { try { listing = JSON.parse(ls.stdout || '[]'); } catch {} add('Authentication & connectivity', true, 'Connected and listed the backup directory.'); }
          else if (/directory not found|not found|404/i.test(ls.stderrTail)) add('Authentication & connectivity', true, 'Connected (the backup directory will be created).');
          else { const { classify } = require('./backup-engine'); const c = classify(ls.code, ls.stderrTail); throw new EngineError(`${c.message} ${rctx.redact(ls.stderrTail).split('\n').filter(Boolean).slice(-1)[0] || ''}`.trim(), { kind: c.kind }); }
          if (!dest.options.appendOnly) {
            const name = `.dashboard-write-test-${crypto.randomBytes(4).toString('hex')}`;
            const mk = await rctx.rclone(['mkdir', target]);
            const put = mk.code === 0 ? await rctx.rclone(['rcat', `${target}/${name}`], { stdin: 'dashboard backup write test\n' }) : mk;
            if (put.code !== 0) add('Write permission', false, `Cannot write to the backup directory: ${rctx.redact(put.stderrTail).split('\n').filter(Boolean).slice(-1)[0] || 'permission denied'}`);
            else {
              add('Write permission', true, 'Wrote a test file.');
              const del = await rctx.rclone(['deletefile', `${target}/${name}`]);
              add('Delete permission', del.code === 0, del.code === 0 ? 'Removed the test file (retention can delete expired backups).' : 'The test file could not be deleted — retention will fail unless this storage is used as append-only.');
            }
          }
          const about = await rctx.rclone(['about', 'dst:', '--json'], { collectStdout: true });
          if (about.code === 0) {
            try { const a = JSON.parse(about.stdout); report.storage = { totalBytes: a.total ?? null, usedBytes: a.used ?? null, freeBytes: a.free ?? null }; } catch {}
          }
          report.existingEntries = listing.slice(0, 20).map(e => ({ name: e.Name, isDir: e.IsDir }));
        }
        const probeTimeout = Math.round((dest.options.connectTimeoutSec || 30) * 1500);
        const probe = await this.probeRepository(rctx, { timeoutMs: probeTimeout }).catch(err => ({ error: err }));
        if (probe.error) {
          if (kind === 'rest') throw probe.error;
          add('Repository', false, probe.error.message);
        } else {
          report.repository = { exists: probe.exists, passwordOk: probe.passwordOk, version: probe.version || null };
          if (kind === 'rest') add('Authentication & connectivity', true, 'Connected to the REST server.');
          add('Repository', true, !probe.exists ? 'No repository yet — it will be created with client-side encryption on the first backup.'
            : probe.passwordOk ? 'Existing repository opened with the stored key.' : 'An existing repository was found. Import it with its password to use it.');
        }
      });
      report.ok = report.checks.every(c => c.ok || c.name === 'Delete permission');
    } catch (err) {
      add('Connection', false, err.message);
      report.ok = false;
    }
    if (report.storage && report.storage.totalBytes) report.storage.usedPercent = Math.round((report.storage.usedBytes / report.storage.totalBytes) * 1000) / 10;
    return report;
  }

  // Look one or two levels below the destination directory for restic
  // repositories (existing backups from a lost server or another install).
  async discoverRepositories(dest) {
    const kind = model.DEST_TYPES[dest.type].engine;
    const found = [];
    const isRepo = names => names.has('config') && names.has('keys') && names.has('data');
    await this.engine().withRepo(dest, async rctx => {
      if (kind === 'local') {
        const walk = async (dir, depth) => {
          const names = new Set(await fs.readdir(dir).catch(() => []));
          if (isRepo(names)) { found.push({ path: dir, relative: path.relative(dest.config.path, dir) || '.' }); return; }
          if (depth >= 2) return;
          for (const n of names) {
            const p = path.join(dir, n);
            const st = await fs.lstat(p).catch(() => null);
            if (st && st.isDirectory()) await walk(p, depth + 1);
          }
        };
        await walk(dest.config.path, 0);
      } else if (kind === 'rclone') {
        const base = `dst:${rctx.remotePath || ''}`;
        const r = await rctx.rclone(['lsjson', base, '--recursive', '--max-depth', '3', '--no-modtime', '--no-mimetype'], { collectStdout: true });
        if (r.code !== 0) throw new EngineError(`Could not list the storage: ${rctx.redact(r.stderrTail).split('\n').filter(Boolean).slice(-1)[0] || 'error'}`);
        let rows = []; try { rows = JSON.parse(r.stdout || '[]'); } catch {}
        const byDir = new Map();
        for (const e of rows) {
          const dir = path.posix.dirname(e.Path);
          if (!byDir.has(dir)) byDir.set(dir, new Set());
          byDir.get(dir).add(e.Name);
        }
        for (const [dir, names] of byDir) if (isRepo(names)) found.push({ relative: dir === '.' ? '.' : dir, path: [rctx.remotePath, dir === '.' ? '' : dir].filter(Boolean).join('/') });
      } else {
        const probe = await this.probeRepository(rctx);
        if (probe.exists) found.push({ relative: '.', path: dest.config.url });
      }
    });
    return found.slice(0, 50);
  }

  // ─── Snapshots ────────────────────────────────────────────────────────────
  // restic keeps retrying an unreachable storage backend for many minutes;
  // listings are bounded by the connection's own timeout instead.
  listTimeout(dest) { return Math.min(120_000, Math.max(30_000, (dest.options.connectTimeoutSec || 30) * 3000)); }

  // Last successfully read list (any age), for views that must not block.
  cachedSnapshots(destId) { const c = this.snapshotCache.get(destId); return c ? c.list : null; }

  async snapshots(destId, { fresh = false, timeoutMs = null } = {}) {
    const dest = this.destination(destId);
    if (!dest.repo.initialized) return [];
    const cached = this.snapshotCache.get(destId);
    if (!fresh && cached && Date.now() - cached.at < 30_000) return cached.list;
    const raw = await this.engine().withRepo(dest, rctx => this.engine().resticJson(rctx, ['snapshots', '--no-lock'], { expectArray: true, limits: false, timeoutMs: timeoutMs || this.listTimeout(dest) }));
    const meta = this.link.snapshotMeta[destId] || {};
    const jobs = new Map(this.config.jobs.map(j => [j.id, j]));
    const list = (raw || []).map(s => {
      const tags = s.tags || [];
      const jobId = tagValue(tags, 'job:');
      const owner = tagValue(tags, 'server:');
      const m = meta[s.id] || {};
      const sum = s.summary || {};
      const start = sum.backup_start || s.time;
      const end = sum.backup_end || null;
      return {
        id: s.id, shortId: s.short_id, time: s.time, completedAt: end, durationSec: end ? Math.max(0, (Date.parse(end) - Date.parse(start)) / 1000) : null,
        hostname: s.hostname, paths: s.paths || [], tags,
        jobId, jobName: jobId && jobs.get(jobId) ? jobs.get(jobId).name : (jobId ? '(deleted job)' : null),
        runId: tagValue(tags, 'run:'), method: tagValue(tags, 'method:') || 'snapshot', trigger: tagValue(tags, 'trigger:'),
        label: pickLabel(tags), protected: tags.includes(PROTECTED_TAG), preRestore: tags.includes('pre-restore'),
        foreign: owner !== this.linkId, ownerServerId: owner,
        sizeBytes: sum.total_bytes_processed ?? null, addedBytes: sum.data_added ?? null, storedBytes: sum.data_added_packed ?? null,
        files: sum.total_files_processed ?? null, filesNew: sum.files_new ?? null, filesChanged: sum.files_changed ?? null,
        verification: m.verification || { status: 'not_verified' }, completion: m.partial ? 'partial' : 'complete',
        expiresAt: m.expiresAt || null, encrypted: true, destinationId: destId, destinationName: dest.name,
      };
    });
    // Restore points from other servers are only shown for repositories the
    // user explicitly imported with their password.
    const visible = list.filter(s => !s.foreign || dest.repo.imported).sort((a, b) => Date.parse(b.time) - Date.parse(a.time));
    this.snapshotCache.set(destId, { at: Date.now(), list: visible });
    return visible;
  }

  invalidateSnapshots(destId) { this.snapshotCache.delete(destId); }

  async findSnapshot(destId, snapshotId) {
    const list = await this.snapshots(destId);
    const s = list.find(x => x.id === snapshotId || x.shortId === snapshotId);
    if (!s) throw new OpError('Restore point not found.', 404);
    return s;
  }

  async browse(destId, snapshotId, dir) {
    const snap = await this.findSnapshot(destId, snapshotId);
    const dest = this.destination(destId);
    const target = dir || '/';
    const entries = [];
    await this.engine().withRepo(dest, async rctx => {
      const r = await rctx.restic(['ls', '--json', '--no-lock', snap.id, target], {
        limits: false, timeoutMs: 300_000,
        onLine: o => { if (o && o.struct_type === 'node' && entries.length < 5001) entries.push(o); },
      });
      if (r.code !== 0) { const { engineFailure } = require('./backup-engine'); throw engineFailure(r, r.stderrTail); }
    });
    const norm = p => (p.length > 1 ? p.replace(/\/+$/, '') : p);
    const self = norm(target);
    // restic lists the directory itself and its children; keep the children.
    let children = entries.filter(e => norm(e.path) !== self && path.posix.dirname(norm(e.path)) === self);
    if (target === '/' && !children.length) children = entries.filter(e => e.path.split('/').filter(Boolean).length === 1);
    return {
      snapshot: { id: snap.id, shortId: snap.shortId, time: snap.time, paths: snap.paths },
      path: self, parent: self === '/' ? null : path.posix.dirname(self),
      truncated: entries.length > 5000,
      entries: children.slice(0, 5000).map(e => ({ name: e.name, path: e.path, type: e.type, size: e.size ?? null, mtime: e.mtime, permissions: e.permissions, uid: e.uid, gid: e.gid }))
        .sort((a, b) => (a.type === 'dir') === (b.type === 'dir') ? a.name.localeCompare(b.name) : a.type === 'dir' ? -1 : 1),
    };
  }

  async search(destId, { pattern, snapshotId = null, ignoreCase = true }) {
    const p = String(pattern || '').trim();
    if (!p || p.length > 255 || /[\u0000-\u001f]/.test(p) || p.startsWith('-')) throw new OpError('Enter a file name or pattern (wildcards * and ? are allowed; it may not start with "-").');
    const dest = this.destination(destId);
    if (!dest.repo.initialized) return { matches: [] };
    const visible = new Set((await this.snapshots(destId)).map(s => s.id));
    const args = ['find', '--no-lock', ...(ignoreCase ? ['-i'] : [])];
    if (snapshotId) args.push('--snapshot', (await this.findSnapshot(destId, snapshotId)).id);
    const pat = /[*?]/.test(p) ? p : `*${p}*`;
    // No "--" separator: restic receives global flags after the pattern, and a
    // pattern can never look like a flag (validated above / wrapped in *…*).
    const res = await this.engine().withRepo(dest, rctx => this.engine().resticJson(rctx, [...args, pat], { expectArray: true, limits: false, timeoutMs: 600_000 }));
    const matches = [];
    for (const group of res || []) {
      if (!visible.has(group.snapshot)) continue;
      for (const m of group.matches || []) {
        if (matches.length >= 1000) break;
        matches.push({ snapshotId: group.snapshot, path: m.path, type: m.type, size: m.size ?? null, mtime: m.mtime });
      }
    }
    return { matches, truncated: matches.length >= 1000 };
  }

  async diff(destId, a, b) {
    const sa = await this.findSnapshot(destId, a);
    const sb = await this.findSnapshot(destId, b);
    const dest = this.destination(destId);
    const changes = [];
    let stats = null;
    await this.engine().withRepo(dest, async rctx => {
      const r = await rctx.restic(['diff', '--json', '--no-lock', sa.id, sb.id], {
        limits: false, timeoutMs: 600_000,
        onLine: o => {
          if (o && o.message_type === 'change' && changes.length < 5000) changes.push({ path: o.path, change: { '+': 'added', '-': 'removed', M: 'modified', T: 'type changed', U: 'metadata changed', '?': 'unknown' }[o.modifier] || o.modifier });
          if (o && o.message_type === 'statistics') stats = o;
        },
      });
      if (r.code !== 0) { const { engineFailure } = require('./backup-engine'); throw engineFailure(r, r.stderrTail); }
    });
    return {
      from: { id: sa.id, time: sa.time }, to: { id: sb.id, time: sb.time }, changes, truncated: changes.length >= 5000,
      statistics: stats && { changedFiles: stats.changed_files, added: stats.added, removed: stats.removed },
    };
  }

  // Stream one file out of a backup (bounded by settings.security.maxDownloadMB).
  async dumpFile(destId, snapshotId, filePath, res) {
    const snap = await this.findSnapshot(destId, snapshotId);
    const dest = this.destination(destId);
    const listing = await this.browse(destId, snap.id, path.posix.dirname(filePath));
    const node = listing.entries.find(e => e.path === filePath);
    if (!node || node.type !== 'file') throw new OpError('That file is not in this restore point.', 404);
    const max = this.settings.security.maxDownloadMB * 1024 * 1024;
    if ((node.size || 0) > max) throw new OpError(`The file is ${Math.round(node.size / 1048576)} MB; downloads through the dashboard are limited to ${this.settings.security.maxDownloadMB} MB. Restore it to a folder on the server instead.`, 413);
    const name = path.posix.basename(filePath).replace(/[^\w.@+-]/g, '_').slice(0, 150) || 'file';
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${name}"`);
    if (node.size != null) res.setHeader('Content-Length', String(node.size));
    await this.engine().withRepo(dest, async rctx => {
      const r = await rctx.restic(['dump', '--no-lock', snap.id, filePath], { stdoutStream: res, limits: false, timeoutMs: 3_600_000 });
      if (r.code !== 0 && !res.headersSent) { const { engineFailure } = require('./backup-engine'); throw engineFailure(r, r.stderrTail); }
    });
  }

  async setProtection(destId, snapshotId, on, user) {
    const dest = this.destination(destId);
    const snap = await this.findSnapshot(destId, snapshotId);
    if (snap.protected === on) return snap;
    if (dest.options.appendOnly) throw new OpError('Append-only storage does not allow changing restore points.', 409);
    const newId = await this.retag(dest, snap, on ? { add: [PROTECTED_TAG] } : { remove: [PROTECTED_TAG] });
    await this.emit({ type: 'restore_point.protection', severity: 'info', destinationId: destId, initiatedBy: user, message: `Restore point ${snap.shortId} ${on ? 'protected' : 'unprotected'}.` });
    return { ...snap, id: newId, shortId: newId.slice(0, 8), protected: on };
  }

  async setLabel(destId, snapshotId, label) {
    const dest = this.destination(destId);
    const clean = String(label || '').trim().slice(0, 80);
    if (/[\u0000-\u001f]/.test(clean)) throw new OpError('Labels cannot contain control characters.');
    if (dest.options.appendOnly) throw new OpError('Append-only storage does not allow changing restore points.', 409);
    const snap = await this.findSnapshot(destId, snapshotId);
    const remove = snap.tags.filter(t => t.startsWith(LABEL_PREFIX));
    const newId = await this.retag(dest, snap, { remove, add: clean ? [LABEL_PREFIX + b64url(clean)] : [] });
    return { ...snap, id: newId, label: clean };
  }

  // Changing tags rewrites the snapshot (new id); carry local metadata over.
  async retag(dest, snap, { add = [], remove = [] }) {
    return this.destLock(dest.id).run(async () => {
      let newId = snap.id;
      await this.engine().withRepo(dest, async rctx => {
        const args = ['tag', '--retry-lock', '2m'];
        if (remove.length) args.push('--remove', remove.join(','));
        if (add.length) args.push('--add', add.join(','));
        const { lines } = await this.engine().resticJson(rctx, [...args, snap.id], { limits: false, timeoutMs: 300_000 });
        const changed = lines.find(l => l && l.message_type === 'changed');
        if (changed) newId = changed.new_snapshot_id;
      });
      const meta = this.link.snapshotMeta[dest.id] || {};
      if (meta[snap.id] && newId !== snap.id) { meta[newId] = meta[snap.id]; delete meta[snap.id]; await this.link.saveSnapshotMeta(); }
      this.invalidateSnapshots(dest.id);
      return newId;
    });
  }

  // ─── Backup ───────────────────────────────────────────────────────────────
  startBackup(jobId, { trigger = 'manual', initiatedBy = null, attempt = 1 } = {}) {
    const job = this.job(jobId);
    const running = this.runningForJob(jobId);
    if (running) {
      if (trigger === 'manual') throw new OpError(`"${job.name}" is already running.`, 409);
      return null;
    }
    const op = this.newOp('backup', { jobId, jobName: job.name, destinationIds: job.destinationIds, trigger, initiatedBy, attempt });
    this.execute(op, (o, signal) => this.backupPipeline(o, job, signal), {
      eventOnFinish: (o, err) => this.afterBackup(o, job, err),
    }).catch(() => {});
    return this.publicOp(op);
  }

  async buildSources(job, signal, op) {
    const paths = [];
    const warnings = [];
    if (job.sources.entireFilesystem) paths.push(IS_WIN ? 'C:\\' : '/');
    for (const p of job.sources.paths) paths.push(p);
    if (job.sources.volumes.length) {
      const vols = await this.docker.volumes().catch(() => []);
      for (const name of job.sources.volumes) {
        const v = vols.find(x => x.name === name);
        if (v && v.mountpoint) paths.push(v.mountpoint);
        else warnings.push(`Docker volume "${name}" was not found; it was skipped.`);
      }
    }
    let dbDir = null;
    if (job.sources.databases.length) {
      dbDir = path.join(this.link.stagingDir, job.id, 'databases');
      await fs.rm(path.dirname(dbDir), { recursive: true, force: true });
      await fs.mkdir(dbDir, { recursive: true, mode: 0o700 });
      const space = await bfs.diskSpace(dbDir);
      const limitBytes = this.settings.limits.tempStorageGB * 1024 ** 3;
      const maxBytes = Math.min(limitBytes, space ? Math.max(0, space.freeBytes - 512 * 1024 ** 2) : limitBytes);
      if (maxBytes <= 0) throw new OpError('Not enough free disk space on this server to create database dumps.', 507, { kind: 'disk_full' });
      let used = 0;
      for (const db of job.sources.databases) {
        if (signal.aborted) throw new OpError('Cancelled.', 409, { kind: 'cancelled' });
        op.phase = `Dumping ${db.engine} database in ${db.container}`;
        const info = await this.docker.inspectRunning(db.container).catch(() => null);
        if (!info || !info.running) throw new OpError(`Database container "${db.container}" is not running, so no consistent dump could be taken.`, 409, { kind: 'db_dump' });
        const file = path.join(dbDir, `${db.container}.${bfs.DUMP[db.engine].ext}`);
        const r = await bfs.dumpDatabase(this.ctx, { container: db.container, engine: db.engine, file, maxBytes: maxBytes - used, signal });
        used += r.bytes;
        this.note(op, `Dumped the ${db.engine} database in ${db.container} (${fmtBytes(r.bytes)}).`);
        if (!r.bytes) warnings.push(`The ${db.engine} dump of ${db.container} is empty.`);
      }
      paths.push(dbDir);
    }
    // Only existing sources; restic would abort on a missing one.
    const existing = [];
    for (const p of [...new Set(paths)]) {
      if (fsSync.existsSync(p)) existing.push(p);
      else warnings.push(`${p} does not exist on this server and was skipped.`);
    }
    if (!existing.length) throw new OpError('None of the selected files, folders or volumes exist on this server.', 409, { kind: 'no_sources' });
    return { paths: existing, warnings, dbDir };
  }

  exclusionPatterns(job) {
    const ex = job.exclusions;
    const out = [];
    for (const [preset, on] of Object.entries(ex.presets)) if (on) out.push(...model.EXCLUDE_PRESETS[preset]);
    out.push(...ex.patterns);
    for (const e of ex.extensions) out.push(`*.${e}`);
    for (const d of ex.directories) out.push(escapeGlob(d));
    const wholeSystem = job.sources.entireFilesystem || job.sources.paths.some(p => p === '/');
    if (wholeSystem && !IS_WIN) {
      out.push(...bfs.SYSTEM_EXCLUDES);
      for (const m of bfs.autoExcludedMounts({ includeNetwork: !ex.excludeNetworkMounts })) out.push(escapeGlob(m.path));
    } else if (!IS_WIN) {
      for (const m of bfs.autoExcludedMounts({ includeNetwork: !ex.excludeNetworkMounts })) {
        if (job.sources.paths.some(p => bfs.isInside(m.path, p) && m.path !== p)) out.push(escapeGlob(m.path));
      }
    }
    // Never back up the agent's own credentials / vault / caches, nor a local
    // destination into itself.
    out.push(...this.agentDataExcludes(job.id).map(escapeGlob));
    for (const d of this.config.destinations) if (d.config && d.config.path) out.push(escapeGlob(d.config.path));
    return [...new Set(out)];
  }

  // Everything under the agent's data directory is excluded except this
  // job's own database-dump staging folder (which must be in the snapshot).
  agentDataExcludes(jobId) {
    const linksDir = path.dirname(this.link.dir);           // <data>/backup/links
    const backupDir = path.dirname(linksDir);                // <data>/backup
    const dataDir = path.dirname(backupDir);                 // <data>
    const keepChain = [[dataDir, 'backup'], [backupDir, 'links'], [linksDir, path.basename(this.link.dir)], [this.link.dir, 'staging'], [this.link.stagingDir, jobId]];
    const out = [];
    for (const [dir, keep] of keepChain) {
      let names = [];
      try { names = fsSync.readdirSync(dir); } catch {}
      for (const n of names) if (n !== keep) out.push(path.join(dir, n));
    }
    const jobStage = path.join(this.link.stagingDir, jobId);
    let inner = [];
    try { inner = fsSync.readdirSync(jobStage); } catch {}
    for (const n of inner) if (n !== 'databases') out.push(path.join(jobStage, n));
    return out;
  }

  async backupPipeline(op, job, signal) {
    const engine = this.engine();
    const maxMs = job.scheduleOptions.maxDurationMinutes ? job.scheduleOptions.maxDurationMinutes * 60_000 : 0;
    const deadline = maxMs ? Date.now() + maxMs : 0;
    const remaining = () => (deadline ? Math.max(1000, deadline - Date.now()) : 0);
    const paused = [];
    let sources;
    try {
      op.phase = 'Preparing sources';
      sources = await this.buildSources(job, signal, op);
      op.warnings.push(...sources.warnings.map(message => ({ message })));
      for (const w of sources.warnings) this.note(op, w, 'warning');
      for (const name of job.hooks.pauseContainers) {
        const info = await this.docker.inspectRunning(name).catch(() => null);
        if (info && info.running) { await this.docker.pause(name); paused.push(name); this.note(op, `Paused container ${name} for a consistent copy.`); }
      }
      const listFile = path.join(this.link.tmpDir, `files-${op.id}`);
      const exFile = path.join(this.link.tmpDir, `exclude-${op.id}`);
      await fs.writeFile(listFile, sources.paths.join('\n') + '\n', { mode: 0o600 });
      const exclusions = this.exclusionPatterns(job);
      await fs.writeFile(exFile, exclusions.join('\n') + '\n', { mode: 0o600 });
      this.note(op, `Backing up ${sources.paths.length === 1 ? sources.paths[0] : `${sources.paths.length} locations`}, with ${exclusions.length} exclusion pattern(s).`);
      const runId = op.id.replace(/^op-/, '');
      try {
        for (const destId of job.destinationIds) {
          if (signal.aborted) throw new OpError('Cancelled.', 409, { kind: 'cancelled' });
          const result = { destinationId: destId, status: 'running', snapshotId: null, summary: null, verification: null, retention: null, error: null };
          op.results.push(result);
          op.currentDestinationId = destId;
          try {
            let dest = this.destination(destId);
            op.phase = `Opening ${dest.name}`;
            dest = await this.ensureRepository(dest);
            await this.checkStorageLimit(dest);
            await engine.withRepo(dest, async rctx => {
              await this.maybeUnlock(rctx);
              op.phase = `Backing up to ${dest.name}`;
              const tags = ['dashboard', `server:${this.linkId}`, `job:${job.id}`, `run:${runId}`, `method:${job.method.mode}`, `trigger:${op.trigger}`];
              const args = ['backup', '--files-from-verbatim', listFile, '--exclude-file', exFile, '--retry-lock', '5m',
                '--read-concurrency', String(this.settings.limits.readConcurrency), '--host', os.hostname(),
                ...tags.flatMap(t => ['--tag', t])];
              if ((dest.repo.version || 2) >= 2) args.push('--compression', job.method.compression);
              if (job.method.mode === 'full-rescan') args.push('--force');
              if (job.exclusions.excludeCacheDirs) args.push('--exclude-caches');
              if (job.exclusions.oneFileSystem) args.push('--one-file-system');
              if (job.exclusions.maxFileSizeMB) args.push('--exclude-larger-than', `${Math.max(1, Math.round(job.exclusions.maxFileSizeMB * 1024))}k`);
              if (job.method.skipIfUnchanged) args.push('--skip-if-unchanged');
              let summary = null;
              const errors = [];
              let lastBytes = 0, lastAt = Date.now(), speed = 0;
              const progressNote = this.progressNoter(op, 'backup');
              // restic counts data as processed once it is read and packed,
              // before it is uploaded; on a slow uplink the last packs are
              // still uploading after it reaches 100%.
              let finishingSince = 0;
              const { lines, result: r } = await engine.resticJson(rctx, args, {
                okCodes: [0, 3], signal, timeoutMs: remaining(),
                onSpawn: child => { op._child = child; this.link.updateState(s => { if (s.running[op.id]) s.running[op.id].pid = child.pid; }).catch(() => {}); },
                onLine: o => {
                  if (!o || typeof o !== 'object') return;
                  if (o.message_type === 'status') {
                    const now = Date.now();
                    if (now - lastAt >= 1000) { speed = Math.max(0, (o.bytes_done - lastBytes) / ((now - lastAt) / 1000)); lastBytes = o.bytes_done || 0; lastAt = now; }
                    op.progress = {
                      percent: typeof o.percent_done === 'number' ? Math.round(o.percent_done * 1000) / 10 : null,
                      filesDone: o.files_done ?? 0, totalFiles: o.total_files ?? null, bytesDone: o.bytes_done ?? 0, totalBytes: o.total_bytes ?? null,
                      bytesPerSec: Math.round(speed), elapsedSec: o.seconds_elapsed ?? null, etaSec: o.seconds_remaining ?? null,
                      currentFiles: (o.current_files || []).slice(0, 3).map(f => rctx.redact(f)), errorCount: o.error_count || 0, destinationId: destId,
                    };
                    const allRead = o.percent_done >= 1 && o.total_files != null && (o.files_done || 0) >= o.total_files;
                    // restic reports a time estimate only once it has counted everything.
                    progressNote(op.progress, { counted: o.seconds_remaining != null || allRead, finishingSince });
                    if (allRead && !finishingSince) {
                      finishingSince = now;
                      op.phase = `Finishing the upload to ${dest.name}`;
                      this.note(op, 'Every file has been read. The remaining data is being uploaded and the restore point saved; the engine does not report upload progress for this last part.');
                    } else if (!allRead && finishingSince && o.percent_done < 0.999) {
                      finishingSince = 0;               // more files turned up
                      op.phase = `Backing up to ${dest.name}`;
                    }
                    op.progress.finishing = Boolean(finishingSince);
                  } else if (o.message_type === 'error') {
                    const e = { message: rctx.redact((o.error && o.error.message) || o.message || 'error'), item: o.item ? rctx.redact(o.item) : null, during: o.during || null };
                    if (errors.length < 200) errors.push(e);
                    if (errors.length <= 20) this.note(op, `Could not read ${e.item || 'an item'}: ${e.message}`, 'warning');
                    else if (errors.length === 21) this.note(op, 'More items could not be read; they are counted but not listed here.', 'warning');
                  } else if (o.message_type === 'summary') summary = o;
                },
              });
              void lines;
              op._child = null;
              result.summary = summary && {
                snapshotId: summary.snapshot_id || null, filesNew: summary.files_new, filesChanged: summary.files_changed, filesUnmodified: summary.files_unmodified,
                dataAdded: summary.data_added, dataAddedPacked: summary.data_added_packed, totalFiles: summary.total_files_processed,
                totalBytes: summary.total_bytes_processed, durationSec: summary.total_duration,
                compressionSavedBytes: summary.data_added != null && summary.data_added_packed != null ? Math.max(0, summary.data_added - summary.data_added_packed) : null,
                dedupSavedBytes: summary.total_bytes_processed != null && summary.data_added != null ? Math.max(0, summary.total_bytes_processed - summary.data_added) : null,
              };
              result.fileErrors = errors.slice(0, 50);
              if (summary) {
                this.note(op, `Engine finished on ${dest.name}: ${(summary.files_new || 0).toLocaleString('en')} new, ${(summary.files_changed || 0).toLocaleString('en')} changed and ${(summary.files_unmodified || 0).toLocaleString('en')} unchanged files; `
                  + `${fmtBytes(summary.data_added)} of new data (${fmtBytes(summary.data_added_packed)} stored after compression) in ${fmtDurationShort(summary.total_duration)}${errors.length ? `; ${errors.length} item(s) could not be read` : ''}.`);
              }
              if (!summary || !summary.snapshot_id) {
                if (job.method.skipIfUnchanged && r.code === 0) { result.status = 'unchanged'; this.note(op, `Nothing changed since the last restore point, so none was added on ${dest.name}.`); return; }
                throw new OpError('The backup engine finished without reporting a restore point.', 502, { kind: 'engine' });
              }
              result.snapshotId = summary.snapshot_id;
              const partial = r.code === 3;
              this.link.snapshotMeta[destId] = this.link.snapshotMeta[destId] || {};
              this.link.snapshotMeta[destId][summary.snapshot_id] = { partial, runId, createdAt: nowIso(), verification: { status: 'pending' } };
              await this.link.saveSnapshotMeta();
              if (partial) op.warnings.push({ message: `${errors.length} item(s) could not be read and are missing from the restore point on ${dest.name}.`, destinationId: destId });

              op.phase = `Verifying the restore point on ${dest.name}`;
              op.cancellable = true;
              result.verification = await this.verifyRun(rctx, dest, summary.snapshot_id, runId, job.method, signal);
              if (result.verification.status === 'passed') this.note(op, `Restore point ${summary.snapshot_id.slice(0, 8)} on ${dest.name} verified (${job.method.verify} check passed).`);
              else this.note(op, `Restore point ${summary.snapshot_id.slice(0, 8)} on ${dest.name} failed verification: ${result.verification.message}`, 'error');
              if (result.verification.status !== 'passed') {
                result.status = 'failed';
                result.error = { message: `Verification failed: ${result.verification.message}`, kind: 'verify' };
                return;
              }
              result.status = partial ? 'partial' : 'succeeded';
            });
            this.invalidateSnapshots(destId);

            // Retention only after a verified, complete backup of this job.
            if (result.status === 'succeeded' && job.retention.mode === 'policy') {
              if (dest.options.appendOnly) { result.retention = { skipped: true, reason: 'Append-only storage: expired restore points are kept.' }; this.note(op, `Retention skipped on ${dest.name}: ${result.retention.reason}`); }
              else {
                op.phase = `Applying retention on ${dest.name}`;
                op.cancellable = false;
                try {
                  result.retention = await this.applyRetention(job, dest, { dryRun: false, initiatedBy: op.initiatedBy, opId: op.id });
                  const removed = (result.retention && result.retention.removed && result.retention.removed.length) || 0;
                  this.note(op, removed ? `Retention removed ${removed} expired restore point(s) from ${dest.name}.` : `Retention on ${dest.name}: nothing has expired.`);
                } catch (err) {
                  result.retention = { error: summarizeError(err) };
                  op.warnings.push({ message: `Retention on ${dest.name} failed: ${err.message}` });
                  this.note(op, `Retention on ${dest.name} failed: ${err.message}`, 'warning');
                }
                op.cancellable = true;
              }
            }
            await this.checkCapacity(dest).catch(() => {});
          } catch (err) {
            if (signal.aborted) throw err;
            result.status = 'failed';
            result.error = summarizeError(err);
            this.note(op, `${this.destName(destId)}: ${result.error.message}`, 'error');
            if (err.kind === 'timeout') throw err;
          } finally {
            op._child = null;
          }
        }
      } finally {
        await fs.rm(listFile, { force: true }).catch(() => {});
        await fs.rm(exFile, { force: true }).catch(() => {});
      }
    } finally {
      for (const name of paused) await this.docker.unpause(name).catch(err => op.errors.push({ message: `Could not resume container ${name}: ${err.message}` }));
      if (sources && sources.dbDir) await fs.rm(path.dirname(sources.dbDir), { recursive: true, force: true }).catch(() => {});
    }
    op.currentDestinationId = null;
    const statuses = op.results.map(r => r.status);
    if (statuses.every(s => s === 'succeeded' || s === 'unchanged')) return { status: 'succeeded' };
    if (statuses.some(s => s === 'succeeded' || s === 'partial')) return { status: 'partial' };
    const first = op.results.find(r => r.error);
    throw Object.assign(new OpError(first ? first.error.message : 'The backup failed.', 502), { kind: first && first.error.kind, retryable: first && first.error.retryable });
  }

  // Verify the snapshot just written. "metadata" checks the repository
  // structure and that every blob of the snapshot is indexed; "sample" and
  // "full" additionally read back and authenticate (part of) its data.
  async verifyRun(rctx, dest, snapshotId, runId, method, signal) {
    const args = ['check', '--retry-lock', '5m', '--tag', `run:${runId}`];
    if (method.verify === 'sample') args.push(`--read-data-subset=${method.samplePercent}%`);
    if (method.verify === 'full') args.push('--read-data');
    let summary = null;
    const r = await rctx.restic([...args, '--json'], { signal, onLine: o => { if (o && o.message_type === 'summary') summary = o; } });
    const passed = r.code === 0 && (!summary || !summary.num_errors);
    const verification = {
      status: passed ? 'passed' : 'failed', mode: method.verify, at: nowIso(),
      message: passed ? 'Integrity check passed.' : rctx.redact(r.stderrTail).split('\n').filter(Boolean).slice(-2).join(' ').slice(0, 300) || `check exited with code ${r.code}`,
    };
    if (signal && signal.aborted) throw new OpError('Cancelled.', 409, { kind: 'cancelled' });
    this.link.snapshotMeta[dest.id] = this.link.snapshotMeta[dest.id] || {};
    this.link.snapshotMeta[dest.id][snapshotId] = { ...(this.link.snapshotMeta[dest.id][snapshotId] || {}), verification };
    await this.link.saveSnapshotMeta();
    return verification;
  }

  async afterBackup(op, job, err) {
    const okDest = op.results.filter(r => r.status === 'succeeded' || r.status === 'unchanged').length;
    const failedVerify = op.results.filter(r => r.verification && r.verification.status === 'failed');
    const base = { jobId: job.id, jobName: job.name, operationId: op.id, initiatedBy: op.initiatedBy };
    for (const r of failedVerify) {
      await this.emit({ ...base, type: 'integrity.failed', severity: 'error', destinationId: r.destinationId, message: `The new restore point for "${job.name}" failed its integrity check on ${this.destName(r.destinationId)}.` });
    }
    for (const r of op.results) {
      if (r.error && /auth_expired/.test(r.error.kind || '')) {
        await this.emit({ ...base, type: 'credentials.expired', severity: 'error', destinationId: r.destinationId, message: `The authorisation for ${this.destName(r.destinationId)} has expired or was revoked. Reconnect the account.` });
      }
      if (r.retention && r.retention.removed && r.retention.removed.length) {
        await this.emit({ ...base, type: 'retention.applied', severity: 'info', destinationId: r.destinationId, message: `Retention removed ${r.retention.removed.length} expired restore point(s) of "${job.name}" from ${this.destName(r.destinationId)}.`, detail: { removed: r.retention.removed.length } });
      }
      if (r.retention && r.retention.error) {
        await this.emit({ ...base, type: 'retention.failed', severity: 'warning', destinationId: r.destinationId, message: `Retention for "${job.name}" on ${this.destName(r.destinationId)} failed: ${r.retention.error.message}` });
      }
    }
    if (op.status === 'succeeded') {
      await this.emit({ ...base, type: 'backup.succeeded', severity: 'info', message: `Backup "${job.name}" completed and was verified (${okDest} destination${okDest === 1 ? '' : 's'}).` });
    } else if (op.status === 'partial') {
      await this.emit({ ...base, type: 'backup.partial', severity: 'warning', message: `Backup "${job.name}" completed with problems: ${op.results.filter(r => r.status !== 'succeeded').map(r => `${this.destName(r.destinationId)}: ${r.error ? r.error.message : r.status}`).join('; ').slice(0, 300)}` });
    } else if (op.status === 'cancelled') {
      await this.emit({ ...base, type: 'backup.cancelled', severity: 'warning', message: `Backup "${job.name}" was cancelled. No incomplete restore point was kept.` });
    } else {
      await this.emit({ ...base, type: 'backup.failed', severity: 'error', message: `Backup "${job.name}" failed: ${(err && err.message) || 'unknown error'}`.slice(0, 480), detail: { kind: err && err.kind } });
    }
    await this.link.updateState(s => {
      const js = s.jobs[job.id] = s.jobs[job.id] || {};
      js.lastRun = { opId: op.id, status: op.status, at: op.finishedAt, trigger: op.trigger };
      if (op.status === 'succeeded' || op.status === 'partial') js.lastSuccessAt = op.finishedAt;
      // Automatic retries are for scheduled runs that failed for a transient
      // reason (network, rate limits, locks, timeouts) — not for errors that
      // need the user (wrong key, revoked credentials, missing sources).
      const retry = job.scheduleOptions.retry;
      const failed = op.status === 'failed' || op.status === 'timed_out';
      const retryable = Boolean(err && (err.retryable === true || err.kind === 'timeout'));
      js.retry = failed && op.trigger !== 'manual' && retry.enabled && retryable && op.attempt <= retry.maxAttempts
        ? { attempt: op.attempt + 1, at: Date.now() + retry.intervalMinutes * 60_000, reason: String((err && err.message) || '').slice(0, 200) }
        : null;
    });
  }

  destName(id) { const d = this.config.destinations.find(x => x.id === id); return d ? d.name : 'a deleted storage connection'; }

  async checkStorageLimit(dest) {
    const lim = dest.limits && dest.limits.storageLimitGB;
    if (!lim) return;
    const st = this.link.state.destinations[dest.id] || {};
    if (st.repoSizeBytes != null && st.repoSizeBytes >= lim * 1024 ** 3) {
      throw new OpError(`The storage limit of ${lim} GB for ${dest.name} has been reached (${(st.repoSizeBytes / 1024 ** 3).toFixed(1)} GB used). Raise the limit or tighten the retention policy.`, 507, { kind: 'storage_full' });
    }
  }

  // Refresh repository size (and provider free space) and warn when close to limits.
  async checkCapacity(dest) {
    const res = await this.engine().withRepo(dest, async rctx => {
      const out = {};
      const r = await rctx.restic(['stats', '--json', '--no-lock', '--mode', 'raw-data'], { collectStdout: true, limits: false, timeoutMs: 600_000 });
      if (r.code === 0) { try { const s = JSON.parse(r.stdout); out.repoSizeBytes = s.total_size; out.uncompressedBytes = s.total_uncompressed_size; out.compressionSavingPercent = s.compression_space_saving; } catch {} }
      if (rctx.rcloneConfigFile) {
        const a = await rctx.rclone(['about', 'dst:', '--json'], { collectStdout: true });
        if (a.code === 0) { try { const j = JSON.parse(a.stdout); out.provider = { totalBytes: j.total ?? null, usedBytes: j.used ?? null, freeBytes: j.free ?? null }; } catch {} }
      } else if (dest.config && dest.config.path) {
        const sp = await bfs.diskSpace(dest.config.path);
        if (sp) out.provider = { totalBytes: sp.totalBytes, freeBytes: sp.freeBytes, usedBytes: sp.totalBytes - sp.freeBytes };
      }
      return out;
    });
    await this.link.updateState(s => {
      s.destinations[dest.id] = { ...(s.destinations[dest.id] || {}), ...res, capacityCheckedAt: nowIso(), sizeHistory: [...((s.destinations[dest.id] || {}).sizeHistory || []), { at: nowIso(), bytes: res.repoSizeBytes ?? null }].slice(-365) };
    });
    const warnPct = dest.limits.warnPercent || this.settings.storageWarnPercent;
    if (dest.limits.storageLimitGB && res.repoSizeBytes != null) {
      const pct = (res.repoSizeBytes / (dest.limits.storageLimitGB * 1024 ** 3)) * 100;
      if (pct >= warnPct) await this.emit({ type: 'storage.capacity', severity: 'warning', destinationId: dest.id, message: `${dest.name} uses ${pct.toFixed(0)}% of its ${dest.limits.storageLimitGB} GB storage limit.` });
    }
    if (res.provider && res.provider.totalBytes) {
      const pct = (res.provider.usedBytes / res.provider.totalBytes) * 100;
      if (pct >= warnPct) await this.emit({ type: 'storage.capacity', severity: 'warning', destinationId: dest.id, message: `The storage account behind ${dest.name} is ${pct.toFixed(0)}% full.` });
    }
    return res;
  }

  // ─── Retention ────────────────────────────────────────────────────────────
  retentionArgs(r) {
    const args = [];
    const add = (flag, v) => { if (v) args.push(flag, String(v)); };
    add('--keep-last', r.keepLast); add('--keep-hourly', r.keepHourly); add('--keep-daily', r.keepDaily);
    add('--keep-weekly', r.keepWeekly); add('--keep-monthly', r.keepMonthly); add('--keep-yearly', r.keepYearly);
    if (r.keepWithinDays) args.push('--keep-within', `${r.keepWithinDays}d`);
    return args;
  }

  // Compute (and unless dryRun, apply) the retention policy of a job on one
  // destination. Returns { keep, remove, protectedKept, sizeRemovals }.
  async applyRetention(job, dest, { dryRun = true, retention = null, initiatedBy = null, opId = null } = {}) {
    const policy = retention || job.retention;
    if (policy.mode !== 'policy') return { keep: [], remove: [], note: 'This job keeps every restore point.' };
    if (!dest.repo.initialized) return { keep: [], remove: [], note: 'No backups on this destination yet.' };
    if (!dryRun && dest.options.appendOnly) throw new OpError('Retention cannot run on append-only storage.', 409);
    const run = async () => {
      const snapsBefore = (await this.snapshots(dest.id, { fresh: true })).filter(s => s.jobId === job.id && !s.foreign);
      if (!dryRun) {
        const newest = snapsBefore.filter(s => s.completion === 'complete')[0];
        if (!newest || newest.verification.status !== 'passed') {
          throw new OpError('Retention was not applied: the newest backup of this job has not passed verification, so older restore points are kept.', 409, { kind: 'retention_guard' });
        }
      }
      return this.engine().withRepo(dest, async rctx => {
        const filter = ['--tag', `job:${job.id},server:${this.linkId}`, '--group-by', '', '--keep-tag', PROTECTED_TAG];
        const groups = await this.engine().resticJson(rctx, ['forget', '--dry-run', '--retry-lock', '5m', ...filter, ...this.retentionArgs(policy)], { expectArray: true, limits: false, timeoutMs: 600_000 });
        const keep = [], remove = [], reasons = new Map();
        for (const g of groups || []) {
          for (const s of g.keep || []) keep.push(s);
          for (const s of g.remove || []) remove.push(s);
          for (const rr of g.reasons || []) reasons.set(rr.snapshot && rr.snapshot.id, rr.matches || []);
        }
        // Size limit: drop the oldest unprotected restore points until the
        // deduplicated size of what remains fits (always keep the newest).
        let sizeRemovals = [];
        if (policy.maxSizeGB) {
          const limit = policy.maxSizeGB * 1024 ** 3;
          const kept = keep.filter(s => !(s.tags || []).includes(PROTECTED_TAG)).sort((a, b) => Date.parse(b.time) - Date.parse(a.time));
          const prot = keep.filter(s => (s.tags || []).includes(PROTECTED_TAG));
          const sizeOf = async ids => {
            const r = await rctx.restic(['stats', '--json', '--no-lock', '--mode', 'raw-data', ...ids], { collectStdout: true, limits: false, timeoutMs: 600_000 });
            if (r.code !== 0) throw new OpError('Could not measure repository size for the size limit.', 502);
            return JSON.parse(r.stdout).total_size;
          };
          let lo = 1, hi = kept.length;
          if (kept.length && await sizeOf([...prot, ...kept].map(s => s.id)) > limit) {
            while (lo < hi) {
              const mid = Math.ceil((lo + hi) / 2);
              if (await sizeOf([...prot, ...kept.slice(0, mid)].map(s => s.id)) <= limit) lo = mid; else hi = mid - 1;
            }
            sizeRemovals = kept.slice(Math.max(1, lo));
          }
        }
        const fmt = s => ({ id: s.id, shortId: s.short_id, time: s.time, protected: (s.tags || []).includes(PROTECTED_TAG), reasons: reasons.get(s.id) || [] });
        const out = {
          keep: keep.filter(s => !sizeRemovals.includes(s)).map(fmt),
          remove: [...remove, ...sizeRemovals].map(s => ({ ...fmt(s), reason: sizeRemovals.includes(s) ? 'storage limit' : 'policy' })),
          protectedKept: keep.filter(s => (s.tags || []).includes(PROTECTED_TAG)).length,
          dryRun,
        };
        if (dryRun || !out.remove.length) { out.removed = []; return out; }
        // Apply: forget exactly the previewed snapshots (by id), then prune.
        const ids = out.remove.map(s => s.id);
        for (let i = 0; i < ids.length; i += 100) {
          await this.engine().resticJson(rctx, ['forget', '--retry-lock', '5m', ...ids.slice(i, i + 100)], { limits: false, timeoutMs: 600_000 });
        }
        out.removed = ids;
        if (policy.pruneAfter) {
          const p = await rctx.restic(['prune', '--retry-lock', '10m', '--max-unused', '5%'], { timeoutMs: 6 * 3_600_000 });
          out.pruned = p.code === 0;
          if (p.code !== 0) out.pruneError = rctx.redact(p.stderrTail).split('\n').filter(Boolean).slice(-1)[0] || `prune exited with ${p.code}`;
        }
        const meta = this.link.snapshotMeta[dest.id] || {};
        for (const id of ids) delete meta[id];
        await this.link.saveSnapshotMeta();
        this.invalidateSnapshots(dest.id);
        void initiatedBy; void opId;
        return out;
      });
    };
    return dryRun ? run() : this.destLock(dest.id).run(run);
  }

  // Manual deletion of specific restore points.
  async deleteSnapshots(destId, ids, { allowProtected = false, user = null } = {}) {
    const dest = this.destination(destId);
    if (dest.options.appendOnly) throw new OpError('Append-only storage does not allow deleting restore points.', 409);
    const list = await this.snapshots(destId, { fresh: true });
    const targets = ids.map(id => list.find(s => s.id === id || s.shortId === id));
    if (targets.some(t => !t)) throw new OpError('A selected restore point no longer exists.', 404);
    if (targets.some(t => t.foreign)) throw new OpError('Restore points of another server cannot be deleted from here.', 403);
    if (!allowProtected && targets.some(t => t.protected)) throw new OpError('Protected restore points must be unprotected (or deleted with additional confirmation) first.', 409, { code: 'protected' });
    const op = this.newOp('delete', { destinationIds: [destId], initiatedBy: user, detail: { count: targets.length } });
    return this.execute(op, async () => {
      await this.engine().withRepo(dest, async rctx => {
        op.phase = `Removing ${targets.length} restore point(s)`;
        await this.engine().resticJson(rctx, ['forget', '--retry-lock', '5m', ...targets.map(t => t.id)], { limits: false, timeoutMs: 600_000 });
        op.phase = 'Reclaiming space';
        const p = await rctx.restic(['prune', '--retry-lock', '10m', '--max-unused', '5%'], { timeoutMs: 6 * 3_600_000 });
        if (p.code !== 0) op.warnings.push({ message: 'Restore points were removed but reclaiming space (prune) failed; it will be retried by the next retention run.' });
      });
      const meta = this.link.snapshotMeta[destId] || {};
      for (const t of targets) delete meta[t.id];
      await this.link.saveSnapshotMeta();
      this.invalidateSnapshots(destId);
      await this.emit({ type: 'restore_point.deleted', severity: 'warning', destinationId: destId, operationId: op.id, initiatedBy: user, message: `${targets.length} restore point(s) were permanently deleted from ${dest.name}${targets.some(t => t.protected) ? ' (including protected ones)' : ''}.` });
    }, { exclusiveDest: destId });
  }

  // ─── Integrity checks ─────────────────────────────────────────────────────
  startCheck(destId, { readDataPercent = 0, initiatedBy = null, trigger = 'manual' } = {}) {
    const dest = this.destination(destId);
    if (!dest.repo.initialized) throw new OpError('This storage connection has no backups yet.', 409);
    const op = this.newOp('check', { destinationIds: [destId], initiatedBy, trigger, detail: { readDataPercent } });
    this.execute(op, async (o, signal) => {
      o.phase = `Checking ${dest.name}`;
      const res = await this.engine().withRepo(dest, async rctx => {
        await this.maybeUnlock(rctx);
        const args = ['check', '--retry-lock', '5m', '--json'];
        if (readDataPercent >= 100) args.push('--read-data');
        else if (readDataPercent > 0) args.push(`--read-data-subset=${readDataPercent}%`);
        let summary = null;
        const r = await rctx.restic(args, { signal, onSpawn: c => { o._child = c; }, onLine: x => { if (x && x.message_type === 'summary') summary = x; } });
        return { code: r.code, summary, tail: rctx.redact(r.stderrTail) };
      });
      const ok = res.code === 0 && (!res.summary || !res.summary.num_errors);
      o.results.push({ destinationId: destId, status: ok ? 'succeeded' : 'failed', summary: res.summary, error: ok ? null : { message: res.tail.split('\n').filter(Boolean).slice(-3).join(' ').slice(0, 500) || 'Integrity check failed.' } });
      await this.link.updateState(s => { s.verification[destId] = { at: nowIso(), ok, readDataPercent, errors: res.summary ? res.summary.num_errors : null }; });
      if (!ok) throw new OpError(`The integrity check of ${dest.name} found problems.`, 502, { kind: 'integrity' });
      return { status: 'succeeded' };
    }, {
      eventOnFinish: (o) => this.emit(o.status === 'succeeded'
        ? { type: 'check.succeeded', severity: 'info', destinationId: destId, operationId: o.id, initiatedBy, message: `Integrity check of ${dest.name} passed${readDataPercent ? ` (${readDataPercent}% of data read back)` : ''}.` }
        : { type: 'integrity.failed', severity: 'error', destinationId: destId, operationId: o.id, initiatedBy, message: `Integrity check of ${dest.name} ${o.status === 'cancelled' ? 'was cancelled' : 'FAILED — the repository may be damaged. Run a repair or make a new full backup to fresh storage.'}` }),
    }).catch(() => {});
    return this.publicOp(op);
  }

  // ─── Restore ──────────────────────────────────────────────────────────────
  restoreTarget(req) {
    if (req.target.type === 'original') {
      if (IS_WIN) throw new OpError('Restoring to the original location is only supported on Linux servers.', 400);
      return '/';
    }
    return req.target.path;
  }

  restoreIncludes(req) { return req.paths.length ? req.paths : []; }

  // Dry-run the restore: what would be written, overwritten or skipped.
  async previewRestore(req, { foreignAccess = null } = {}) {
    const dest = foreignAccess ? foreignAccess.dest : this.destination(req.destinationId);
    const snap = foreignAccess ? { id: req.snapshotId, shortId: req.snapshotId.slice(0, 8), time: null, paths: [] } : await this.findSnapshot(req.destinationId, req.snapshotId);
    const target = this.restoreTarget(req);
    const counts = { restored: 0, updated: 0, unchanged: 0, deleted: 0 };
    const bytes = { restored: 0, updated: 0 };
    const sample = [];
    const overwrite = req.conflict === 'overwrite' ? 'always' : 'never';
    const run = async rctx => {
      const args = ['restore', '--dry-run', '-vv', '--json', '--no-lock', `${snap.id}`, '--target', target, '--overwrite', overwrite];
      for (const p of this.restoreIncludes(req)) args.push('--include', p);
      const r = await rctx.restic(args, {
        limits: false, timeoutMs: 1_800_000,
        onLine: o => {
          if (!o || o.message_type !== 'verbose_status') return;
          const action = o.action;
          if (counts[action] !== undefined) counts[action]++;
          if (action === 'restored' || action === 'updated') bytes[action] += o.size || 0;
          if ((action === 'updated' || action === 'restored') && sample.length < 300) sample.push({ path: String(o.item).replace(/\\/g, '/'), action, size: o.size || 0 });
        },
      });
      if (r.code !== 0 && r.code !== 1) { const { engineFailure } = require('./backup-engine'); throw engineFailure(r, r.stderrTail); }
    };
    if (foreignAccess) await foreignAccess.withRepo(run); else await this.engine().withRepo(dest, run);
    const space = await bfs.diskSpace(target === '/' ? '/' : target);
    const estimated = bytes.restored + (req.conflict === 'overwrite' ? bytes.updated : 0);
    const interruptions = await this.restoreInterruptions(req, target).catch(() => []);
    // In "rename"/"missing" modes, conflicts are the files that already exist.
    const conflicts = req.conflict === 'overwrite' ? counts.updated : counts.unchanged;
    return {
      snapshot: { id: snap.id, shortId: snap.shortId, time: snap.time }, destination: { id: dest.id, name: dest.name },
      targetServer: { id: this.linkId, hostname: os.hostname() }, targetPath: target, conflictMode: req.conflict,
      counts, existingFilesAffected: conflicts,
      estimatedBytes: estimated, availableBytes: space ? space.freeBytes : null,
      enoughSpace: space ? space.freeBytes > estimated * 1.05 + 64 * 1024 * 1024 : null,
      sample, sampleTruncated: (counts.restored + counts.updated) > sample.length,
      interruptions,
      warnings: [
        ...(req.target.type === 'original' && req.conflict === 'overwrite' ? ['Existing files at their original locations will be replaced with the backed-up versions.'] : []),
        ...(req.conflict === 'skip' ? ['Existing files are left untouched; folder permissions and timestamps of existing folders may still be updated to the backed-up values.'] : []),
      ],
    };
  }

  async restoreInterruptions(req, target) {
    const out = [];
    const vols = await this.docker.volumes().catch(() => []);
    const restoredHostPaths = (req.paths.length ? req.paths : ['/']).map(p => (target === '/' ? snapshotToHostPath(p) : path.join(target, snapshotToHostPath(p))));
    for (const v of vols) {
      if (!v.mountpoint) continue;
      if (restoredHostPaths.some(p => bfs.isInside(v.mountpoint, p) || bfs.isInside(p, v.mountpoint))) {
        const users = (await this.docker.volumeUsers(v.name)).filter(u => /running|up/i.test(u.state));
        for (const u of users) out.push({ container: u.name, reason: `uses Docker volume ${v.name}, which is being restored` });
      }
    }
    if (req.database) out.push({ container: req.database.container, reason: 'its database will be replaced by the dump' });
    return out;
  }

  startRestore(req, { initiatedBy = null, foreignAccess = null } = {}) {
    if (req.target.type === 'server' && !foreignAccess) throw new OpError('Restores to another server are coordinated by the dashboard.', 400);
    const dest = foreignAccess ? foreignAccess.dest : this.destination(req.destinationId);
    const op = this.newOp('restore', { destinationIds: [dest.id], initiatedBy, detail: { snapshotId: req.snapshotId, target: req.target, conflict: req.conflict, paths: req.paths.slice(0, 20), database: req.database ? { container: req.database.container, engine: req.database.engine } : null, fromServer: foreignAccess ? foreignAccess.sourceName : null } });
    this.execute(op, (o, signal) => this.restorePipeline(o, req, dest, signal, foreignAccess), {
      eventOnFinish: (o, err) => this.emit(o.status === 'succeeded' || o.status === 'partial'
        ? { type: 'restore.succeeded', severity: o.status === 'partial' ? 'warning' : 'info', operationId: o.id, destinationId: dest.id, initiatedBy, message: `Restore of ${req.snapshotId.slice(0, 8)} ${o.status === 'partial' ? 'finished with warnings' : 'completed'}${req.database ? ` into database ${req.database.container}` : ` to ${this.restoreTargetLabel(req)}`}.` }
        : { type: 'restore.failed', severity: 'error', operationId: o.id, destinationId: dest.id, initiatedBy, message: `Restore of ${req.snapshotId.slice(0, 8)} ${o.status === 'cancelled' ? 'was cancelled' : `failed: ${(err && err.message) || 'unknown error'}`}`.slice(0, 480) }),
    }).catch(() => {});
    return this.publicOp(op);
  }

  restoreTargetLabel(req) { return req.target.type === 'original' ? 'the original location' : req.target.path; }

  async restorePipeline(op, req, dest, signal, foreignAccess) {
    const withRepo = fn => (foreignAccess ? foreignAccess.withRepo(fn) : this.engine().withRepo(dest, fn));
    const snapId = foreignAccess ? req.snapshotId : (await this.findSnapshot(dest.id, req.snapshotId)).id;
    const stopped = [];
    try {
      // Optional safety copy of what is about to be overwritten.
      if (req.preRestoreBackup && !foreignAccess && !req.database) {
        op.phase = 'Backing up current files before restoring';
        await this.preRestoreBackup(op, req, dest, signal);
      }
      for (const name of req.stopContainers) {
        const info = await this.docker.inspectRunning(name).catch(() => null);
        if (info && info.running) { op.phase = `Stopping ${name}`; await this.docker.stop(name); stopped.push(name); }
      }
      if (req.database) {
        op.phase = `Loading the ${req.database.engine} dump into ${req.database.container}`;
        op.cancellable = false;
        await withRepo(async rctx => {
          const pipe = new PassThrough();
          const dump = rctx.restic(['dump', '--no-lock', snapId, req.database.dumpPath], { stdoutStream: pipe, limits: false, timeoutMs: 6 * 3_600_000 });
          const load = bfs.restoreDatabase(this.ctx, { container: req.database.container, engine: req.database.engine, input: pipe, signal });
          const [d] = await Promise.all([dump, load]);
          if (d.code !== 0) { const { engineFailure } = require('./backup-engine'); throw engineFailure(d, d.stderrTail); }
        });
        return { status: 'succeeded' };
      }
      const target = this.restoreTarget(req);
      if (req.target.type !== 'original') await this.prepareAlternateTarget(target);
      const staged = req.conflict === 'missing' || req.conflict === 'rename';
      const restoreInto = staged ? await this.makeStaging(target, op.id) : target;
      let summary = null;
      const errors = [];
      try {
        op.phase = staged ? 'Restoring into a staging area' : 'Restoring files';
        await withRepo(async rctx => {
          const args = ['restore', '--json', snapId, '--target', restoreInto, '--overwrite', staged ? 'always' : req.conflict === 'overwrite' ? 'always' : 'never'];
          for (const p of this.restoreIncludes(req)) args.push('--include', p);
          if (req.verify) args.push('--verify');
          if (!req.restoreXattrs) args.push('--exclude-xattr', '*');
          const progressNote = this.progressNoter(op, 'restore');
          const r = await rctx.restic(args, {
            signal,
            onSpawn: c => { op._child = c; },
            onLine: o => {
              if (!o || typeof o !== 'object') return;
              if (o.message_type === 'status') {
                op.progress = {
                  percent: typeof o.percent_done === 'number' ? Math.round(o.percent_done * 1000) / 10 : null,
                  filesDone: (o.files_restored || 0) + (o.files_skipped || 0), totalFiles: o.total_files ?? null,
                  bytesDone: (o.bytes_restored || 0) + (o.bytes_skipped || 0), totalBytes: o.total_bytes ?? null,
                  elapsedSec: o.seconds_elapsed ?? null, etaSec: o.seconds_remaining ?? null,
                };
                progressNote(op.progress, { counted: op.progress.totalFiles != null });
              } else if (o.message_type === 'error') {
                const e = { message: rctx.redact((o.error && o.error.message) || 'error'), item: o.item ? String(o.item) : null };
                if (errors.length < 200) errors.push(e);
                if (errors.length <= 20) this.note(op, `Problem with ${e.item || 'an item'}: ${e.message}`, 'warning');
                else if (errors.length === 21) this.note(op, 'More items reported problems; they are counted but not listed here.', 'warning');
              } else if (o.message_type === 'summary') summary = o;
            },
          });
          op._child = null;
          if (summary) this.note(op, `Engine finished: ${(summary.files_restored || 0).toLocaleString('en')} files restored (${fmtBytes(summary.bytes_restored)}), ${(summary.files_skipped || 0).toLocaleString('en')} already up to date${errors.length ? `, ${errors.length} problem(s)` : ''}.`);
          if (r.code !== 0 && !(r.code === 1 && summary && (summary.files_restored || summary.files_skipped))) {
            const { engineFailure } = require('./backup-engine'); throw engineFailure(r, r.stderrTail);
          }
        });
        if (staged) {
          op.phase = req.conflict === 'rename' ? 'Merging (renaming conflicting files)' : 'Merging (only missing files)';
          op.cancellable = false;
          const stats = await this.mergeStaged(restoreInto, target, req.conflict, req.target.type !== 'original');
          op.results.push({ destinationId: dest.id, status: 'succeeded', merge: stats });
          this.note(op, `Merged: ${stats.created} new, ${stats.renamed} renamed, ${stats.skipped} existing files kept.`);
        }
      } finally {
        if (staged) await fs.rm(restoreInto, { recursive: true, force: true }).catch(() => {});
      }
      op.results.push({ destinationId: dest.id, status: errors.length ? 'partial' : 'succeeded', summary: summary && {
        filesRestored: summary.files_restored, filesSkipped: summary.files_skipped, bytesRestored: summary.bytes_restored, totalFiles: summary.total_files, totalBytes: summary.total_bytes,
      }, fileErrors: errors.slice(0, 50) });
      if (errors.length) { op.warnings.push({ message: `${errors.length} item(s) reported problems while restoring (for example metadata that could not be applied).` }); return { status: 'partial' }; }
      return { status: 'succeeded' };
    } finally {
      for (const name of stopped.reverse()) {
        op.phase = `Starting ${name}`;
        await this.docker.start(name).catch(err => op.errors.push({ message: `Could not restart ${name}: ${err.message}` }));
      }
    }
  }

  async preRestoreBackup(op, req, dest, signal) {
    const target = this.restoreTarget(req);
    const hostPaths = (req.paths.length ? req.paths : []).map(p => (target === '/' ? snapshotToHostPath(p) : path.join(target, snapshotToHostPath(p)))).filter(p => fsSync.existsSync(p));
    if (!hostPaths.length) { op.warnings.push({ message: 'Nothing exists yet at the restore location, so no pre-restore backup was needed.' }); return; }
    const listFile = path.join(this.link.tmpDir, `prerestore-${op.id}`);
    await fs.writeFile(listFile, hostPaths.join('\n') + '\n', { mode: 0o600 });
    try {
      await this.engine().withRepo(dest, async rctx => {
        const label = `Before restore of ${req.snapshotId.slice(0, 8)}`;
        const tags = ['dashboard', `server:${this.linkId}`, 'pre-restore', PROTECTED_TAG, LABEL_PREFIX + b64url(label)];
        const { result: r, lines } = await this.engine().resticJson(rctx, ['backup', '--files-from-verbatim', listFile, '--retry-lock', '5m', '--host', os.hostname(), ...tags.flatMap(t => ['--tag', t])], { okCodes: [0, 3], signal });
        const sum = lines.find(l => l && l.message_type === 'summary');
        op.results.push({ destinationId: dest.id, status: r.code === 0 ? 'succeeded' : 'partial', preRestoreSnapshotId: sum && sum.snapshot_id });
      });
      this.invalidateSnapshots(dest.id);
    } finally { await fs.rm(listFile, { force: true }).catch(() => {}); }
  }

  // An alternate restore directory must not be a system location and must not
  // be reached through a symlink (which could redirect writes elsewhere).
  async prepareAlternateTarget(target) {
    const forbidden = IS_WIN ? [] : ['/', '/bin', '/boot', '/dev', '/etc', '/lib', '/lib64', '/proc', '/run', '/sbin', '/sys', '/usr', '/var', '/var/lib', '/root', '/home'];
    if (forbidden.includes(target)) throw new OpError(`Restoring into ${target} itself is not allowed. Choose a dedicated folder (for example /srv/restore) or restore to the original location.`, 400);
    const parts = target.split(/[\\/]+/).filter(Boolean);
    let cur = IS_WIN ? `${parts.shift()}\\` : '/';
    for (const part of parts) {
      cur = path.join(cur, part);
      const st = await fs.lstat(cur).catch(() => null);
      if (!st) { await fs.mkdir(cur, { mode: 0o700 }); continue; }
      if (st.isSymbolicLink()) throw new OpError(`${cur} is a symbolic link; restore targets may not pass through links.`, 400);
      if (!st.isDirectory()) throw new OpError(`${cur} is not a directory.`, 400);
    }
  }

  async makeStaging(target, opId) {
    // Stage next to the target (same filesystem → renames, no double space).
    const base = target === '/' ? this.link.stagingDir : target;
    const dir = path.join(base, `.dashboard-restore-${opId}`);
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    return dir;
  }

  // Merge a staged restore tree into the target.
  //  missing → only create what does not exist; nothing existing is touched
  //  rename  → existing files are kept; restored versions get a ".restored-<time>" name
  async mergeStaged(stage, target, mode, confine) {
    const stats = { created: 0, renamed: 0, skipped: 0, refused: 0 };
    const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\..+/, '').replace('T', '-');
    const rootReal = confine ? await fs.realpath(target) : null;
    const walk = async (rel) => {
      const src = path.join(stage, rel);
      const entries = await fs.readdir(src, { withFileTypes: true });
      for (const e of entries) {
        const r = path.join(rel, e.name);
        const s = path.join(stage, r);
        const d = target === '/' ? path.join('/', r) : path.join(target, r);
        const dst = await fs.lstat(d).catch(() => null);
        if (confine) {
          const parentReal = await fs.realpath(path.dirname(d)).catch(() => null);
          if (!parentReal || !bfs.isInside(parentReal, rootReal)) { stats.refused++; continue; }
        }
        const sst = await fs.lstat(s);
        if (sst.isDirectory()) {
          if (!dst) { await fs.rename(s, d).catch(async () => { await copyTree(s, d); }); stats.created++; continue; }
          if (dst.isDirectory() && !dst.isSymbolicLink()) { await walk(r); continue; }
          if (mode === 'rename') { await fs.rename(s, uniqueName(d, stamp)); stats.renamed++; } else stats.skipped++;
          continue;
        }
        if (!dst) { await fs.rename(s, d).catch(async () => { await fs.copyFile(s, d); }); stats.created++; continue; }
        if (mode === 'rename') { await fs.rename(s, uniqueName(d, stamp)).catch(async () => { await fs.copyFile(s, uniqueName(d, stamp)); }); stats.renamed++; }
        else stats.skipped++;
      }
    };
    // restic restores the full original path under the staging root; strip
    // the staging prefix and merge at the corresponding target location.
    await walk('');
    return stats;
  }
}

function uniqueName(p, stamp) {
  const ext = path.extname(p);
  const base = ext ? p.slice(0, -ext.length) : p;
  let candidate = `${base}.restored-${stamp}${ext}`;
  let i = 1;
  while (fsSync.existsSync(candidate)) candidate = `${base}.restored-${stamp}-${i++}${ext}`;
  return candidate;
}

async function copyTree(src, dst) {
  await fs.cp(src, dst, { recursive: true, errorOnExist: true, force: false, verbatimSymlinks: true, preserveTimestamps: true });
}

// Fetch an SSH server's host key for explicit confirmation (TOFU with the user
// in the loop). Uses the ssh2 client already bundled with the agent.
function fetchSshHostKey(host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    let Client;
    try { ({ Client } = require('ssh2')); } catch { reject(new Error('ssh2 module unavailable')); return; }
    const conn = new Client();
    let done = false;
    const finish = (err, val) => { if (done) return; done = true; try { conn.end(); } catch {} err ? reject(err) : resolve(val); };
    conn.on('error', err => { if (!done && !/All configured authentication methods failed|authentication/i.test(err.message)) finish(err); });
    conn.connect({
      host, port, username: 'dashboard-host-key-probe', readyTimeout: timeoutMs, tryKeyboard: false, authHandler: () => false,
      hostVerifier: (key) => {
        const buf = Buffer.isBuffer(key) ? key : Buffer.from(key);
        const typeLen = buf.readUInt32BE(0);
        const type = buf.slice(4, 4 + typeLen).toString('ascii');
        const fp = 'SHA256:' + crypto.createHash('sha256').update(buf).digest('base64').replace(/=+$/, '');
        finish(null, { type, fingerprint: fp, line: `${type} ${buf.toString('base64')}` });
        return false;
      },
    });
    setTimeout(() => finish(new Error('timed out')), timeoutMs + 1000).unref?.();
  });
}

module.exports = { LinkRuntime, OpError, Slots, hostSlots, fetchSshHostKey, uniqueName, PROTECTED_TAG, TERMINAL, b64url, unb64url };
