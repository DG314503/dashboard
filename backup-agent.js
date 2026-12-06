'use strict';
// Backup & Restore API of the agent (/api/backup/*).
//
// Only the hub reaches these routes, through the authenticated tunnel; the
// local API itself rejects anything without the per-boot tunnel token.
//
// Server isolation: every request is scoped to the dashboard link it arrived
// on. tunnel.js adds the link's server id (x-agent-link-id) to each request it
// relays from that link's hub connection — the hub and the browser cannot
// choose it — and all state (configs, credentials, schedules, history,
// events) lives under that link's own directory.
//
// Destructive operations additionally require the hub's statement that the
// user re-authenticated within the last few minutes (_hub.stepUp), so a hub
// routing mistake alone cannot delete backups or overwrite data.
//
// Routes under /api/backup/internal/* are for the hub's own use (event
// collection, OAuth token delivery, cross-server restores); the hub never
// proxies them for dashboard users.

const fsSync = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const model = require('./backup-model');
const cron = require('./backup-cron');
const bfs = require('./backup-fs');
const { BackupStore } = require('./backup-store');
const { LinkRuntime, OpError, TERMINAL } = require('./backup-runner');
const { Scheduler, nextRunForJob } = require('./backup-scheduler');
const { detectTools, Engine, rcloneConfigText } = require('./backup-engine');
const receiver = require('./backup-receiver');

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SNAP_RE = /^[a-f0-9]{8,64}$/;
const API_VERSION = 1;

function register(app, ctx) {
  const dataDir = process.env.AGENT_DATA_DIR || path.join(__dirname, 'data');
  const store = new BackupStore(dataDir).init();
  const runtimes = new Map();
  // Tell tunnel.js that this link has new events, so it can nudge the hub to
  // collect them (the hub also polls; a lost nudge only delays delivery).
  const nudge = linkId => { if (typeof process.send === 'function') { try { process.send({ type: 'backup-nudge', linkId }); } catch {} } };
  const runtimeFor = linkId => {
    const id = String(linkId).toLowerCase();
    let rt = runtimes.get(id);
    if (!rt) { rt = new LinkRuntime({ store, ctx, linkId: id, emitNudge: () => nudge(id) }); runtimes.set(id, rt); }
    return rt;
  };
  const log = m => console.error(`[agent][backup] ${m}`);
  const scheduler = new Scheduler({ store, runtimeFor, log });
  if (process.env.AGENT_BACKUP_SCHEDULER !== 'false') scheduler.start();
  setTimeout(() => { receiver.killOrphans(store.root); receiver.startAll(store, runtimeFor, log).catch(() => {}); }, 1500).unref?.();

  // Orderly shutdown: interrupt running engine processes (restic releases its
  // repository lock on SIGINT) and stop receivers. Runs that were interrupted
  // are reported as interrupted (not cancelled) after the next start.
  const shutdown = () => {
    receiver.stopAll();
    for (const rt of runtimes.values()) rt.interruptForShutdown();
  };
  process.on('exit', () => receiver.stopAll());
  process.once('SIGTERM', () => { shutdown(); setTimeout(() => process.exit(0), 1000).unref?.(); });

  // ─── Middleware ────────────────────────────────────────────────────────────
  const route = fn => async (req, res) => {
    try {
      const out = await fn(req, res);
      if (!res.headersSent && out !== undefined) res.json(out);
    } catch (err) {
      if (res.headersSent) { try { res.end(); } catch {} return; }
      const status = err && err.status >= 400 && err.status < 600 ? err.status : 500;
      if (err && (err.expose || status < 500)) return res.status(status).json({ success: false, error: err.message, code: err.code || err.kind || undefined });
      const ref = crypto.randomBytes(4).toString('hex');
      console.error(`[agent][backup] error ref=${ref} ${req.method} ${req.path}: ${err && (err.stack || err.message)}`);
      res.status(500).json({ success: false, error: `Internal error (ref ${ref}).` });
    }
  };

  app.use('/api/backup', async (req, res, next) => {
    const linkId = String(req.headers['x-agent-link-id'] || '');
    if (!UUID_RE.test(linkId)) return res.status(403).json({ success: false, error: 'Backup requests must arrive through an authenticated dashboard link. Update the agent if this persists.' });
    try {
      req.backup = runtimeFor(linkId);
      await req.backup.load();
      const hub = req.body && typeof req.body === 'object' ? req.body._hub : null;
      req.hub = hub && typeof hub === 'object' ? {
        stepUp: hub.stepUp === true,
        user: hub.userId ? { userId: String(hub.userId).slice(0, 40), email: String(hub.email || '').slice(0, 320) } : null,
      } : { stepUp: false, user: null };
      if (req.body && typeof req.body === 'object') delete req.body._hub;
      next();
    } catch (err) {
      res.status(err.status || 500).json({ success: false, error: err.expose ? err.message : 'Backup storage is unavailable on this server.' });
    }
  });

  const requireStepUp = (req, what) => {
    if (!req.hub.stepUp) throw new OpError(`Confirm your identity to ${what}.`, 403, { code: 'reauth_required' });
  };
  const destParam = req => { if (!model.isId(req.params.dest)) throw new OpError('Storage connection not found.', 404); return req.backup.destination(req.params.dest); };
  const snapParam = req => { if (!SNAP_RE.test(String(req.params.snap || ''))) throw new OpError('Restore point not found.', 404); return req.params.snap; };
  const jobParam = req => { if (!model.isId(req.params.job)) throw new OpError('Backup job not found.', 404); return req.backup.job(req.params.job); };

  // ─── Status & overview ─────────────────────────────────────────────────────
  app.get('/api/backup/status', route(async req => {
    const tools = detectTools({ refresh: req.query.refresh === 'true' });
    return {
      apiVersion: API_VERSION, hostname: os.hostname(), platform: process.platform,
      engine: { restic: tools.restic, rclone: tools.rclone, resourceControl: { systemd: tools.systemdRun, nice: tools.nice, ionice: tools.ionice } },
      timezone: req.backup.settings.timezone,
      features: {
        bareMetal: false, pauseResume: false, differential: false,
        databases: ['postgres', 'mysql', 'mongodb', 'redis'], dbRestore: ['postgres', 'mysql', 'mongodb'],
      },
    };
  }));

  app.get('/api/backup/timezones', route(async () => ({ timezones: typeof Intl.supportedValuesOf === 'function' ? Intl.supportedValuesOf('timeZone') : ['UTC'] })));

  app.get('/api/backup/overview', route(async req => {
    const rt = req.backup;
    const now = Date.now();
    const history = await rt.link.history({ limit: 2000 });
    const since = now - 30 * 86400_000;
    const recent = history.filter(h => h.type === 'backup' && Date.parse(h.finishedAt || h.startedAt) >= since);
    // Count restore points per connection in parallel, briefly: an unreachable
    // storage must not hold up the overview (the last known count is shown).
    const counts = await Promise.all(rt.config.destinations.map(async d => {
      if (!d.repo.initialized) return { count: null, error: null };
      try { return { count: (await rt.snapshots(d.id, { timeoutMs: 20_000 })).filter(s => !s.foreign).length, error: null }; }
      catch (err) {
        const last = rt.cachedSnapshots(d.id);
        return { count: last ? last.filter(s => !s.foreign).length : null, error: `${err.message}${last ? ' (showing the last known count)' : ''}` };
      }
    }));
    const destinations = [];
    let totalSnapshots = 0;
    for (const [i, d] of rt.config.destinations.entries()) {
      const st = rt.link.state.destinations[d.id] || {};
      const { count, error } = counts[i];
      if (count != null) totalSnapshots += count;
      destinations.push({
        id: d.id, name: d.name, type: d.type, typeLabel: model.DEST_TYPES[d.type].label, initialized: d.repo.initialized,
        restorePoints: count, error, repoSizeBytes: st.repoSizeBytes ?? null, compressionSavingPercent: st.compressionSavingPercent ?? null,
        provider: st.provider || null, sizeHistory: (st.sizeHistory || []).slice(-90), lastCheck: rt.link.state.verification[d.id] || null,
        recoveryKitExportedAt: rt.config.recoveryKitExportedAt[d.id] || null, appendOnly: d.options.appendOnly,
      });
    }
    const jobs = rt.config.jobs.map(j => {
      const js = rt.link.state.jobs[j.id] || {};
      return { id: j.id, name: j.name, enabled: j.enabled, paused: j.paused, lastRun: js.lastRun || null, lastSuccessAt: js.lastSuccessAt || null, nextRunAt: nextRunForJob(j, js, now), retry: js.retry || null };
    });
    const lastSuccess = jobs.map(j => j.lastSuccessAt).filter(Boolean).sort().pop() || null;
    const nextRun = jobs.map(j => j.nextRunAt).filter(Boolean).sort((a, b) => a - b)[0] || null;
    const events = (await rt.link.events({ after: 0, limit: 100000 })).events;
    const recentEvents = events.slice(-15).reverse();
    const issues = [];
    for (const j of jobs) {
      if (j.enabled && !j.paused && j.lastRun && ['failed', 'interrupted', 'timed_out'].includes(j.lastRun.status)) issues.push({ severity: 'critical', message: `Last run of "${j.name}" ${j.lastRun.status.replace('_', ' ')}.` });
      if (j.lastRun && j.lastRun.status === 'partial') issues.push({ severity: 'warning', message: `Last run of "${j.name}" completed with problems.` });
    }
    for (const d of destinations) {
      if (d.lastCheck && d.lastCheck.ok === false) issues.push({ severity: 'critical', message: `Integrity check of ${d.name} failed.` });
      if (d.error) issues.push({ severity: 'warning', message: `${d.name}: ${d.error}` });
      if (d.initialized && !d.recoveryKitExportedAt) issues.push({ severity: 'warning', message: `The recovery kit for ${d.name} has not been exported. Without it, losing this server can make its backups unrecoverable.` });
    }
    for (const e of events.slice(-50)) if (e.type === 'backup.missed' && now - Date.parse(e.at) < 7 * 86400_000) { issues.push({ severity: 'warning', message: e.message }); break; }
    const active = jobs.filter(j => j.enabled && !j.paused);
    const health = !rt.config.jobs.length ? 'unconfigured' : issues.some(i => i.severity === 'critical') ? 'critical' : issues.some(i => i.severity === 'warning') ? 'warning' : !lastSuccess ? 'pending' : 'healthy';
    const sum = (arr, f) => { const v = arr.map(f).filter(x => typeof x === 'number'); return v.length ? v.reduce((a, b) => a + b, 0) : null; };
    return {
      totals: {
        restorePoints: totalSnapshots,
        successfulRuns30d: recent.filter(h => h.status === 'succeeded').length,
        partialRuns30d: recent.filter(h => h.status === 'partial').length,
        failedRuns30d: recent.filter(h => ['failed', 'interrupted', 'timed_out'].includes(h.status)).length,
        activeJobs: active.length, jobs: jobs.length,
        storageBytes: sum(destinations, d => d.repoSizeBytes),
        availableBytes: sum(destinations.filter(d => d.provider), d => d.provider.freeBytes),
      },
      lastSuccessfulBackupAt: lastSuccess, nextScheduledBackupAt: nextRun ? new Date(nextRun).toISOString() : null,
      health, issues: issues.slice(0, 20), destinations, jobs, recentEvents,
      running: rt.listOps().filter(o => !TERMINAL.has(o.status)),
      dailyRuns: dailyRunSeries(history, 30),
    };
  }));

  // ─── Storage connections ───────────────────────────────────────────────────
  const destView = async (rt, d) => {
    const v = await rt.link.readVault().catch(() => ({ destinations: {} }));
    const entry = v.destinations[d.id] || {};
    return {
      ...model.publicDestination(d, entry),
      state: rt.link.state.destinations[d.id] || {},
      lastCheck: rt.link.state.verification[d.id] || null,
      recoveryKitExportedAt: rt.config.recoveryKitExportedAt[d.id] || null,
      oauthConnectedAt: entry.oauthConnectedAt || null, tokenRefreshedAt: entry.tokenRefreshedAt || null,
      usedByJobs: rt.config.jobs.filter(j => j.destinationIds.includes(d.id)).map(j => ({ id: j.id, name: j.name })),
    };
  };

  app.get('/api/backup/destination-types', route(async () => ({
    types: Object.entries(model.DEST_TYPES).map(([id, t]) => ({ id, label: t.label, engine: t.engine, secrets: t.secrets, oauth: Boolean(t.oauth) })),
    customBackends: [...model.CUSTOM_RCLONE_BACKENDS].sort(),
  })));

  app.get('/api/backup/destinations', route(async req => {
    const rt = req.backup;
    return { destinations: await Promise.all(rt.config.destinations.map(d => destView(rt, d))) };
  }));

  app.get('/api/backup/destinations/:dest', route(async req => destView(req.backup, destParam(req))));

  function repoPasswordFrom(body) {
    const enc = body.encryption || {};
    if (enc.mode === 'passphrase') {
      const p = typeof enc.passphrase === 'string' ? enc.passphrase : '';
      if (p.length < 12) throw new OpError('The encryption passphrase must be at least 12 characters.');
      if (p.length > 1024) throw new OpError('The encryption passphrase is too long.');
      return p;
    }
    return crypto.randomBytes(32).toString('base64url');
  }

  // Create a connection. With `import.password` an existing repository at the
  // location is adopted (its password is verified first).
  app.post('/api/backup/destinations', route(async req => {
    const rt = req.backup;
    const body = req.body || {};
    if (rt.config.destinations.length >= 50) throw new OpError('Too many storage connections.');
    const dest = model.normalizeDestination(body, { settings: rt.settings });
    const secrets = model.normalizeSecrets(dest.type, body.secrets || {});
    const importing = body.import && typeof body.import.password === 'string';
    const repoPassword = importing ? body.import.password : repoPasswordFrom(body);
    if (importing) {
      if (!body.import.password || body.import.password.length > 1024) throw new OpError('Enter the repository password.');
      const probe = await rt.engine().withRepo(dest, rctx => rt.probeRepository(rctx), { secrets, password: repoPassword });
      if (!probe.exists) throw new OpError('No backup repository was found at this location.', 404);
      if (!probe.passwordOk) throw new OpError('That password does not open the repository at this location.', 409);
      dest.repo = { initialized: true, imported: true, repoId: probe.repoId, version: probe.version, initializedAt: new Date().toISOString() };
      dest.encryption = { mode: 'passphrase' };
    }
    await rt.link.updateVault(v => { v.destinations[dest.id] = { ...secrets, repoPassword, createdAt: new Date().toISOString() }; });
    await rt.link.updateConfig(cfg => { cfg.destinations.push(dest); });
    await rt.emit({ type: 'destination.created', severity: 'info', destinationId: dest.id, initiatedBy: req.hub.user, message: `Storage connection "${dest.name}" (${model.DEST_TYPES[dest.type].label}) was ${importing ? 'imported' : 'added'}.` });
    return destView(rt, rt.destination(dest.id));
  }));

  app.put('/api/backup/destinations/:dest', route(async req => {
    const rt = req.backup;
    const existing = destParam(req);
    const body = req.body || {};
    const next = model.normalizeDestination({ ...existing, ...body, config: { ...existing.config, ...(body.config || {}) }, type: existing.type }, { existing, settings: rt.settings });
    // Changing where the repository lives is a different repository.
    const locationKeys = ['path', 'host', 'bucket', 'url', 'share', 'library', 'accountId', 'endpoint', 'backend'];
    if (existing.repo.initialized && (next.remotePath !== existing.remotePath || locationKeys.some(k => JSON.stringify(next.config[k]) !== JSON.stringify(existing.config[k])))) {
      throw new OpError('The location of a connection that already holds backups cannot be changed. Create a new connection instead.', 409);
    }
    if (existing.options.appendOnly && !next.options.appendOnly) requireStepUp(req, 'turn off append-only protection');
    // Replacing a pinned server identity is as sensitive as the dedicated
    // host-key route: it could redirect backups to an impostor.
    if (existing.config.hostKey && next.config.hostKey !== existing.config.hostKey) requireStepUp(req, 'replace the pinned SFTP host key');
    if (existing.config.cacert && next.config.cacert !== existing.config.cacert) requireStepUp(req, 'replace the pinned TLS certificate');
    const secrets = model.normalizeSecrets(existing.type, body.secrets || {});
    if (Object.keys(secrets).length) await rt.link.updateVault(v => { v.destinations[existing.id] = { ...(v.destinations[existing.id] || {}), ...secrets }; });
    await rt.link.updateConfig(cfg => { const i = cfg.destinations.findIndex(d => d.id === existing.id); cfg.destinations[i] = next; });
    return destView(rt, rt.destination(existing.id));
  }));

  // Test either a saved connection (optionally with updated, unsaved values)
  // or a brand-new draft.
  app.post('/api/backup/destinations/test', route(async req => {
    const rt = req.backup;
    const body = req.body || {};
    const draft = model.normalizeDestination(body, { settings: rt.settings });
    const secrets = model.normalizeSecrets(draft.type, body.secrets || {});
    const password = body.import && typeof body.import.password === 'string' ? body.import.password : '__probe-only__';
    const temp = { ...draft, id: `draft-${crypto.randomBytes(4).toString('hex')}` };
    return testWith(rt, temp, secrets, password);
  }));

  app.post('/api/backup/destinations/:dest/test', route(async req => {
    const rt = req.backup;
    const d = destParam(req);
    return rt.testConnection(d);
  }));

  async function testWith(rt, dest, secrets, password) {
    const engine = rt.engine();
    const orig = engine.withRepo.bind(engine);
    const shim = Object.create(rt);
    shim.engine = () => Object.assign(Object.create(engine), { withRepo: (d, fn, o = {}) => orig(d, fn, { ...o, secrets, password }) });
    return LinkRuntime.prototype.testConnection.call(shim, dest);
  }

  app.post('/api/backup/destinations/:dest/host-key', route(async req => {
    const rt = req.backup;
    const d = destParam(req);
    if (d.type !== 'sftp') throw new OpError('Only SFTP connections have a host key.');
    const line = String((req.body || {}).hostKey || '').trim();
    const next = model.normalizeDestination({ ...d, config: { ...d.config, hostKey: line } }, { existing: d, settings: rt.settings });
    if (d.config.hostKey && d.config.hostKey !== next.config.hostKey) requireStepUp(req, 'replace the pinned SFTP host key');
    await rt.link.updateConfig(cfg => { const i = cfg.destinations.findIndex(x => x.id === d.id); cfg.destinations[i] = next; });
    return destView(rt, rt.destination(d.id));
  }));

  app.post('/api/backup/destinations/:dest/discover', route(async req => ({ repositories: await req.backup.discoverRepositories(destParam(req)) })));

  app.post('/api/backup/destinations/:dest/init', route(async req => {
    const rt = req.backup;
    const d = await rt.ensureRepository(destParam(req));
    await rt.emit({ type: 'destination.initialized', severity: 'info', destinationId: d.id, initiatedBy: req.hub.user, message: `Encrypted backup repository ready on ${d.name}.` });
    return destView(rt, d);
  }));

  app.post('/api/backup/destinations/:dest/check', route(async req => {
    const pct = Math.max(0, Math.min(100, Number((req.body || {}).readDataPercent) || 0));
    return req.backup.startCheck(destParam(req).id, { readDataPercent: pct, initiatedBy: req.hub.user });
  }));

  // Remove a connection. deleteData removes ONLY restic's repository files at
  // the connection's location (config, keys/, data/, index/, snapshots/,
  // locks/) after confirming they are a restic repository.
  app.post('/api/backup/destinations/:dest/delete', route(async req => {
    const rt = req.backup;
    const d = destParam(req);
    const deleteData = (req.body || {}).deleteData === true;
    requireStepUp(req, deleteData ? 'permanently delete this backup repository' : 'remove this storage connection');
    const users = rt.config.jobs.filter(j => j.destinationIds.includes(d.id));
    if (users.length) throw new OpError(`This connection is used by ${users.map(j => `"${j.name}"`).join(', ')}. Remove it from those jobs first.`, 409);
    if (rt.listOps().some(o => !TERMINAL.has(o.status) && o.destinationIds.includes(d.id))) throw new OpError('An operation is using this connection right now.', 409);
    if (deleteData && d.repo.initialized) {
      if (d.options.appendOnly) throw new OpError('Append-only storage cannot be deleted from this server.', 409);
      await rt.destLock(d.id).run(() => deleteRepositoryData(rt, d));
    }
    await rt.link.updateConfig(cfg => { cfg.destinations = cfg.destinations.filter(x => x.id !== d.id); delete cfg.recoveryKitExportedAt[d.id]; });
    await rt.link.updateVault(v => { delete v.destinations[d.id]; });
    await rt.link.updateState(s => { delete s.destinations[d.id]; delete s.verification[d.id]; });
    delete rt.link.snapshotMeta[d.id];
    await rt.link.saveSnapshotMeta();
    rt.invalidateSnapshots(d.id);
    await rt.emit({ type: deleteData ? 'destination.data_deleted' : 'destination.removed', severity: 'warning', destinationId: d.id, initiatedBy: req.hub.user, message: deleteData ? `The backup repository on "${d.name}" was permanently deleted.` : `Storage connection "${d.name}" was removed (its backups were left in place).` });
    return { ok: true };
  }));

  async function deleteRepositoryData(rt, d) {
    await rt.engine().withRepo(d, async rctx => {
      const probe = await rt.probeRepository(rctx);
      if (!probe.exists) return;
      if (!probe.passwordOk) throw new OpError('The repository could not be opened with the stored key, so it was not deleted.', 409);
      const parts = ['locks', 'snapshots', 'index', 'data', 'keys'];
      if (d.type === 'local' || d.type === 'external') {
        for (const p of parts) await fsSync.promises.rm(path.join(d.config.path, p), { recursive: true, force: true });
        await fsSync.promises.rm(path.join(d.config.path, 'config'), { force: true });
        await fsSync.promises.rmdir(d.config.path).catch(() => {});
      } else if (rctx.rcloneConfigFile) {
        const base = `dst:${rctx.remotePath || ''}`;
        for (const p of parts) {
          const r = await rctx.rclone(['purge', `${base}/${p}`], { timeoutMs: 3_600_000 });
          if (r.code !== 0 && !/not found|doesn't exist|directory not found/i.test(r.stderrTail)) throw new OpError(`Could not delete ${p}/ from the storage: ${rctx.redact(r.stderrTail).split('\n').filter(Boolean).slice(-1)[0]}`, 502);
        }
        await rctx.rclone(['deletefile', `${base}/config`]);
        await rctx.rclone(['rmdirs', base, '--leave-root']);
      } else {
        throw new OpError('Repositories on a REST server must be deleted on that server.', 409);
      }
    });
  }

  // Recovery kit: everything needed to restore these backups without this
  // server or the dashboard. Contains the repository password.
  app.post('/api/backup/destinations/:dest/recovery-kit', route(async (req, res) => {
    const rt = req.backup;
    const d = destParam(req);
    requireStepUp(req, 'export the encryption recovery kit');
    const includeStorageCredentials = (req.body || {}).includeStorageCredentials === true;
    const secrets = await rt.link.destinationSecrets(d.id);
    if (!secrets.repoPassword) throw new OpError('This connection has no stored encryption key.', 409);
    const rclone = model.DEST_TYPES[d.type].engine === 'rclone' ? await rcloneConfigText(d, secrets, { includeSecrets: includeStorageCredentials }) : null;
    const location = d.type === 'local' || d.type === 'external' ? d.config.path
      : model.DEST_TYPES[d.type].engine === 'rest' ? `rest:${d.config.url}/` : `rclone:dst:${rclone && rclone.remotePath || d.remotePath}`;
    const storageCredentials = includeStorageCredentials ? Object.fromEntries(Object.entries(secrets).filter(([k]) => !['repoPassword', 'createdAt', 'oauthConnectedAt', 'tokenRefreshedAt'].includes(k))) : undefined;
    const kit = {
      kind: 'dashboard-backup-recovery-kit', version: 1, createdAt: new Date().toISOString(),
      warning: 'KEEP THIS FILE SECRET AND SAFE. Anyone with it can read these backups. Without the repository password below, the backups cannot be decrypted by anyone — including you.',
      server: { id: rt.linkId, hostname: os.hostname() },
      repository: {
        connectionName: d.name, type: d.type, typeLabel: model.DEST_TYPES[d.type].label, location,
        repositoryId: d.repo.repoId, remotePath: d.remotePath, settings: d.config,
        engine: 'restic (https://restic.net) — repository format v2, AES-256-CTR + Poly1305-AES',
      },
      repositoryPassword: secrets.repoPassword,
      rcloneConfig: rclone ? rclone.text : null,
      ...(rclone && rclone.error ? { rcloneConfigNote: rclone.error } : {}),
      ...(storageCredentials ? { storageCredentials } : {}),
      jobs: rt.config.jobs.filter(j => j.destinationIds.includes(d.id)).map(j => ({ id: j.id, name: j.name, tag: `job:${j.id}`, sources: j.sources })),
      instructions: recoveryInstructions(d, location, Boolean(rclone)),
    };
    await rt.link.updateConfig(cfg => { cfg.recoveryKitExportedAt[d.id] = new Date().toISOString(); });
    await rt.emit({ type: 'recovery_kit.exported', severity: 'warning', destinationId: d.id, initiatedBy: req.hub.user, message: `The encryption recovery kit for "${d.name}" was exported${includeStorageCredentials ? ' (including storage credentials)' : ''}.` });
    const name = `recovery-kit-${d.name.replace(/[^\w.-]+/g, '_').slice(0, 40)}-${new Date().toISOString().slice(0, 10)}.json`;
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', `attachment; filename="${name}"`);
    res.end(JSON.stringify(kit, null, 2));
  }));

  // Change the repository password (a new restic key is added and the old one
  // removed; the data itself is not re-encrypted — restic keys wrap the
  // repository master key).
  app.post('/api/backup/destinations/:dest/change-key', route(async req => {
    const rt = req.backup;
    const d = destParam(req);
    requireStepUp(req, 'change the encryption key');
    if (!d.repo.initialized) throw new OpError('The repository has not been created yet.', 409);
    if (d.options.appendOnly) throw new OpError('Keys of append-only storage cannot be changed from this server.', 409);
    const body = req.body || {};
    const newPassword = body.mode === 'passphrase' ? repoPasswordFrom({ encryption: { mode: 'passphrase', passphrase: body.passphrase } }) : repoPasswordFrom({});
    await rt.destLock(d.id).run(() => rt.engine().withRepo(d, async rctx => {
      const file = await rctx.tmp.write('newpw', newPassword);
      const r = await rctx.restic(['key', 'passwd', '--new-password-file', file, '--retry-lock', '2m'], { limits: false, timeoutMs: 300_000 });
      if (r.code !== 0) { const { engineFailure } = require('./backup-engine'); throw engineFailure(r, r.stderrTail); }
      const verify = await rctx.restic(['cat', 'config', '--no-lock'], { limits: false, timeoutMs: 120_000, collectStdout: true });
      void verify;
    }));
    // Confirm the new key opens the repository before forgetting the old one.
    const probe = await rt.engine().withRepo(d, rctx => rt.probeRepository(rctx), { password: newPassword });
    if (!probe.passwordOk) throw new OpError('The new key could not be verified; the stored key was left unchanged.', 502);
    await rt.link.updateVault(v => { v.destinations[d.id] = { ...(v.destinations[d.id] || {}), repoPassword: newPassword, keyChangedAt: new Date().toISOString() }; });
    await rt.link.updateConfig(cfg => { const x = cfg.destinations.find(y => y.id === d.id); x.encryption = { mode: body.mode === 'passphrase' ? 'passphrase' : 'generated' }; delete cfg.recoveryKitExportedAt[d.id]; });
    await rt.emit({ type: 'encryption.key_changed', severity: 'warning', destinationId: d.id, initiatedBy: req.hub.user, message: `The encryption key of "${d.name}" was changed. Export a new recovery kit — the old one no longer works.` });
    return destView(rt, rt.destination(d.id));
  }));

  // ─── Jobs ──────────────────────────────────────────────────────────────────
  const jobView = (rt, j) => {
    const js = rt.link.state.jobs[j.id] || {};
    const running = rt.runningForJob(j.id);
    return {
      ...j, schedules: j.schedules.map(s => ({ ...s, description: cron.describeSchedule(s) })),
      state: { lastRun: js.lastRun || null, lastSuccessAt: js.lastSuccessAt || null, retry: js.retry || null, nextRunAt: nextRunForJob(j, js, Date.now()) },
      running: running ? rt.publicOp(running) : null,
    };
  };

  app.get('/api/backup/jobs', route(async req => ({ jobs: req.backup.config.jobs.map(j => jobView(req.backup, j)) })));
  app.get('/api/backup/jobs/:job', route(async req => jobView(req.backup, jobParam(req))));

  app.post('/api/backup/jobs', route(async req => {
    const rt = req.backup;
    if (rt.config.jobs.length >= 100) throw new OpError('Too many backup jobs.');
    const job = model.normalizeJob(req.body, { destinations: rt.config.destinations, defaultTz: rt.settings.timezone });
    await rt.link.updateConfig(cfg => { cfg.jobs.push(job); });
    await rt.emit({ type: 'job.created', severity: 'info', jobId: job.id, jobName: job.name, initiatedBy: req.hub.user, message: `Backup job "${job.name}" was created.` });
    return jobView(rt, rt.job(job.id));
  }));

  app.put('/api/backup/jobs/:job', route(async req => {
    const rt = req.backup;
    const existing = jobParam(req);
    const job = model.normalizeJob({ ...req.body }, { existing, destinations: rt.config.destinations, defaultTz: rt.settings.timezone });
    await rt.link.updateConfig(cfg => { const i = cfg.jobs.findIndex(j => j.id === existing.id); cfg.jobs[i] = job; });
    return jobView(rt, rt.job(job.id));
  }));

  app.post('/api/backup/jobs/:job/delete', route(async req => {
    const rt = req.backup;
    const job = jobParam(req);
    if (rt.runningForJob(job.id)) throw new OpError('Cancel the running backup first.', 409);
    await rt.link.updateConfig(cfg => { cfg.jobs = cfg.jobs.filter(j => j.id !== job.id); });
    await rt.link.updateState(s => { delete s.jobs[job.id]; });
    await rt.emit({ type: 'job.deleted', severity: 'warning', jobId: job.id, jobName: job.name, initiatedBy: req.hub.user, message: `Backup job "${job.name}" was deleted. Its existing restore points were kept.` });
    return { ok: true };
  }));

  app.post('/api/backup/jobs/:job/run', route(async req => {
    const job = jobParam(req);
    if (!job.enabled) throw new OpError('This job is disabled.', 409);
    return req.backup.startBackup(job.id, { trigger: 'manual', initiatedBy: req.hub.user });
  }));

  for (const [action, paused] of [['pause', true], ['resume', false]]) {
    app.post(`/api/backup/jobs/:job/${action}`, route(async req => {
      const rt = req.backup;
      const job = jobParam(req);
      await rt.link.updateConfig(cfg => { cfg.jobs.find(j => j.id === job.id).paused = paused; });
      await rt.emit({ type: paused ? 'job.paused' : 'job.resumed', severity: 'info', jobId: job.id, jobName: job.name, initiatedBy: req.hub.user, message: `Schedules of "${job.name}" ${paused ? 'paused' : 'resumed'}.` });
      return jobView(rt, rt.job(job.id));
    }));
  }

  app.post('/api/backup/jobs/:job/retention/preview', route(async req => {
    const rt = req.backup;
    const job = jobParam(req);
    const body = req.body || {};
    const retention = body.retention ? model.normalizeRetention(body.retention) : job.retention;
    const out = [];
    for (const destId of job.destinationIds) {
      const d = rt.config.destinations.find(x => x.id === destId);
      if (!d) continue;
      try { out.push({ destinationId: d.id, destinationName: d.name, appendOnly: d.options.appendOnly, ...(await rt.applyRetention(job, d, { dryRun: true, retention })) }); }
      catch (err) { out.push({ destinationId: d.id, destinationName: d.name, error: err.message }); }
    }
    return { retention, destinations: out };
  }));

  app.post('/api/backup/jobs/:job/retention/apply', route(async req => {
    const rt = req.backup;
    const job = jobParam(req);
    requireStepUp(req, 'permanently delete expired restore points');
    const op = rt.newOp('retention', { jobId: job.id, jobName: job.name, destinationIds: job.destinationIds, initiatedBy: req.hub.user });
    rt.execute(op, async () => {
      for (const destId of job.destinationIds) {
        const d = rt.config.destinations.find(x => x.id === destId);
        if (!d) continue;
        op.phase = `Applying retention on ${d.name}`;
        try {
          const r = await rt.applyRetention(job, d, { dryRun: false, initiatedBy: req.hub.user, opId: op.id });
          op.results.push({ destinationId: d.id, status: 'succeeded', retention: { removed: r.removed.length, kept: r.keep.length } });
        } catch (err) { op.results.push({ destinationId: d.id, status: 'failed', error: { message: err.message } }); }
      }
      return { status: op.results.every(r => r.status === 'succeeded') ? 'succeeded' : op.results.some(r => r.status === 'succeeded') ? 'partial' : 'failed' };
    }, {
      eventOnFinish: o => rt.emit({ type: o.status === 'succeeded' ? 'retention.applied' : 'retention.failed', severity: o.status === 'succeeded' ? 'info' : 'warning', jobId: job.id, jobName: job.name, operationId: o.id, initiatedBy: req.hub.user,
        message: `Retention for "${job.name}" ${o.status === 'succeeded' ? `removed ${o.results.reduce((n, r) => n + ((r.retention && r.retention.removed) || 0), 0)} restore point(s)` : 'did not complete'}.` }),
    }).catch(() => {});
    return rt.publicOp(op);
  }));

  app.get('/api/backup/schedules', route(async req => {
    const rt = req.backup;
    const now = Date.now();
    const rows = [];
    for (const j of rt.config.jobs) {
      const js = rt.link.state.jobs[j.id] || {};
      for (const s of j.schedules) {
        const ss = (js.schedules || {})[s.id] || null;
        let next = null;
        if (j.enabled && !j.paused && s.enabled) {
          next = cron.nextRunFor(s, { afterMs: Math.max(now, ss && ss.lastFiredAt || 0), lastRunAt: ss && ss.lastFiredAt, createdAt: ss ? ss.anchorAt : Date.parse(j.createdAt) });
          if (next && j.scheduleOptions.window) next = cron.nextWindowStart(j.scheduleOptions.window, next);
        }
        rows.push({ jobId: j.id, jobName: j.name, jobEnabled: j.enabled, jobPaused: j.paused, schedule: { ...s, description: cron.describeSchedule(s) }, lastFiredAt: ss && ss.lastFiredAt ? new Date(ss.lastFiredAt).toISOString() : null, nextRunAt: next ? new Date(next).toISOString() : null });
      }
    }
    const vs = rt.link.state.verificationSchedule;
    return { schedules: rows, verification: { ...rt.settings.verification, nextRunAt: vs && vs.nextRunAt ? new Date(vs.nextRunAt).toISOString() : null } };
  }));

  app.post('/api/backup/schedules/preview', route(async req => {
    const s = cron.normalizeSchedule((req.body || {}).schedule, { defaultTz: req.backup.settings.timezone });
    const out = [];
    let t = Date.now(), last = null;
    for (let i = 0; i < 5; i++) {
      const n = cron.nextRunFor(s, { afterMs: t, lastRunAt: last, createdAt: Date.now() });
      if (n == null) break;
      out.push(new Date(n).toISOString());
      t = n; last = n;
    }
    return { description: cron.describeSchedule(s), next: out };
  }));

  // ─── Restore points ────────────────────────────────────────────────────────
  app.get('/api/backup/restore-points', route(async req => {
    const rt = req.backup;
    const only = req.query.destinationId ? String(req.query.destinationId) : null;
    const out = [];
    for (const d of rt.config.destinations) {
      if (only && d.id !== only) continue;
      try { out.push({ id: d.id, name: d.name, type: d.type, appendOnly: d.options.appendOnly, imported: d.repo.imported, snapshots: d.repo.initialized ? await rt.snapshots(d.id, { fresh: req.query.fresh === 'true' }) : [] }); }
      catch (err) { out.push({ id: d.id, name: d.name, type: d.type, error: err.message, snapshots: [] }); }
    }
    return { destinations: out };
  }));

  app.get('/api/backup/restore-points/:dest/:snap/browse', route(async req => {
    const p = req.query.path ? model.snapshotPath(String(req.query.path)) : '/';
    return req.backup.browse(destParam(req).id, snapParam(req), p);
  }));

  app.get('/api/backup/restore-points/:dest/search', route(async req => {
    const snap = req.query.snapshot ? String(req.query.snapshot) : null;
    if (snap && !SNAP_RE.test(snap)) throw new OpError('Restore point not found.', 404);
    return req.backup.search(destParam(req).id, { pattern: req.query.q, snapshotId: snap });
  }));

  app.get('/api/backup/restore-points/:dest/diff', route(async req => {
    const a = String(req.query.from || ''), b = String(req.query.to || '');
    if (!SNAP_RE.test(a) || !SNAP_RE.test(b)) throw new OpError('Pick two restore points to compare.');
    return req.backup.diff(destParam(req).id, a, b);
  }));

  app.get('/api/backup/restore-points/:dest/:snap/download', route(async (req, res) => {
    const p = model.snapshotPath(String(req.query.path || ''));
    await req.backup.dumpFile(destParam(req).id, snapParam(req), p, res);
    await req.backup.emit({ type: 'restore_point.download', severity: 'info', destinationId: req.params.dest, message: `A file was downloaded from restore point ${req.params.snap.slice(0, 8)}.` });
  }));

  app.post('/api/backup/restore-points/:dest/:snap/label', route(async req => req.backup.setLabel(destParam(req).id, snapParam(req), (req.body || {}).label)));

  app.post('/api/backup/restore-points/:dest/:snap/protect', route(async req => {
    const on = (req.body || {}).protected !== false;
    if (!on) requireStepUp(req, 'remove protection from a restore point');
    return req.backup.setProtection(destParam(req).id, snapParam(req), on, req.hub.user);
  }));

  app.post('/api/backup/restore-points/:dest/:snap/verify', route(async req => {
    const rt = req.backup;
    const d = destParam(req);
    const snap = await rt.findSnapshot(d.id, snapParam(req));
    const full = (req.body || {}).readData !== false;
    const op = rt.newOp('verify', { destinationIds: [d.id], initiatedBy: req.hub.user, detail: { snapshotId: snap.id } });
    rt.execute(op, async (o, signal) => {
      o.phase = `Verifying ${snap.shortId}`;
      let v;
      if (snap.runId) {
        v = await rt.engine().withRepo(d, rctx => rt.verifyRun(rctx, d, snap.id, snap.runId, { verify: full ? 'full' : 'metadata', samplePercent: 100 }, signal));
      } else {
        // Older snapshots without a run tag: verify the whole repository structure.
        const r = await rt.engine().withRepo(d, rctx => rctx.restic(['check', '--retry-lock', '5m'], { signal }));
        v = { status: r.code === 0 ? 'passed' : 'failed', mode: 'repository', at: new Date().toISOString(), message: r.code === 0 ? 'Repository check passed.' : 'Repository check failed.' };
        rt.link.snapshotMeta[d.id] = rt.link.snapshotMeta[d.id] || {};
        rt.link.snapshotMeta[d.id][snap.id] = { ...(rt.link.snapshotMeta[d.id][snap.id] || {}), verification: v };
        await rt.link.saveSnapshotMeta();
      }
      rt.invalidateSnapshots(d.id);
      o.results.push({ destinationId: d.id, status: v.status === 'passed' ? 'succeeded' : 'failed', verification: v });
      if (v.status !== 'passed') throw new OpError(`Restore point ${snap.shortId} failed verification: ${v.message}`, 502, { kind: 'integrity' });
      return { status: 'succeeded' };
    }, {
      eventOnFinish: o => rt.emit(o.status === 'succeeded'
        ? { type: 'check.succeeded', severity: 'info', destinationId: d.id, operationId: o.id, message: `Restore point ${snap.shortId} on ${d.name} passed verification.` }
        : { type: 'integrity.failed', severity: 'error', destinationId: d.id, operationId: o.id, message: `Restore point ${snap.shortId} on ${d.name} FAILED verification.` }),
    }).catch(() => {});
    return rt.publicOp(op);
  }));

  app.post('/api/backup/restore-points/:dest/delete', route(async req => {
    const body = req.body || {};
    const ids = Array.isArray(body.ids) ? body.ids.map(String).filter(id => SNAP_RE.test(id)).slice(0, 500) : [];
    if (!ids.length) throw new OpError('Select at least one restore point.');
    requireStepUp(req, 'permanently delete restore points');
    return req.backup.deleteSnapshots(destParam(req).id, ids, { allowProtected: body.includeProtected === true, user: req.hub.user });
  }));

  // ─── Restore ───────────────────────────────────────────────────────────────
  const isDestructive = (r, preview) => r.target.type === 'original' || Boolean(r.database) || (r.conflict === 'overwrite' && (!preview || preview.counts.updated > 0));

  app.post('/api/backup/restore/preview', route(async req => {
    const r = model.normalizeRestore(req.body || {});
    if (r.target.type === 'server') throw new OpError('Restores to another server are previewed by the dashboard.', 400);
    const preview = await req.backup.previewRestore(r);
    return { ...preview, requiresConfirmation: isDestructive(r, preview) };
  }));

  app.post('/api/backup/restore', route(async req => {
    const r = model.normalizeRestore(req.body || {});
    if (r.target.type === 'server') throw new OpError('Restores to another server are coordinated by the dashboard.', 400);
    if (isDestructive(r, null)) requireStepUp(req, 'run a restore that can overwrite existing data');
    return req.backup.startRestore(r, { initiatedBy: req.hub.user });
  }));

  // ─── Operations & activity ─────────────────────────────────────────────────
  app.get('/api/backup/operations', route(async req => {
    const rt = req.backup;
    const live = rt.listOps();
    const liveIds = new Set(live.map(o => o.id));
    const recent = (await rt.link.history({ limit: 30 })).filter(h => !liveIds.has(h.id));
    // Running operations carry their live log; finished ones are listed
    // without it (GET operations/:op returns the whole record).
    return { running: live.filter(o => !TERMINAL.has(o.status)), recent: [...live.filter(o => TERMINAL.has(o.status)), ...recent].slice(0, 30).map(withoutLog) };
  }));

  app.get('/api/backup/operations/:op', route(async req => {
    const id = String(req.params.op);
    if (!/^op-[a-f0-9]{12}$/.test(id)) throw new OpError('Operation not found.', 404);
    const live = req.backup.ops.get(id);
    if (live) return req.backup.publicOp(live);
    const h = (await req.backup.link.history({ limit: 2000 })).find(x => x.id === id);
    if (!h) throw new OpError('Operation not found.', 404);
    return h;
  }));

  app.post('/api/backup/operations/:op/cancel', route(async req => {
    const id = String(req.params.op);
    if (!/^op-[a-f0-9]{12}$/.test(id)) throw new OpError('Operation not found.', 404);
    return req.backup.cancel(id, req.hub.user);
  }));

  app.get('/api/backup/activity', route(async req => {
    const rt = req.backup;
    const limit = Math.min(500, Math.max(1, parseInt(req.query.limit, 10) || 100));
    const jobId = model.isId(String(req.query.jobId || '')) ? String(req.query.jobId) : null;
    const severity = ['info', 'warning', 'error'].includes(req.query.severity) ? req.query.severity : null;
    let events = (await rt.link.events({ after: 0, limit: 100000 })).events.reverse();
    if (jobId) events = events.filter(e => e.jobId === jobId);
    if (severity) events = events.filter(e => e.severity === severity);
    const operations = (await rt.link.history({ limit, jobId })).map(withoutLog);
    return { events: events.slice(0, limit), operations };
  }));

  // ─── Settings ──────────────────────────────────────────────────────────────
  app.get('/api/backup/settings', route(async req => ({ settings: req.backup.settings, tools: detectTools() })));

  app.put('/api/backup/settings', route(async req => {
    const rt = req.backup;
    const next = model.normalizeSettings(req.body || {}, rt.settings);
    if (next.security.allowUnencryptedFtp && !rt.settings.security.allowUnencryptedFtp) requireStepUp(req, 'allow unencrypted FTP');
    await rt.link.updateConfig(cfg => { cfg.settings = next; });
    if (rt.slots) rt.slots.n = next.limits.maxConcurrentJobs;
    await rt.emit({ type: 'settings.changed', severity: 'info', initiatedBy: req.hub.user, message: 'Backup settings were updated.' });
    return { settings: next };
  }));

  // ─── File & application discovery (this server only) ──────────────────────
  app.get('/api/backup/fs/roots', route(async () => ({ roots: bfs.roots(), mounts: bfs.mounts().map(m => ({ ...m, kind: bfs.classifyMount(m) })) })));

  app.get('/api/backup/fs/list', route(async req => {
    const p = model.absPath(String(req.query.path || (process.platform === 'win32' ? 'C:\\' : '/')), { label: 'Folder' });
    return bfs.listDirectory(p, { agentDataDir: dataDir });
  }));

  app.get('/api/backup/docker', route(async req => {
    const d = req.backup.docker;
    const [volumes, containers] = await Promise.all([d.volumes().catch(() => null), d.containers().catch(() => null)]);
    return { available: Boolean(volumes || containers), volumes: volumes || [], containers: containers || [] };
  }));

  // ─── Configuration export / import (no secrets) ────────────────────────────
  app.get('/api/backup/config/export', route(async (req, res) => {
    const rt = req.backup;
    const out = {
      kind: 'dashboard-backup-config', version: 1, exportedAt: new Date().toISOString(), hostname: os.hostname(),
      note: 'Contains no passwords, keys or tokens. Import it on another server, then enter credentials and import each repository with its recovery kit.',
      settings: rt.settings,
      destinations: rt.config.destinations.map(d => ({ ...d, repo: { initialized: d.repo.initialized, repoId: d.repo.repoId } })),
      jobs: rt.config.jobs,
    };
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', `attachment; filename="backup-config-${os.hostname().replace(/[^\w.-]/g, '_')}-${new Date().toISOString().slice(0, 10)}.json"`);
    res.end(JSON.stringify(out, null, 2));
  }));

  app.post('/api/backup/config/import', route(async req => {
    const rt = req.backup;
    const doc = (req.body || {}).config;
    if (!doc || doc.kind !== 'dashboard-backup-config' || doc.version !== 1) throw new OpError('That is not a backup configuration export.');
    const idMap = new Map();
    const dests = [];
    for (const d of (Array.isArray(doc.destinations) ? doc.destinations : []).slice(0, 50)) {
      try {
        const n = model.normalizeDestination({ ...d, name: `${d.name}`.slice(0, 80) }, { settings: rt.settings });
        n.repo = { initialized: false, imported: false, repoId: d.repo && d.repo.repoId || null, needsImport: Boolean(d.repo && d.repo.initialized) };
        idMap.set(d.id, n.id);
        dests.push(n);
      } catch (err) { throw new OpError(`Storage connection "${d && d.name}": ${err.message}`); }
    }
    const jobs = [];
    const allDests = [...rt.config.destinations, ...dests];
    for (const j of (Array.isArray(doc.jobs) ? doc.jobs : []).slice(0, 100)) {
      const mapped = { ...j, destinationIds: (j.destinationIds || []).map(id => idMap.get(id)).filter(Boolean), paused: true };
      try { const n = model.normalizeJob(mapped, { destinations: allDests, defaultTz: rt.settings.timezone }); n.paused = true; jobs.push(n); }
      catch (err) { throw new OpError(`Job "${j && j.name}": ${err.message}`); }
    }
    await rt.link.updateConfig(cfg => { cfg.destinations.push(...dests); cfg.jobs.push(...jobs); });
    await rt.emit({ type: 'config.imported', severity: 'info', initiatedBy: req.hub.user, message: `Imported ${dests.length} storage connection(s) and ${jobs.length} job(s). Imported jobs are paused until their connections have credentials.` });
    return { destinations: dests.length, jobs: jobs.length };
  }));

  // ─── Backup receivers (this server stores another server's backups) ───────
  app.get('/api/backup/receivers', route(async req => ({
    receivers: (req.backup.config.receivers || []).map(r => ({ ...r, status: receiver.status(r.id) })),
  })));

  app.post('/api/backup/receivers/:id/delete', route(async req => {
    const id = String(req.params.id);
    if (!model.isId(id)) throw new OpError('Receiver not found.', 404);
    const deleteData = (req.body || {}).deleteData === true;
    requireStepUp(req, deleteData ? 'delete the backups this server received' : 'stop receiving backups');
    const rec = await receiver.remove(req.backup, id, { deleteData });
    await req.backup.emit({ type: deleteData ? 'receiver.deleted' : 'receiver.removed', severity: 'warning', initiatedBy: req.hub.user, message: `Backup receiver for ${rec.sourceName || 'another server'} was removed${deleteData ? ' and its stored backups deleted' : ' (stored backups were kept)'}.` });
    return { ok: true };
  }));

  // ─── Internal: hub only ────────────────────────────────────────────────────
  // Create a receiver for another server (the hub has verified that the user
  // owns both servers). Returns the credentials once, for the sender.
  app.post('/api/backup/internal/receivers', route(async req => {
    requireStepUp(req, 'open a backup receiver on this server');
    const out = await receiver.create(req.backup, req.body || {}, log);
    await req.backup.emit({ type: 'receiver.created', severity: 'warning', initiatedBy: req.hub.user, message: `This server now accepts ${out.receiver.appendOnly ? 'append-only ' : ''}backups from ${out.receiver.sourceName || 'another server'} on port ${out.receiver.port} (TLS, password-protected).` });
    return out;
  }));

  app.get('/api/backup/internal/events', route(async req => {
    const after = Math.max(0, parseInt(req.query.after, 10) || 0);
    const r = await req.backup.link.events({ after: req.query.epoch && req.query.epoch !== req.backup.link.eventEpoch ? 0 : after, limit: 500 });
    return r;
  }));

  app.post('/api/backup/internal/destinations/:dest/oauth-token', route(async req => {
    const rt = req.backup;
    const d = destParam(req);
    if (!model.DEST_TYPES[d.type].oauth) throw new OpError('This storage type does not use account sign-in.');
    const b = req.body || {};
    const secrets = model.normalizeSecrets(d.type, { token: JSON.stringify(b.token || {}), clientId: b.clientId, clientSecret: b.clientSecret });
    await rt.link.updateVault(v => { v.destinations[d.id] = { ...(v.destinations[d.id] || {}), ...secrets, oauthConnectedAt: new Date().toISOString() }; });
    const cfgPatch = {};
    if (typeof b.account === 'string') cfgPatch.account = b.account.slice(0, 320);
    if (d.type === 'onedrive') { if (b.driveId) cfgPatch.driveId = String(b.driveId); if (b.driveType) cfgPatch.driveType = String(b.driveType); }
    const next = model.normalizeDestination({ ...d, config: { ...d.config, ...cfgPatch } }, { existing: d, settings: rt.settings });
    await rt.link.updateConfig(cfg => { const i = cfg.destinations.findIndex(x => x.id === d.id); cfg.destinations[i] = next; });
    await rt.emit({ type: 'destination.connected', severity: 'info', destinationId: d.id, initiatedBy: req.hub.user, message: `${model.DEST_TYPES[d.type].label} account${cfgPatch.account ? ` ${cfgPatch.account}` : ''} connected to "${d.name}".` });
    return { ok: true };
  }));

  // Cross-server restore, step 1 (source server): hand the hub what the other
  // server needs to read ONE repository. Only for storage reachable from
  // anywhere (not local directories of this server).
  app.post('/api/backup/internal/restore-access', route(async req => {
    const rt = req.backup;
    requireStepUp(req, 'restore these backups on another server');
    const b = req.body || {};
    if (!model.isId(String(b.destinationId || ''))) throw new OpError('Storage connection not found.', 404);
    const d = rt.destination(b.destinationId);
    if (model.DEST_TYPES[d.type].engine === 'local') throw new OpError('Backups in a local directory of this server cannot be restored directly on another server. Copy them to cloud or remote storage first.', 409);
    if (!SNAP_RE.test(String(b.snapshotId || ''))) throw new OpError('Restore point not found.', 404);
    const snap = await rt.findSnapshot(d.id, b.snapshotId);
    const secrets = await rt.link.destinationSecrets(d.id);
    await rt.emit({ type: 'restore.cross_server_access', severity: 'warning', destinationId: d.id, initiatedBy: req.hub.user, message: `Access to restore point ${snap.shortId} on "${d.name}" was handed to another of your servers for a restore.` });
    const { createdAt, ...creds } = secrets;
    void createdAt;
    return { destination: { type: d.type, name: d.name, config: d.config, remotePath: d.remotePath, options: d.options, repo: d.repo }, secrets: creds, snapshotId: snap.id, sourceHostname: os.hostname() };
  }));

  function foreignAccessFor(rt, body) {
    const a = body.access || {};
    if (!a.destination || !a.secrets) throw new OpError('Missing repository access.', 400);
    const dest = model.normalizeDestination({ ...a.destination, name: `${a.destination.name || 'Remote'} (from ${body.sourceName || 'another server'})` }, { settings: { security: { allowUnencryptedFtp: true } } });
    dest.id = `foreign-${crypto.randomBytes(4).toString('hex')}`;
    dest.repo = { initialized: true, imported: true };
    const secrets = { ...a.secrets };
    const engine = new Engine({ link: rt.link, settings: rt.settings });
    return { dest, sourceName: String(body.sourceName || '').slice(0, 100), withRepo: fn => engine.withRepo(dest, fn, { secrets }) };
  }

  app.post('/api/backup/internal/foreign-restore/preview', route(async req => {
    const rt = req.backup;
    const body = req.body || {};
    const access = foreignAccessFor(rt, body);
    const r = model.normalizeRestore({ ...body.request, destinationId: 'dst-foreign0', target: { ...(body.request || {}).target, type: (body.request || {}).target && (body.request || {}).target.type === 'original' ? 'original' : 'alternate' } });
    return { ...(await rt.previewRestore(r, { foreignAccess: access })), requiresConfirmation: true };
  }));

  app.post('/api/backup/internal/foreign-restore', route(async req => {
    const rt = req.backup;
    requireStepUp(req, 'restore backups from another server onto this one');
    const body = req.body || {};
    const access = foreignAccessFor(rt, body);
    const r = model.normalizeRestore({ ...body.request, destinationId: 'dst-foreign0', target: { ...(body.request || {}).target, type: (body.request || {}).target && (body.request || {}).target.type === 'original' ? 'original' : 'alternate' } });
    r.preRestoreBackup = false;
    return rt.startRestore(r, { initiatedBy: req.hub.user, foreignAccess: access });
  }));

  return { store, runtimeFor, scheduler };
}

// A finished operation without its log, for lists (the log can be long).
function withoutLog(op) {
  if (!op || !op.log) return op;
  const { log, ...rest } = op;
  return { ...rest, logEntries: log.length };
}

function dailyRunSeries(history, days) {
  const out = [];
  const today = new Date(); today.setUTCHours(0, 0, 0, 0);
  for (let i = days - 1; i >= 0; i--) {
    const day = new Date(today.getTime() - i * 86400_000).toISOString().slice(0, 10);
    out.push({ day, succeeded: 0, failed: 0, partial: 0 });
  }
  const idx = new Map(out.map((d, i) => [d.day, i]));
  for (const h of history) {
    if (h.type !== 'backup') continue;
    const day = String(h.finishedAt || h.startedAt || '').slice(0, 10);
    if (!idx.has(day)) continue;
    const row = out[idx.get(day)];
    if (h.status === 'succeeded') row.succeeded++; else if (h.status === 'partial') row.partial++; else if (['failed', 'interrupted', 'timed_out'].includes(h.status)) row.failed++;
  }
  return out;
}

function recoveryInstructions(d, location, usesRclone) {
  const lines = [
    'These steps restore your backups on any Linux machine WITHOUT the dashboard or the original server.',
    '1. Install restic (https://restic.net, version 0.17 or newer)' + (usesRclone ? ' and rclone (https://rclone.org, 1.60 or newer).' : '.'),
  ];
  if (usesRclone) {
    lines.push('2. Save the "rcloneConfig" text from this kit to a file, e.g. ~/recovery-rclone.conf, fill in any "<fill in …>" values (run: rclone config --config ~/recovery-rclone.conf), then: export RCLONE_CONFIG=~/recovery-rclone.conf');
  } else if (d.type === 'local' || d.type === 'external') {
    lines.push(`2. Make the backup directory available (mount the drive or copy the folder). It was at: ${location}`);
  } else {
    lines.push('2. Make sure the REST server is reachable; set RESTIC_REST_USERNAME / RESTIC_REST_PASSWORD if it requires a login.');
  }
  lines.push(
    `3. export RESTIC_REPOSITORY='${location}'`,
    '4. Put the repositoryPassword from this kit in a file readable only by you (e.g. chmod 600 ~/repo-password) and: export RESTIC_PASSWORD_FILE=~/repo-password',
    '5. List restore points:   restic snapshots',
    '   Restore points of a specific job have the tag job:<id> (see "jobs" below): restic snapshots --tag job:<id>',
    '6. Restore everything from a restore point into a new folder:   restic restore <snapshot-id> --target /srv/restore',
    '   Restore one folder:   restic restore <snapshot-id> --target /srv/restore --include /path/in/backup',
    '7. Database dumps are stored as files (<container>.sql / .archive.gz / .rdb) under the path shown by: restic ls <snapshot-id> | grep databases',
    '8. To manage these backups from a new dashboard installation: install the agent, add a storage connection with the same location and choose "Import existing repository" with this password.',
  );
  return lines;
}

module.exports = { register, recoveryInstructions, dailyRunSeries };
