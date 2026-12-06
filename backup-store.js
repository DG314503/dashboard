'use strict';
// Persistent, per-link backup state on the managed server.
//
// Layout (all directories 0700, files 0600, owned by root):
//
//   $AGENT_DATA_DIR/backup/
//     master.key                 32 random bytes; protects every vault
//     links/<serverId>/
//       config.json              storage connections, jobs, settings (no secrets)
//       vault.json               AES-256-GCM encrypted secrets (credentials,
//                                OAuth tokens, repository passwords)
//       state.json               scheduler state, last/next runs, retries
//       snapshot-meta.json       verification results per restore point
//       history.jsonl            finished operations
//       events.jsonl             notifications for the hub (cursor = seq)
//       cache/ staging/ tmp/     restic cache, DB dumps / restore merges, rclone configs
//
// Isolation: one agent can be linked to several dashboard accounts; each link
// is a different server id with its own directory. The link id comes from the
// tunnel process (never from the request), and the vault key is derived per
// link with the link id as associated data, so one link's vault cannot be
// decrypted as another's even if the files were swapped.
//
// The repository passwords live only here and in the user's exported
// recovery kit — never inside the backup storage next to the data.

const fsSync = require('fs');
const fs = fsSync.promises;
const path = require('path');
const crypto = require('crypto');
const { defaultSettings } = require('./backup-model');

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HISTORY_MAX_BYTES = 4 * 1024 * 1024;
const EVENTS_MAX_BYTES = 2 * 1024 * 1024;

class StoreError extends Error {
  constructor(message, status = 500) { super(message); this.status = status; this.expose = true; }
}

async function writeFileDurable(file, data) {
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  const fh = await fs.open(tmp, 'w', 0o600);
  try {
    await fh.writeFile(data);
    await fh.sync();
  } finally { await fh.close(); }
  await fs.rename(tmp, file);
}

async function readJson(file, dflt) {
  try { return JSON.parse(await fs.readFile(file, 'utf-8')); }
  catch (err) { if (err.code === 'ENOENT') return dflt; throw new StoreError(`Backup state file ${path.basename(file)} is unreadable (${err.code || 'invalid JSON'}).`); }
}

function ensureDirSync(dir) {
  fsSync.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try { fsSync.chmodSync(dir, 0o700); } catch {}
}

// Serialise async work per key (config writes, vault writes).
class Mutex {
  constructor() { this.tail = Promise.resolve(); }
  run(fn) {
    const next = this.tail.then(fn, fn);
    this.tail = next.catch(() => {});
    return next;
  }
}

class LinkStore {
  constructor(root, linkId, keyProvider) {
    this.linkId = linkId;
    this.dir = path.join(root, 'links', linkId);
    this.keyProvider = keyProvider;
    this.mutex = new Mutex();
    this.loaded = false;
    this.config = null;
    this.state = null;
    this.snapshotMeta = null;
    this.eventSeq = 0;
    this.eventEpoch = null;
  }

  p(name) { return path.join(this.dir, name); }
  get cacheDir() { return this.p('cache'); }
  get stagingDir() { return this.p('staging'); }
  get tmpDir() { return this.p('tmp'); }

  async load() {
    if (this.loaded) return this;
    ensureDirSync(this.dir);
    for (const d of ['cache', 'staging', 'tmp']) ensureDirSync(this.p(d));
    const cfg = await readJson(this.p('config.json'), null);
    this.config = cfg || { version: 1, destinations: [], jobs: [], settings: defaultSettings(), createdAt: new Date().toISOString(), recoveryKitExportedAt: {} };
    this.config.settings = { ...defaultSettings(), ...this.config.settings };
    this.config.recoveryKitExportedAt = this.config.recoveryKitExportedAt || {};
    this.state = await readJson(this.p('state.json'), { jobs: {}, running: {}, verification: {}, destinations: {} });
    for (const k of ['jobs', 'running', 'verification', 'destinations']) this.state[k] = this.state[k] || {};
    this.snapshotMeta = await readJson(this.p('snapshot-meta.json'), {});
    const meta = await readJson(this.p('events-meta.json'), null);
    if (meta && meta.epoch) { this.eventEpoch = meta.epoch; this.eventSeq = meta.seq || 0; }
    else {
      this.eventEpoch = crypto.randomUUID();
      await writeFileDurable(this.p('events-meta.json'), JSON.stringify({ epoch: this.eventEpoch, seq: 0 }));
    }
    if (!cfg) await this.saveConfig();
    this.loaded = true;
    return this;
  }

  saveConfig() { return writeFileDurable(this.p('config.json'), JSON.stringify(this.config, null, 2)); }
  saveState() { return writeFileDurable(this.p('state.json'), JSON.stringify(this.state, null, 2)); }
  saveSnapshotMeta() { return writeFileDurable(this.p('snapshot-meta.json'), JSON.stringify(this.snapshotMeta)); }

  // Mutate config under the lock; fn may throw to abort without writing.
  updateConfig(fn) {
    return this.mutex.run(async () => {
      await this.load();
      const draft = JSON.parse(JSON.stringify(this.config));
      const result = await fn(draft);
      this.config = draft;
      await this.saveConfig();
      return result;
    });
  }

  updateState(fn) {
    return this.mutex.run(async () => {
      await this.load();
      const result = await fn(this.state);
      await this.saveState();
      return result;
    });
  }

  // ─── Vault ────────────────────────────────────────────────────────────────
  vaultKey() {
    const master = this.keyProvider();
    return Buffer.from(crypto.hkdfSync('sha256', master, Buffer.from(this.linkId), Buffer.from('dashboard-backup-vault-v1'), 32));
  }

  async readVault() {
    let raw;
    try { raw = JSON.parse(await fs.readFile(this.p('vault.json'), 'utf-8')); }
    catch (err) { if (err.code === 'ENOENT') return { destinations: {}, receivers: {} }; throw new StoreError('The credential vault is unreadable.'); }
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', this.vaultKey(), Buffer.from(raw.iv, 'base64'));
      decipher.setAAD(Buffer.from(`vault:${this.linkId}`));
      decipher.setAuthTag(Buffer.from(raw.tag, 'base64'));
      const plain = Buffer.concat([decipher.update(Buffer.from(raw.data, 'base64')), decipher.final()]);
      const v = JSON.parse(plain.toString('utf-8'));
      v.destinations = v.destinations || {};
      v.receivers = v.receivers || {};
      return v;
    } catch {
      throw new StoreError('The credential vault cannot be decrypted (the vault key does not match). Restore access with your recovery kit.', 500);
    }
  }

  async writeVault(v) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.vaultKey(), iv);
    cipher.setAAD(Buffer.from(`vault:${this.linkId}`));
    const data = Buffer.concat([cipher.update(Buffer.from(JSON.stringify(v), 'utf-8')), cipher.final()]);
    await writeFileDurable(this.p('vault.json'), JSON.stringify({ v: 1, alg: 'aes-256-gcm', iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), data: data.toString('base64') }));
  }

  updateVault(fn) {
    return this.mutex.run(async () => {
      const v = await this.readVault();
      const result = await fn(v);
      await this.writeVault(v);
      return result;
    });
  }

  async destinationSecrets(destId) {
    const v = await this.readVault();
    return v.destinations[destId] || {};
  }

  // ─── History & events ─────────────────────────────────────────────────────
  async appendLine(file, obj, maxBytes) {
    const line = JSON.stringify(obj) + '\n';
    const f = this.p(file);
    await fs.appendFile(f, line, { mode: 0o600 });
    const st = await fs.stat(f).catch(() => null);
    if (st && st.size > maxBytes) {
      // Keep the newest half.
      const lines = (await fs.readFile(f, 'utf-8')).split('\n').filter(Boolean);
      await writeFileDurable(f, lines.slice(Math.floor(lines.length / 2)).join('\n') + '\n');
    }
  }

  async readLines(file) {
    try { return (await fs.readFile(this.p(file), 'utf-8')).split('\n').filter(Boolean).map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean); }
    catch (err) { if (err.code === 'ENOENT') return []; throw err; }
  }

  appendHistory(record) {
    return this.mutex.run(() => this.appendLine('history.jsonl', record, HISTORY_MAX_BYTES));
  }

  async history({ limit = 100, jobId = null, type = null } = {}) {
    let rows = await this.readLines('history.jsonl');
    if (jobId) rows = rows.filter(r => r.jobId === jobId);
    if (type) rows = rows.filter(r => r.type === type);
    return rows.reverse().slice(0, limit);
  }

  emit(event) {
    return this.mutex.run(async () => {
      await this.load();
      const e = {
        seq: ++this.eventSeq, id: crypto.randomUUID(), at: new Date().toISOString(),
        type: event.type, severity: event.severity || 'info', message: String(event.message || '').slice(0, 500),
        jobId: event.jobId || null, jobName: event.jobName || null, destinationId: event.destinationId || null,
        operationId: event.operationId || null, initiatedBy: event.initiatedBy || null, detail: event.detail || null,
      };
      await this.appendLine('events.jsonl', e, EVENTS_MAX_BYTES);
      await writeFileDurable(this.p('events-meta.json'), JSON.stringify({ epoch: this.eventEpoch, seq: this.eventSeq }));
      return e;
    });
  }

  async events({ after = 0, limit = 200 } = {}) {
    await this.load();
    const rows = (await this.readLines('events.jsonl')).filter(e => e.seq > after);
    return { epoch: this.eventEpoch, latestSeq: this.eventSeq, events: rows.slice(0, limit) };
  }
}

class BackupStore {
  constructor(dataDir) {
    this.root = path.join(dataDir, 'backup');
    this.keyFile = process.env.AGENT_BACKUP_KEY_FILE || path.join(this.root, 'master.key');
    this.links = new Map();
    this._key = null;
  }

  init() {
    ensureDirSync(this.root);
    ensureDirSync(path.join(this.root, 'links'));
    return this;
  }

  masterKey() {
    if (this._key) return this._key;
    try {
      const k = fsSync.readFileSync(this.keyFile);
      if (k.length !== 32) throw new StoreError('The backup vault key file is corrupt.');
      this._key = k;
      return k;
    } catch (err) {
      if (err.code !== 'ENOENT') throw err instanceof StoreError ? err : new StoreError('The backup vault key cannot be read.');
    }
    // Never mint a new key while vaults encrypted with a lost one still exist:
    // that would silently orphan every stored credential and repository key.
    const existingVault = this.linkIds().some(id => fsSync.existsSync(path.join(this.root, 'links', id, 'vault.json')));
    if (existingVault) {
      throw new StoreError('The backup vault key is missing, so stored credentials cannot be decrypted. Re-add your storage connections and import the repositories with your recovery kit.');
    }
    const k = crypto.randomBytes(32);
    ensureDirSync(path.dirname(this.keyFile));
    const fd = fsSync.openSync(this.keyFile, 'wx', 0o600);
    try { fsSync.writeSync(fd, k); fsSync.fsyncSync(fd); } finally { fsSync.closeSync(fd); }
    this._key = k;
    return k;
  }

  linkIds() {
    try { return fsSync.readdirSync(path.join(this.root, 'links')).filter(n => UUID_RE.test(n)); } catch { return []; }
  }

  forLink(linkId) {
    if (!UUID_RE.test(String(linkId || ''))) throw new StoreError('This request did not come through an authenticated dashboard link.', 403);
    const id = String(linkId).toLowerCase();
    let s = this.links.get(id);
    if (!s) { s = new LinkStore(this.root, id, () => this.masterKey()); this.links.set(id, s); }
    return s;
  }
}

module.exports = { BackupStore, LinkStore, StoreError, writeFileDurable, ensureDirSync, Mutex };
