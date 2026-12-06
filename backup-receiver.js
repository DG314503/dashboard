'use strict';
// Backup receivers: let one of the user's servers store backups sent directly
// by another of their servers (no data passes through the dashboard host).
//
// A receiver is a restic REST endpoint served by `rclone serve restic` on the
// RECEIVING server:
//   • TLS with a certificate generated for the address the sender uses
//     (the sender pins exactly that certificate);
//   • a random 256-bit password for a single receiver-specific user;
//   • append-only by default: a compromised sender cannot delete or
//     overwrite what it already stored (ransomware resistance);
//   • its own storage directory (0700) and its own process, restarted with
//     backoff if it stops, and started again after an agent restart.
// Creating one opens a TCP port on this server; the dashboard requires the
// user to re-authenticate first and explains the firewall implications.

const fsSync = require('fs');
const fs = fsSync.promises;
const net = require('net');
const path = require('path');
const crypto = require('crypto');
const { spawn, spawnSync } = require('child_process');
const model = require('./backup-model');
const { detectTools, minimalEnv } = require('./backup-engine');

class ReceiverError extends Error { constructor(m, status = 400) { super(m); this.status = status; this.expose = true; } }

const procs = new Map(); // receiverId -> { child, stopping, restarts }

function portFree(port, host) {
  return new Promise(resolve => {
    const s = net.createServer();
    s.once('error', () => resolve(false));
    s.listen(port, host === '0.0.0.0' ? undefined : host, () => s.close(() => resolve(true)));
  });
}

function makeCertificate(dir, publicHost) {
  const isIp = net.isIP(publicHost) !== 0;
  const san = isIp ? `IP:${publicHost}` : `DNS:${publicHost}`;
  const r = spawnSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '3650',
    '-subj', '/CN=dashboard-backup-receiver', '-addext', `subjectAltName=${san}`,
    '-keyout', path.join(dir, 'key.pem'), '-out', path.join(dir, 'cert.pem')], { encoding: 'utf-8', timeout: 30_000, windowsHide: true });
  if (r.status !== 0) throw new ReceiverError('Could not create a TLS certificate (is openssl installed on the receiving server?).', 503);
  try { fsSync.chmodSync(path.join(dir, 'key.pem'), 0o600); } catch {}
  return fsSync.readFileSync(path.join(dir, 'cert.pem'), 'utf-8').trim();
}

function receiverDir(link, id) { return path.join(link.dir, 'receivers', id); }

function start(link, rec, secrets, log) {
  const tools = detectTools();
  if (!tools.rclone.available) { log(`receiver ${rec.id}: rclone missing`); return; }
  const existing = procs.get(rec.id);
  if (existing && existing.child && existing.child.exitCode == null) return;
  const dir = receiverDir(link, rec.id);
  const args = ['serve', 'restic', rec.storagePath, '--addr', `${rec.listenAddress}:${rec.port}`,
    '--cert', path.join(dir, 'tls', 'cert.pem'), '--key', path.join(dir, 'tls', 'key.pem'),
    '--user', rec.user, '--config', path.join(dir, 'empty.conf'), '--cache-dir', path.join(dir, 'cache')];
  if (rec.appendOnly) args.push('--append-only');
  // The password is passed through the environment, never the command line.
  const env = minimalEnv({ RCLONE_PASS: secrets.password });
  const state = existing || { restarts: 0 };
  state.stopping = false;
  state.child = spawn(tools.rclone.path, args, { env, stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true });
  state.child.stderr.on('data', () => {});
  state.startedAt = Date.now();
  state.child.on('exit', code => {
    if (state.stopping) return;
    state.restarts++;
    const delay = Math.min(60_000, 2000 * 2 ** Math.min(5, state.restarts));
    log(`receiver ${rec.id} exited (${code}); restarting in ${Math.round(delay / 1000)}s`);
    setTimeout(() => { if (!state.stopping) start(link, rec, secrets, log); }, delay).unref?.();
  });
  procs.set(rec.id, state);
}

function stop(id) {
  const s = procs.get(id);
  if (!s) return;
  s.stopping = true;
  try { s.child.kill(); } catch {}
  procs.delete(id);
}

function status(id) {
  const s = procs.get(id);
  return s && s.child && s.child.exitCode == null ? { running: true, since: new Date(s.startedAt).toISOString(), restarts: s.restarts } : { running: false };
}

async function create(rt, body, log) {
  const tools = detectTools();
  if (!tools.rclone.available) throw new ReceiverError('rclone is not installed on this server, so it cannot receive backups.', 503);
  const cfg = rt.config;
  cfg.receivers = cfg.receivers || [];
  if (cfg.receivers.length >= 20) throw new ReceiverError('Too many backup receivers on this server.');
  const id = model.newId('rcv');
  const publicHost = String(body.publicHost || '').trim();
  if (!/^[A-Za-z0-9.:-]{1,253}$/.test(publicHost)) throw new ReceiverError('Enter the address (IP or host name) the sending server uses to reach this server.');
  const port = parseInt(body.port, 10);
  if (!(port >= 1024 && port <= 65535)) throw new ReceiverError('Choose a port between 1024 and 65535.');
  const listenAddress = body.listenAddress ? String(body.listenAddress) : '0.0.0.0';
  if (net.isIP(listenAddress) === 0) throw new ReceiverError('Listen address must be an IP address (0.0.0.0 = all interfaces).');
  if (!(await portFree(port, listenAddress))) throw new ReceiverError(`Port ${port} is already in use on this server.`, 409);
  const storagePath = body.storagePath ? model.absPath(body.storagePath, { label: 'Storage folder', allowRoot: false }) : path.join(receiverDir(rt.link, id), 'repo');
  const dir = receiverDir(rt.link, id);
  await fs.mkdir(path.join(dir, 'tls'), { recursive: true, mode: 0o700 });
  await fs.mkdir(storagePath, { recursive: true, mode: 0o700 });
  await fs.writeFile(path.join(dir, 'empty.conf'), '', { mode: 0o600 });
  const cacert = makeCertificate(path.join(dir, 'tls'), publicHost);
  const password = crypto.randomBytes(32).toString('base64url');
  const rec = {
    id, sourceServerId: String(body.sourceServerId || '').slice(0, 36), sourceName: String(body.sourceName || '').slice(0, 100),
    publicHost, port, listenAddress, storagePath, appendOnly: body.appendOnly !== false, user: `src-${id.slice(4)}`,
    createdAt: new Date().toISOString(),
  };
  await rt.link.updateVault(v => { v.receivers[id] = { password }; });
  await rt.link.updateConfig(c => { c.receivers = c.receivers || []; c.receivers.push(rec); });
  start(rt.link, rec, { password }, log);
  await new Promise(r => setTimeout(r, 800));
  if (!status(id).running) throw new ReceiverError('The backup receiver did not start.', 502);
  const host = net.isIP(publicHost) === 6 ? `[${publicHost}]` : publicHost;
  return { receiver: rec, url: `https://${host}:${port}/`, user: rec.user, password, cacert };
}

async function remove(rt, id, { deleteData = false } = {}) {
  const cfg = rt.config;
  const rec = (cfg.receivers || []).find(r => r.id === id);
  if (!rec) throw new ReceiverError('Receiver not found.', 404);
  stop(id);
  await rt.link.updateConfig(c => { c.receivers = (c.receivers || []).filter(r => r.id !== id); });
  await rt.link.updateVault(v => { delete v.receivers[id]; });
  const dir = receiverDir(rt.link, id);
  if (deleteData) await fs.rm(rec.storagePath, { recursive: true, force: true });
  await fs.rm(path.join(dir, 'tls'), { recursive: true, force: true }).catch(() => {});
  if (deleteData) await fs.rm(dir, { recursive: true, force: true }).catch(() => {});
  return rec;
}

async function startAll(store, runtimeFor, log) {
  for (const linkId of store.linkIds()) {
    try {
      const rt = runtimeFor(linkId);
      await rt.load();
      const recs = rt.config.receivers || [];
      if (!recs.length) continue;
      const vault = await rt.link.readVault();
      for (const r of recs) if (vault.receivers[r.id]) start(rt.link, r, vault.receivers[r.id], log);
    } catch (err) { log(`receivers for ${linkId.slice(0, 8)}: ${err.message}`); }
  }
}

function stopAll() { for (const id of [...procs.keys()]) stop(id); }

// After a crash of the agent's API process, receivers it started may still be
// running and holding their ports. Stop exactly those (identified by our own
// receiver directory in their command line) before starting fresh ones.
function killOrphans(backupRoot) {
  if (process.platform !== 'linux') return;
  let pids = [];
  try { pids = fsSync.readdirSync('/proc').filter(n => /^\d+$/.test(n)); } catch { return; }
  const marker = path.join(backupRoot, 'links');
  for (const pid of pids) {
    try {
      const cmd = fsSync.readFileSync(`/proc/${pid}/cmdline`, 'utf-8').split('\0');
      if (cmd.includes('serve') && cmd.includes('restic') && cmd.some(a => a.startsWith(marker) && a.includes(`${path.sep}receivers${path.sep}`))) {
        process.kill(Number(pid), 'SIGTERM');
      }
    } catch {}
  }
}

module.exports = { create, remove, startAll, stopAll, status, killOrphans, ReceiverError };
