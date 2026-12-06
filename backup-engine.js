'use strict';
// Backup engine adapter: restic (encryption, deduplication, compression,
// snapshots, verification, retention) and rclone (cloud and remote storage).
//
// Nothing here goes through a shell. Every program is spawned with an
// argument array; values that come from the dashboard were validated by
// backup-model.js and are additionally passed as separate arguments or files,
// so no request value can be interpreted as a command or an option.
//
// Secrets never appear in process arguments:
//   • the repository password is passed in the environment (RESTIC_PASSWORD),
//     readable only by root through /proc/<pid>/environ;
//   • storage credentials go into a per-operation rclone config file (0600,
//     inside the link's private tmp directory) that is deleted afterwards;
//   • rclone "obscured" values are produced by `rclone obscure -` via stdin.
// All engine output is passed through redact() before it is logged, stored or
// returned.

const fsSync = require('fs');
const fs = fsSync.promises;
const path = require('path');
const crypto = require('crypto');
const { spawn, spawnSync } = require('child_process');
const { DEST_TYPES } = require('./backup-model');

const IS_WIN = process.platform === 'win32';
const MIN_RESTIC = [0, 17, 0];
const MIN_RCLONE = [1, 60, 0];
const TOOLS_DIR = process.env.AGENT_BACKUP_TOOLS_DIR || '/opt/dashboard-agent-tools/bin';

class EngineError extends Error {
  constructor(message, { status = 502, kind = 'unknown', code = null, retryable = false } = {}) {
    super(message); this.status = status; this.expose = true; this.kind = kind; this.exitCode = code; this.retryable = retryable;
  }
}

// ─── Binaries ────────────────────────────────────────────────────────────────
function which(name) {
  const exts = IS_WIN ? ['.exe', '.cmd', ''] : [''];
  for (const dir of String(process.env.PATH || '').split(path.delimiter)) {
    if (!dir) continue;
    for (const ext of exts) {
      const p = path.join(dir, name + ext);
      try { if (fsSync.statSync(p).isFile()) return p; } catch {}
    }
  }
  return null;
}

function parseVersion(text, re) {
  const m = re.exec(String(text || ''));
  return m ? [+m[1], +m[2], +m[3]] : null;
}
const versionAtLeast = (v, min) => Boolean(v) && (v[0] - min[0] || v[1] - min[1] || v[2] - min[2]) >= 0;

let toolCache = null;
function detectTools({ refresh = false } = {}) {
  if (toolCache && !refresh) return toolCache;
  const find = (envName, name) => {
    const fromEnv = process.env[envName];
    if (fromEnv) return fsSync.existsSync(fromEnv) ? fromEnv : null;
    const bundled = path.join(TOOLS_DIR, IS_WIN ? `${name}.exe` : name);
    if (fsSync.existsSync(bundled)) return bundled;
    return which(name);
  };
  const probe = (bin, args, re, min) => {
    if (!bin) return { available: false, path: null, version: null, supported: false };
    const r = spawnSync(bin, args, { encoding: 'utf-8', timeout: 10_000, windowsHide: true });
    const v = parseVersion(r.stdout, re);
    return { available: Boolean(v), path: bin, version: v ? v.join('.') : null, supported: versionAtLeast(v, min) };
  };
  const restic = probe(find('AGENT_RESTIC_BIN', 'restic'), ['version'], /restic (\d+)\.(\d+)\.(\d+)/, MIN_RESTIC);
  const rclone = probe(find('AGENT_RCLONE_BIN', 'rclone'), ['version'], /rclone v(\d+)\.(\d+)\.(\d+)/, MIN_RCLONE);
  const has = n => !IS_WIN && Boolean(which(n));
  toolCache = {
    restic: { ...restic, minimum: MIN_RESTIC.join('.') },
    rclone: { ...rclone, minimum: MIN_RCLONE.join('.') },
    systemdRun: has('systemd-run') && Boolean(process.env.INVOCATION_ID) && process.getuid?.() === 0 && process.env.AGENT_BACKUP_SYSTEMD_RUN !== 'false',
    nice: has('nice'), ionice: has('ionice'), openssl: Boolean(which('openssl')),
    platform: process.platform,
  };
  return toolCache;
}

function requireTools(needRclone) {
  const t = detectTools();
  if (!t.restic.available) throw new EngineError('The backup engine (restic) is not installed on this server. Re-run the agent installer to install it.', { status: 503, kind: 'engine_missing' });
  if (!t.restic.supported) throw new EngineError(`restic ${t.restic.version} is too old; version ${t.restic.minimum} or newer is required. Re-run the agent installer.`, { status: 503, kind: 'engine_missing' });
  if (needRclone && !t.rclone.available) throw new EngineError('rclone is not installed on this server, so cloud and remote storage cannot be used. Re-run the agent installer.', { status: 503, kind: 'engine_missing' });
  if (needRclone && !t.rclone.supported) throw new EngineError(`rclone ${t.rclone.version} is too old; ${t.rclone.minimum} or newer is required.`, { status: 503, kind: 'engine_missing' });
  return t;
}

// ─── Redaction ───────────────────────────────────────────────────────────────
function redactor(secrets = []) {
  const values = secrets.filter(s => typeof s === 'string' && s.length >= 4).sort((a, b) => b.length - a.length);
  return text => {
    let s = String(text ?? '');
    for (const v of values) s = s.split(v).join('[redacted]');
    return s
      .replace(/(\/\/)[^/@\s:]+:[^/@\s]+@/g, '$1[redacted]@')
      .replace(/("?(access_token|refresh_token|client_secret|password|pass|secret_access_key|key|token|bearer_token)"?\s*[:=]\s*)("[^"]*"|[^\s,}]+)/gi, '$1[redacted]')
      .replace(/(Authorization:\s*)(Bearer|Basic)\s+\S+/gi, '$1[redacted]')
      .replace(/(X-Amz-Signature=|Signature=|sig=)[A-Za-z0-9%/+=]+/g, '$1[redacted]');
  };
}

// ─── Error classification ────────────────────────────────────────────────────
function classify(code, text) {
  const t = String(text || '');
  if (code === 12 || /wrong password or no key found/i.test(t)) return { kind: 'repo_password', retryable: false, message: 'The repository password (encryption key) is wrong for this repository.' };
  if (code === 10 || /repository does not exist|Is there a repository at the following location/i.test(t)) return { kind: 'repo_missing', retryable: false, message: 'No backup repository exists at this location yet.' };
  if (code === 11 || /unable to create lock|repository is already locked/i.test(t)) return { kind: 'locked', retryable: true, message: 'The repository is locked by another operation.' };
  if (code === 130 || /signal interrupt|context canceled/i.test(t)) return { kind: 'cancelled', retryable: false, message: 'The operation was cancelled.' };
  if (/no space left on device|ENOSPC|disk quota exceeded/i.test(t)) return { kind: 'disk_full', retryable: false, message: 'There is not enough disk space on this server.' };
  if (/insufficient storage|quota ?exceeded|storage quota|\b507\b|InsufficientStorage|over quota|storage is full/i.test(t)) return { kind: 'storage_full', retryable: false, message: 'The storage provider reports that the account is full.' };
  if (/invalid_grant|token.*(expired|revoked)|couldn't fetch token|refresh token|unauthorized_client|AADSTS\d+/i.test(t)) return { kind: 'auth_expired', retryable: false, message: 'The cloud authorisation has expired or was revoked. Reconnect the account.' };
  if (/\b(401|403)\b|AccessDenied|SignatureDoesNotMatch|InvalidAccessKeyId|authentication failed|permission denied|Login incorrect|530 |unable to authenticate|bad credentials/i.test(t)) return { kind: 'auth', retryable: false, message: 'The storage provider rejected the credentials or the account lacks permission.' };
  if (/\b429\b|rate ?limit|too many requests|TooManyRequests|SlowDown|userRateLimitExceeded/i.test(t)) return { kind: 'rate_limited', retryable: true, message: 'The storage provider is rate-limiting requests.' };
  if (/host key mismatch|knownhosts: key mismatch|ssh: handshake failed: knownhosts/i.test(t)) return { kind: 'host_key', retryable: false, message: 'The SFTP server\'s host key does not match the pinned key (possible interception).' };
  if (/x509|certificate|tls: /i.test(t)) return { kind: 'tls', retryable: false, message: 'The TLS certificate of the storage endpoint could not be verified.' };
  if (/connection refused|no such host|i\/o timeout|timeout|deadline exceeded|connection reset|network is unreachable|EOF|temporary failure|broken pipe|TLS handshake timeout|dial tcp/i.test(t)) return { kind: 'network', retryable: true, message: 'The storage endpoint could not be reached.' };
  if (/Fatal: unable to open config file|directory not found|object not found|NoSuchBucket/i.test(t)) return { kind: 'not_found', retryable: false, message: 'The storage location does not exist.' };
  return { kind: 'unknown', retryable: true, message: 'The backup engine reported an error.' };
}

// ─── Process runner ──────────────────────────────────────────────────────────
// Runs a command with resource limits. Returns { code, signal, stdout?, stderrTail }.
//  onLine(obj|string) — called for each stdout line (parsed JSON when possible)
//  stdoutStream       — pipe raw stdout here instead of parsing lines
//  signal             — AbortSignal; aborting interrupts the process gracefully
function runProcess(bin, args, { env = {}, limits = {}, onLine = null, stdoutStream = null, stdin = null, signal = null,
  timeoutMs = 0, redact = s => s, collectStdout = false, maxStdout = 64 * 1024 * 1024, onSpawn = null } = {}) {
  const tools = detectTools();
  let cmd = bin, argv = [...args];
  const extraEnv = {};
  if (!IS_WIN) {
    const prefix = [];
    if (tools.systemdRun && (limits.cpuPercent || limits.memoryMB)) {
      prefix.push('systemd-run', '--scope', '--quiet', '--collect');
      if (limits.cpuPercent) prefix.push('-p', `CPUQuota=${limits.cpuPercent}%`);
      if (limits.memoryMB) prefix.push('-p', `MemoryMax=${limits.memoryMB}M`);
      prefix.push('--');
    }
    if (tools.nice && limits.nice) prefix.push('nice', '-n', String(limits.nice));
    if (tools.ionice && limits.ioPriority && limits.ioPriority !== 'normal') prefix.push('ionice', '-c', limits.ioPriority === 'idle' ? '3' : '2', ...(limits.ioPriority === 'idle' ? [] : ['-n', '7']));
    if (prefix.length) { argv = [...prefix.slice(1), bin, ...args]; cmd = prefix[0]; }
  }
  // Go runtime limits (restic and rclone are Go programs): an approximation of
  // the CPU limit when systemd is unavailable, and a soft memory ceiling.
  if (limits.cpuPercent && !tools.systemdRun) extraEnv.GOMAXPROCS = String(Math.max(1, Math.floor(limits.cpuPercent / 100)));
  if (limits.memoryMB) extraEnv.GOMEMLIMIT = `${limits.memoryMB}MiB`;

  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawn(cmd, argv, { env: { ...env, ...extraEnv }, stdio: [stdin ? 'pipe' : 'ignore', 'pipe', 'pipe'], windowsHide: true });
    } catch (err) { reject(new EngineError(`Could not start ${path.basename(bin)}: ${err.message}`, { kind: 'engine_missing', status: 503 })); return; }
    if (onSpawn) { try { onSpawn(child); } catch {} }
    let stderr = '';
    let stdoutBuf = '';
    let stdoutAll = [];
    let stdoutSize = 0;
    let killTimer = null, timeoutTimer = null, timedOut = false, aborted = false;

    const interrupt = () => {
      if (child.exitCode != null) return;
      try { child.kill(IS_WIN ? undefined : 'SIGINT'); } catch {}
      killTimer = setTimeout(() => { try { child.kill('SIGKILL'); } catch {} }, 30_000);
      killTimer.unref?.();
    };
    if (signal) {
      if (signal.aborted) { aborted = true; interrupt(); }
      else signal.addEventListener('abort', () => { aborted = true; interrupt(); }, { once: true });
    }
    if (timeoutMs > 0) {
      timeoutTimer = setTimeout(() => { timedOut = true; interrupt(); }, timeoutMs);
      timeoutTimer.unref?.();
    }

    if (stdin != null) {
      child.stdin.on('error', () => {});
      if (typeof stdin === 'string' || Buffer.isBuffer(stdin)) child.stdin.end(stdin);
      else stdin.pipe(child.stdin);
    }
    if (stdoutStream) child.stdout.pipe(stdoutStream);
    else {
      child.stdout.on('data', chunk => {
        if (collectStdout) {
          stdoutSize += chunk.length;
          if (stdoutSize <= maxStdout) stdoutAll.push(chunk);
        }
        if (!onLine) return;
        stdoutBuf += chunk.toString('utf-8');
        let i;
        while ((i = stdoutBuf.indexOf('\n')) >= 0) {
          const line = stdoutBuf.slice(0, i).trim();
          stdoutBuf = stdoutBuf.slice(i + 1);
          if (!line) continue;
          let obj = line;
          if (line[0] === '{' || line[0] === '[') { try { obj = JSON.parse(line); } catch {} }
          try { onLine(obj); } catch {}
        }
      });
    }
    child.stderr.on('data', d => { stderr += d.toString('utf-8'); if (stderr.length > 64 * 1024) stderr = stderr.slice(-32 * 1024); });
    child.on('error', err => reject(new EngineError(`Could not run ${path.basename(bin)}: ${err.code || err.message}`, { kind: 'engine_missing', status: 503 })));
    child.on('close', (code, sig) => {
      clearTimeout(killTimer); clearTimeout(timeoutTimer);
      if (onLine && stdoutBuf.trim()) {
        const line = stdoutBuf.trim();
        let obj = line;
        if (line[0] === '{' || line[0] === '[') { try { obj = JSON.parse(line); } catch {} }
        try { onLine(obj); } catch {}
      }
      resolve({
        code: code == null ? (sig ? 130 : 1) : code, signal: sig, timedOut, aborted,
        stdout: collectStdout ? Buffer.concat(stdoutAll).toString('utf-8') : undefined,
        stdoutTruncated: stdoutSize > maxStdout,
        stderrTail: redact(stderr.slice(-8 * 1024)),
      });
    });
  });
}

// ─── rclone configuration ────────────────────────────────────────────────────
const REMOTE = 'dst';

async function obscure(rcloneBin, value) {
  const r = await runProcess(rcloneBin, ['obscure', '-'], { stdin: value, collectStdout: true, env: minimalEnv(), timeoutMs: 15_000 });
  if (r.code !== 0) throw new EngineError('Could not prepare the storage credentials (rclone obscure failed).', { kind: 'engine' });
  return r.stdout.trim();
}

function minimalEnv(extra = {}) {
  const env = {};
  for (const k of ['PATH', 'SystemRoot', 'windir', 'ComSpec', 'PATHEXT', 'TEMP', 'TMP', 'SYSTEMDRIVE', 'LANG', 'TZ', 'HOME', 'USERPROFILE', 'NODE_OPTIONS', 'TEST_NETWORK_GUARD']) {
    if (process.env[k] !== undefined) env[k] = process.env[k];
  }
  return { ...env, ...extra };
}

function iniValue(v) {
  const s = String(v ?? '');
  if (/[\r\n]/.test(s)) throw new EngineError('A storage setting contains a line break.', { status: 400, kind: 'config' });
  return s;
}

// Returns { lines: [...], remotePath, files: {name: content} } describing the
// rclone remote for a destination.
async function rcloneRemote(dest, secrets, rcloneBin, tmp) {
  const c = dest.config;
  const lines = [];
  const kv = (k, v) => { if (v !== undefined && v !== null && v !== '') lines.push(`${k} = ${iniValue(v)}`); };
  const ob = async v => (v ? obscure(rcloneBin, v) : '');
  let base = '';
  switch (dest.type) {
    case 'nas':
      kv('type', 'smb'); kv('host', c.host); kv('port', c.port); kv('user', c.user); kv('domain', c.domain);
      kv('pass', await ob(secrets.password));
      base = c.share;
      break;
    case 'sftp': {
      kv('type', 'sftp'); kv('host', c.host); kv('port', c.port); kv('user', c.user);
      if (secrets.password) kv('pass', await ob(secrets.password));
      if (secrets.privateKey) {
        kv('key_file', await tmp.write('id_key', secrets.privateKey.replace(/\r\n/g, '\n').trimEnd() + '\n'));
        if (secrets.keyPassphrase) kv('key_file_pass', await ob(secrets.keyPassphrase));
      }
      if (!c.hostKey) throw new EngineError('The SFTP host key has not been confirmed. Run "Test connection" and confirm the server fingerprint.', { status: 400, kind: 'host_key' });
      const hostPart = c.port === 22 ? c.host : `[${c.host}]:${c.port}`;
      kv('known_hosts_file', await tmp.write('known_hosts', `${hostPart} ${c.hostKey}\n`));
      // Negotiate exactly the pinned key type; otherwise the client may pick
      // another algorithm the server also offers and report a false mismatch.
      const keyType = c.hostKey.split(' ')[0];
      kv('host_key_algorithms', keyType === 'ssh-rsa' ? 'rsa-sha2-512 rsa-sha2-256 ssh-rsa' : keyType);
      kv('shell_type', 'unix');
      break;
    }
    case 'ftp':
      kv('type', 'ftp'); kv('host', c.host); kv('port', c.port); kv('user', c.user); kv('pass', await ob(secrets.password));
      if (c.tls === 'implicit') kv('tls', 'true');
      if (c.tls === 'explicit') kv('explicit_tls', 'true');
      break;
    case 'webdav':
      kv('type', 'webdav'); kv('url', c.url); kv('vendor', c.vendor); kv('user', c.user);
      if (secrets.password) kv('pass', await ob(secrets.password));
      if (secrets.bearerToken) kv('bearer_token', secrets.bearerToken);
      break;
    case 'nextcloud':
      kv('type', 'webdav'); kv('vendor', 'nextcloud'); kv('user', c.user);
      kv('url', `${c.url}/remote.php/dav/files/${encodeURIComponent(c.user)}`);
      kv('pass', await ob(secrets.password));
      break;
    case 'seafile':
      kv('type', 'seafile'); kv('url', c.url); kv('user', c.user); kv('pass', await ob(secrets.password)); kv('library', c.library);
      if (secrets.libraryPassword) kv('library_key', await ob(secrets.libraryPassword));
      break;
    case 's3':
      kv('type', 's3'); kv('provider', 'AWS'); kv('env_auth', 'false'); kv('access_key_id', secrets.accessKeyId);
      kv('secret_access_key', secrets.secretAccessKey); kv('region', c.region); kv('storage_class', c.storageClass);
      kv('server_side_encryption', ''); kv('no_check_bucket', 'false');
      base = c.bucket;
      break;
    case 's3compat':
      kv('type', 's3'); kv('provider', c.provider); kv('env_auth', 'false'); kv('access_key_id', secrets.accessKeyId);
      kv('secret_access_key', secrets.secretAccessKey); kv('endpoint', c.endpoint); kv('region', c.region);
      kv('force_path_style', c.pathStyle ? 'true' : 'false');
      base = c.bucket;
      break;
    case 'r2':
      kv('type', 's3'); kv('provider', 'Cloudflare'); kv('env_auth', 'false'); kv('access_key_id', secrets.accessKeyId);
      kv('secret_access_key', secrets.secretAccessKey); kv('region', 'auto'); kv('acl', 'private'); kv('no_check_bucket', 'true');
      kv('endpoint', `https://${c.accountId}${c.jurisdiction === 'default' ? '' : `.${c.jurisdiction}`}.r2.cloudflarestorage.com`);
      base = c.bucket;
      break;
    case 'b2':
      kv('type', 'b2'); kv('account', secrets.keyId); kv('key', secrets.applicationKey); kv('hard_delete', c.hardDelete ? 'true' : 'false');
      base = c.bucket;
      break;
    case 'onedrive':
    case 'gdrive':
    case 'dropbox': {
      if (!secrets.token) throw new EngineError('This storage account has not been connected yet. Use "Connect account".', { status: 400, kind: 'auth' });
      kv('type', DEST_TYPES[dest.type].rclone); kv('client_id', secrets.clientId); kv('client_secret', secrets.clientSecret);
      kv('token', secrets.token);
      if (dest.type === 'onedrive') { kv('drive_id', c.driveId); kv('drive_type', c.driveType); }
      if (dest.type === 'gdrive') kv('scope', 'drive.file');
      break;
    }
    case 'rclone': {
      kv('type', c.backend === 'gcs' ? 'google cloud storage' : c.backend);
      for (const [k, v] of Object.entries(c.options || {})) kv(k, v);
      for (const [k, v] of Object.entries(secrets.options || {})) {
        kv(k, (c.obscuredOptionNames || []).includes(k) ? await ob(v) : v);
      }
      break;
    }
    default:
      throw new EngineError('This storage type is not reached through rclone.', { status: 500, kind: 'config' });
  }
  const remotePath = [base, dest.remotePath].filter(Boolean).join('/');
  return { section: lines, remotePath };
}

// rclone config text for the recovery kit. Without includeSecrets every
// credential is replaced by a placeholder the user fills in with
// `rclone config` (obscured values are reversible, so they count as secrets).
const SECRET_RCLONE_KEYS = new Set(['pass', 'key_file_pass', 'access_key_id', 'secret_access_key', 'account', 'key', 'token', 'client_id', 'client_secret', 'library_key', 'bearer_token']);
async function rcloneConfigText(dest, secrets, { includeSecrets = false } = {}) {
  const tools = detectTools();
  const fakeTmp = { write: async name => (name === 'id_key' ? '/path/to/private-key' : name === 'known_hosts' ? '/path/to/known_hosts' : `/path/to/${name}`) };
  const placeholderSecrets = {};
  for (const k of DEST_TYPES[dest.type].secrets) placeholderSecrets[k] = k === 'options' ? Object.fromEntries((dest.config.secretOptionNames || []).map(n => [n, 'x'])) : k === 'token' ? '{"access_token":"x"}' : 'x';
  const useReal = includeSecrets && tools.rclone.available;
  const remote = await rcloneRemote(dest, useReal ? secrets : placeholderSecrets, tools.rclone.path, fakeTmp).catch(err => ({ error: err }));
  if (remote.error) return { text: null, error: remote.error.message };
  const lines = remote.section.map(l => {
    const k = l.split(' = ')[0];
    if (!useReal && (SECRET_RCLONE_KEYS.has(k) || (dest.config.secretOptionNames || []).includes(k))) return `${k} = <fill in with "rclone config" — not included in this kit>`;
    return l;
  });
  if (useReal && dest.type === 'sftp' && secrets.privateKey) lines.push(`# The private key is in "storageCredentials.privateKey" of this kit; save it to /path/to/private-key (chmod 600).`);
  if (dest.type === 'sftp' && dest.config.hostKey) lines.push(`# known_hosts line: ${dest.config.port === 22 ? dest.config.host : `[${dest.config.host}]:${dest.config.port}`} ${dest.config.hostKey}`);
  return { text: `[dst]\n${lines.join('\n')}\n`, remotePath: remote.remotePath };
}

// Private per-operation temp area for configs and key files.
function tempArea(dir) {
  const files = [];
  return {
    async write(name, content) {
      const file = path.join(dir, `${name}-${crypto.randomBytes(8).toString('hex')}`);
      await fs.writeFile(file, content, { mode: 0o600, flag: 'wx' });
      files.push(file);
      return file;
    },
    files,
    async cleanup() { for (const f of files.splice(0)) { await fs.rm(f, { force: true }).catch(() => {}); } },
  };
}

// ─── Repository context ──────────────────────────────────────────────────────
function bandwidthArgs(dest, settings) {
  const pick = (a, b) => (a && b ? Math.min(a, b) : a || b || null);
  const up = pick(dest.options?.uploadKiB, settings.limits?.uploadKiB);
  const down = pick(dest.options?.downloadKiB, settings.limits?.downloadKiB);
  const out = [];
  if (up) out.push('--limit-upload', String(up));
  if (down) out.push('--limit-download', String(down));
  return out;
}

// Mounted-drive safety: a destination on an external drive must never be
// written to the root filesystem when the drive is not mounted.
function assertMounted(p) {
  if (IS_WIN) return;
  let st, parent;
  try { st = fsSync.statSync(p); parent = fsSync.statSync(path.dirname(p)); }
  catch { throw new EngineError(`The drive mount point ${p} does not exist. Is the drive connected and mounted?`, { status: 409, kind: 'not_mounted' }); }
  if (!st.isDirectory()) throw new EngineError(`${p} is not a directory.`, { status: 409, kind: 'not_mounted' });
  if (st.dev === parent.dev && st.ino !== parent.ino) {
    throw new EngineError(`Nothing is mounted at ${p}. Connect and mount the drive, then try again.`, { status: 409, kind: 'not_mounted' });
  }
}

class Engine {
  constructor({ link, settings }) {
    this.link = link;        // LinkStore
    this.settings = settings;
  }

  // Prepare everything needed to talk to one destination's repository, run
  // fn(ctx), then remove temp files and persist refreshed OAuth tokens.
  //   password — use this repository password instead of the stored one
  //   secrets  — use these credentials instead of the vault (connection tests
  //              of unsaved settings; restores coordinated from another server)
  async withRepo(dest, fn, { password = undefined, secrets: override = null } = {}) {
    const engineKind = DEST_TYPES[dest.type].engine;
    const tools = requireTools(engineKind === 'rclone');
    const secrets = override || await this.link.destinationSecrets(dest.id);
    const repoPassword = password !== undefined ? password : secrets.repoPassword;
    const tmp = tempArea(this.link.tmpDir);
    const secretValues = collectSecretValues(secrets, repoPassword);
    const redact = redactor(secretValues);
    const env = minimalEnv({ RESTIC_CACHE_DIR: this.link.cacheDir, RESTIC_PROGRESS_FPS: '1' });
    if (repoPassword) env.RESTIC_PASSWORD = repoPassword;
    const globalArgs = [...bandwidthArgs(dest, this.settings)];
    let rcloneConfigFile = null;
    let remote = null;
    const originalToken = override ? null : (secrets.token || null);
    try {
      if (engineKind === 'local') {
        if (dest.type === 'external' && dest.config.requireMount) assertMounted(dest.config.path);
        env.RESTIC_REPOSITORY = dest.config.path;
      } else if (engineKind === 'rest') {
        const u = new URL(dest.config.url);
        env.RESTIC_REPOSITORY = `rest:${u.toString().replace(/\/$/, '')}/`;
        if (dest.config.user) env.RESTIC_REST_USERNAME = dest.config.user;
        if (secrets.password) env.RESTIC_REST_PASSWORD = secrets.password;
        if (dest.config.cacert) globalArgs.push('--cacert', await tmp.write('ca', dest.config.cacert.replace(/\r\n/g, '\n') + '\n'));
      } else {
        remote = await rcloneRemote(dest, secrets, tools.rclone.path, tmp);
        rcloneConfigFile = await tmp.write('rclone', `[${REMOTE}]\n${remote.section.join('\n')}\n`);
        env.RCLONE_CONFIG = rcloneConfigFile;
        env.RESTIC_REPOSITORY = `rclone:${REMOTE}:${remote.remotePath}`;
        const timeout = dest.options?.connectTimeoutSec || 30;
        const retries = this.settings.limits?.transferRetries ?? 5;
        // restic splits rclone.program like a shell command line, where a
        // backslash is an escape: Windows paths go with forward slashes.
        const program = IS_WIN ? tools.rclone.path.replace(/\\/g, '/') : tools.rclone.path;
        globalArgs.push('-o', `rclone.program=${/\s/.test(program) ? `"${program}"` : program}`);
        globalArgs.push('-o', `rclone.args=serve restic --stdio --b2-hard-delete --contimeout ${timeout}s --timeout ${Math.max(60, timeout * 4)}s --low-level-retries ${Math.max(1, retries)}`);
      }
      const ctx = {
        dest, env, globalArgs, redact, tools, tmp, repoPassword, secretValues,
        rcloneConfigFile, remotePath: remote ? remote.remotePath : null,
        restic: (args, opts = {}) => this.restic(ctx, args, opts),
        rclone: (args, opts = {}) => this.rclone(ctx, args, opts),
      };
      return await fn(ctx);
    } finally {
      if (rcloneConfigFile && originalToken) await this.persistRefreshedToken(dest, rcloneConfigFile, originalToken).catch(() => {});
      await tmp.cleanup();
    }
  }

  // rclone rewrites the token in its config file when it refreshes it; keep
  // the new one (some providers rotate refresh tokens).
  async persistRefreshedToken(dest, file, original) {
    const text = await fs.readFile(file, 'utf-8').catch(() => '');
    const m = /^token = (\{.*\})\s*$/m.exec(text);
    if (!m || m[1] === original) return;
    let tok; try { tok = JSON.parse(m[1]); } catch { return; }
    if (typeof tok.access_token !== 'string') return;
    await this.link.updateVault(v => {
      if (v.destinations[dest.id]) { v.destinations[dest.id].token = m[1]; v.destinations[dest.id].tokenRefreshedAt = new Date().toISOString(); }
    });
  }

  limits() {
    const l = this.settings.limits || {};
    return { cpuPercent: l.cpuPercent, memoryMB: l.memoryMB, nice: l.nice, ioPriority: l.ioPriority };
  }

  restic(ctx, args, opts = {}) {
    return runProcess(ctx.tools.restic.path, [...args, ...ctx.globalArgs], {
      env: ctx.env, limits: opts.limits === false ? {} : this.limits(), redact: ctx.redact, ...opts,
    });
  }

  rclone(ctx, args, opts = {}) {
    if (!ctx.rcloneConfigFile) throw new EngineError('This storage type is not reached through rclone.', { status: 500 });
    const timeout = ctx.dest.options?.connectTimeoutSec || 30;
    return runProcess(ctx.tools.rclone.path, [...args, '--contimeout', `${timeout}s`, '--timeout', `${Math.max(60, timeout * 2)}s`, '--low-level-retries', '2', '--retries', '1'], {
      env: { ...ctx.env, RCLONE_CONFIG: ctx.rcloneConfigFile }, redact: ctx.redact, timeoutMs: (timeout + 30) * 1000, ...opts,
    });
  }

  // Run restic and require success; returns JSON lines / parsed output.
  async resticJson(ctx, args, { expectArray = false, okCodes = [0], ...opts } = {}) {
    const lines = [];
    let exitError = null;
    const r = await this.restic(ctx, [...args, '--json'], {
      ...opts,
      collectStdout: expectArray,
      onLine: expectArray ? null : obj => {
        if (obj && obj.message_type === 'exit_error') exitError = obj.message;
        // Progress lines arrive every second for as long as the run lasts:
        // they go to onLine only, never into the returned list.
        else if (!(obj && obj.message_type === 'status')) lines.push(obj);
        if (opts.onLine) opts.onLine(obj);
      },
    });
    if (!okCodes.includes(r.code)) throw engineFailure(r, ctx.redact(exitError || r.stderrTail));
    if (expectArray) {
      try { return JSON.parse(r.stdout || '[]'); }
      catch { throw new EngineError('The backup engine returned output that could not be read.', { kind: 'engine' }); }
    }
    return { lines, result: r };
  }
}

function collectSecretValues(secrets, repoPassword) {
  const out = [];
  const add = v => { if (typeof v === 'string' && v) out.push(v); };
  add(repoPassword);
  for (const [k, v] of Object.entries(secrets || {})) {
    if (k === 'options' && v && typeof v === 'object') Object.values(v).forEach(add);
    else if (k === 'token') {
      add(v);
      try { const t = JSON.parse(v); add(t.access_token); add(t.refresh_token); } catch {}
    } else add(v);
  }
  return out;
}

function engineFailure(r, text) {
  const c = classify(r.code, text);
  // restic retries failing requests; when a time limit cuts that short, the
  // retries' error text still tells us the real cause (TLS, credentials…).
  if (r.timedOut && !['tls', 'auth', 'auth_expired', 'host_key', 'repo_password'].includes(c.kind)) {
    return new EngineError('The operation exceeded its time limit and was stopped.', { kind: 'timeout', code: r.code, retryable: true });
  }
  if (r.aborted) return new EngineError('The operation was cancelled.', { kind: 'cancelled', code: r.code });
  const detail = String(text || '').split('\n').map(s => s.trim()).filter(Boolean).slice(-3).join(' — ').slice(0, 600);
  return new EngineError(detail ? `${c.message} (${detail})` : c.message, { kind: c.kind, code: r.code, retryable: c.retryable, status: c.kind === 'repo_password' || c.kind === 'auth' ? 409 : 502 });
}

// Convert between host paths and the paths restic records in snapshots.
// Linux: identical. Windows (development/test hosts): C:\a\b ⇄ /C/a/b.
function hostToSnapshotPath(p) {
  if (!IS_WIN) return p;
  const m = /^([A-Za-z]):[\\/]?(.*)$/.exec(p);
  if (!m) return p.replace(/\\/g, '/');
  return `/${m[1].toUpperCase()}/${m[2].replace(/\\/g, '/')}`.replace(/\/$/, '') || '/';
}
function snapshotToHostPath(p) {
  if (!IS_WIN) return p;
  const m = /^\/([A-Za-z])(?:\/(.*))?$/.exec(p);
  return m ? `${m[1].toUpperCase()}:\\${(m[2] || '').replace(/\//g, '\\')}` : p;
}

module.exports = {
  Engine, EngineError, detectTools, requireTools, runProcess, redactor, classify, minimalEnv, tempArea, rcloneConfigText,
  hostToSnapshotPath, snapshotToHostPath, engineFailure, assertMounted, versionAtLeast, parseVersion, IS_WIN,
};
