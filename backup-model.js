'use strict';
// Backup data model: validation and normalisation of everything the
// dashboard may send (storage connections, jobs, retention, settings).
//
// Rules
//  • Every value is checked against an explicit shape; unknown keys are
//    dropped. Nothing from a request is ever passed to a shell.
//  • Secret fields (passwords, keys, tokens) are write-only: they go to the
//    encrypted vault and are never returned — responses only say whether a
//    secret is set.
//  • Paths must be absolute, normalised, free of control characters and may
//    not contain "." / ".." segments.

const path = require('path');
const crypto = require('crypto');
const cron = require('./backup-cron');

class ModelError extends Error {
  constructor(message, status = 400) { super(message); this.status = status; this.expose = true; }
}
const bad = msg => { throw new ModelError(msg); };

const ID_RE = /^[a-z0-9][a-z0-9-]{5,39}$/;
const newId = prefix => `${prefix}-${crypto.randomBytes(6).toString('hex')}`;
const isId = v => typeof v === 'string' && ID_RE.test(v);
const IS_WIN = process.platform === 'win32';

// ─── Primitive validators ────────────────────────────────────────────────────
const CONTROL = /[\u0000-\u001f\u007f]/;

const CONTROL_MULTILINE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;

// multiline: allow line breaks (PEM certificates and private keys only).
function str(v, { label, max = 200, min = 0, required = false, re = null, trim = true, multiline = false } = {}) {
  if (v === undefined || v === null || v === '') {
    if (required) bad(`${label} is required.`);
    return '';
  }
  if (typeof v !== 'string' && typeof v !== 'number') bad(`${label} must be text.`);
  let s = String(v);
  if (trim) s = s.trim();
  if ((multiline ? CONTROL_MULTILINE : CONTROL).test(s)) bad(`${label} contains control characters.`);
  if (s.length > max) bad(`${label} is too long (max ${max}).`);
  if (s.length < min) bad(`${label} is too short.`);
  if (required && !s) bad(`${label} is required.`);
  if (s && re && !re.test(s)) bad(`${label} has an invalid format.`);
  return s;
}

function int(v, { label, min, max, optional = false }) {
  if ((v === undefined || v === null || v === '') && optional) return null;
  const n = typeof v === 'number' ? v : parseInt(String(v), 10);
  if (!Number.isInteger(n) || n < min || n > max) bad(`${label} must be a whole number between ${min} and ${max}.`);
  return n;
}

function num(v, { label, min, max, optional = false }) {
  if ((v === undefined || v === null || v === '') && optional) return null;
  const n = typeof v === 'number' ? v : parseFloat(String(v));
  if (!Number.isFinite(n) || n < min || n > max) bad(`${label} must be between ${min} and ${max}.`);
  return n;
}

const bool = v => v === true || v === 'true';

function oneOf(v, values, { label, dflt }) {
  if (v === undefined || v === null || v === '') return dflt;
  if (!values.includes(v)) bad(`${label} must be one of: ${values.join(', ')}.`);
  return v;
}

// Absolute host path (POSIX on Linux; drive-letter paths only on Windows dev
// hosts, which the tests use).
function absPath(v, { label = 'Path', allowRoot = true } = {}) {
  const s = str(v, { label, max: 4096, required: true, trim: false });
  if (s.includes('\0')) bad(`${label} is invalid.`);
  const posixAbs = s.startsWith('/');
  const winAbs = IS_WIN && /^[A-Za-z]:[\\/]/.test(s);
  if (!posixAbs && !winAbs) bad(`${label} must be an absolute path.`);
  const segs = s.split(/[\\/]+/).filter(Boolean);
  if (segs.some(seg => seg === '.' || seg === '..')) bad(`${label} may not contain "." or ".." segments.`);
  let norm = winAbs ? path.win32.normalize(s) : path.posix.normalize(s);
  if (norm.length > 1) norm = norm.replace(/[\\/]+$/, '');
  if (winAbs && /^[A-Za-z]:$/.test(norm)) norm += '\\';
  if (!allowRoot && (norm === '/' || /^[A-Za-z]:\\$/.test(norm))) bad(`${label} may not be the filesystem root.`);
  return norm;
}

// A path inside a remote storage account ("backups/server1"). Never absolute
// escapes, never "..".
function remotePath(v, { label = 'Remote directory', required = false } = {}) {
  const s = str(v, { label, max: 1024, required });
  const segs = s.split('/').filter(Boolean);
  if (segs.some(seg => seg === '.' || seg === '..' || seg.includes('\\'))) bad(`${label} may not contain "." / ".." segments or backslashes.`);
  if (segs.some(seg => seg.length > 255)) bad(`${label} has a segment that is too long.`);
  return segs.join('/');
}

const HOST_RE = /^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$|^\[?[0-9A-Fa-f:.]{2,45}\]?$/;
const host = (v, label = 'Host') => str(v, { label, max: 253, required: true, re: HOST_RE });

function httpUrl(v, { label = 'URL', requireHttps = true, required = true } = {}) {
  const s = str(v, { label, max: 2048, required });
  if (!s) return '';
  let u;
  try { u = new URL(s); } catch { bad(`${label} is not a valid URL.`); }
  if (!['https:', 'http:'].includes(u.protocol)) bad(`${label} must start with https://.`);
  if (requireHttps && u.protocol !== 'https:') bad(`${label} must use https:// (unencrypted HTTP is refused).`);
  if (u.username || u.password) bad(`${label} must not contain credentials; use the username/password fields.`);
  if (u.hash) bad(`${label} must not contain a fragment.`);
  return u.toString().replace(/\/$/, '');
}

// ─── Storage connections ─────────────────────────────────────────────────────
// For each type: which non-secret settings it has, which secrets it accepts,
// and whether it is reached through rclone or natively by restic.
const DEST_TYPES = {
  local:     { label: 'Local directory', engine: 'local', secrets: [] },
  external:  { label: 'External mounted drive', engine: 'local', secrets: [] },
  nas:       { label: 'Network-attached storage (SMB/CIFS)', engine: 'rclone', rclone: 'smb', secrets: ['password'] },
  sftp:      { label: 'SFTP', engine: 'rclone', rclone: 'sftp', secrets: ['password', 'privateKey', 'keyPassphrase'] },
  ftp:       { label: 'FTP / FTPS', engine: 'rclone', rclone: 'ftp', secrets: ['password'] },
  webdav:    { label: 'WebDAV', engine: 'rclone', rclone: 'webdav', secrets: ['password', 'bearerToken'] },
  nextcloud: { label: 'Nextcloud', engine: 'rclone', rclone: 'webdav', secrets: ['password'] },
  seafile:   { label: 'Seafile', engine: 'rclone', rclone: 'seafile', secrets: ['password', 'libraryPassword'] },
  s3:        { label: 'Amazon S3', engine: 'rclone', rclone: 's3', secrets: ['accessKeyId', 'secretAccessKey'] },
  s3compat:  { label: 'S3-compatible storage', engine: 'rclone', rclone: 's3', secrets: ['accessKeyId', 'secretAccessKey'] },
  r2:        { label: 'Cloudflare R2', engine: 'rclone', rclone: 's3', secrets: ['accessKeyId', 'secretAccessKey'] },
  b2:        { label: 'Backblaze B2', engine: 'rclone', rclone: 'b2', secrets: ['keyId', 'applicationKey'] },
  onedrive:  { label: 'Microsoft OneDrive', engine: 'rclone', rclone: 'onedrive', secrets: ['token', 'clientId', 'clientSecret'], oauth: true },
  gdrive:    { label: 'Google Drive', engine: 'rclone', rclone: 'drive', secrets: ['token', 'clientId', 'clientSecret'], oauth: true },
  dropbox:   { label: 'Dropbox', engine: 'rclone', rclone: 'dropbox', secrets: ['token', 'clientId', 'clientSecret'], oauth: true },
  rest:      { label: 'restic REST server (self-hosted)', engine: 'rest', secrets: ['password'] },
  server:    { label: 'Another server (backup receiver)', engine: 'rest', secrets: ['password'] },
  rclone:    { label: 'Custom (any rclone backend)', engine: 'rclone', secrets: ['options'] },
};

// rclone backends a "custom" connection may use. Excludes local filesystem
// access (use the local types) and wrappers that could point at other remotes.
const CUSTOM_RCLONE_BACKENDS = new Set([
  'azureblob', 'azurefiles', 'box', 'drive', 'dropbox', 'fichier', 'filefabric', 'filelu', 'ftp', 'gofile', 'google cloud storage',
  'gcs', 'hdfs', 'hidrive', 'http', 'imagekit', 'internetarchive', 'jottacloud', 'koofr', 'linkbox', 'mailru', 'mega', 'netstorage',
  'onedrive', 'opendrive', 'oracleobjectstorage', 'pcloud', 'pikpak', 'pixeldrain', 'premiumizeme', 'protondrive', 'putio', 'qingstor',
  'quatrix', 's3', 'seafile', 'sftp', 'sharefile', 'sia', 'smb', 'storj', 'sugarsync', 'swift', 'ulozto', 'uptobox', 'webdav',
  'yandex', 'zoho', 'b2', 'iclouddrive',
]);
const RCLONE_OPTION_KEY = /^[a-z][a-z0-9_]{0,63}$/;
const RESERVED_RCLONE_KEYS = new Set(['type']);

const S3_PROVIDERS = ['AWS', 'Minio', 'Wasabi', 'Ceph', 'DigitalOcean', 'IDrive', 'Scaleway', 'Linode', 'Storj', 'Other'];

// System locations that may never hold a backup repository (a repository
// there could mix with — and its deletion touch — operating-system files).
const FORBIDDEN_REPO_EXACT = new Set(['/', '/bin', '/boot', '/dev', '/etc', '/home', '/lib', '/lib32', '/lib64', '/opt', '/proc', '/root', '/run', '/sbin', '/srv', '/sys', '/tmp', '/usr', '/var', '/var/lib', '/var/tmp', '/mnt', '/media']);
const FORBIDDEN_REPO_TREES = ['/bin', '/boot', '/dev', '/etc', '/lib', '/lib32', '/lib64', '/proc', '/run', '/sbin', '/sys', '/usr'];
function repoDirectory(v, label) {
  const p = absPath(v, { label, allowRoot: false });
  if (!IS_WIN && (FORBIDDEN_REPO_EXACT.has(p) || FORBIDDEN_REPO_TREES.some(t => p.startsWith(`${t}/`)))) {
    bad(`${p} is a system location. Use a dedicated folder for backups, e.g. /srv/backups or /mnt/backup-drive/dashboard.`);
  }
  const agentData = process.env.AGENT_DATA_DIR;
  if (agentData && (p === agentData || p.startsWith(agentData + path.sep))) bad('Backups cannot be stored inside the agent\'s own data directory.');
  return p;
}

function normalizeDestinationConfig(type, c = {}, { settings = {} } = {}) {
  const out = {};
  switch (type) {
    case 'local':
      out.path = repoDirectory(c.path, 'Directory');
      break;
    case 'external':
      out.path = repoDirectory(c.path, 'Mount point');
      out.requireMount = c.requireMount !== false;
      break;
    case 'nas':
      out.host = host(c.host);
      out.port = int(c.port ?? 445, { label: 'Port', min: 1, max: 65535 });
      out.user = str(c.user, { label: 'Username', max: 200 });
      out.domain = str(c.domain, { label: 'Domain', max: 200 });
      out.share = str(c.share, { label: 'Share', max: 200, required: true, re: /^[^/\\]+$/ });
      break;
    case 'sftp':
      out.host = host(c.host);
      out.port = int(c.port ?? 22, { label: 'Port', min: 1, max: 65535 });
      out.user = str(c.user, { label: 'Username', max: 200, required: true });
      out.hostKey = str(c.hostKey, { label: 'Host key', max: 4096 });
      if (out.hostKey && !/^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-nistp(256|384|521)|sk-[a-z0-9@.-]+) [A-Za-z0-9+/=]{20,}$/.test(out.hostKey)) {
        bad('Host key must be "<type> <base64>" as shown by the connection test.');
      }
      break;
    case 'ftp':
      out.host = host(c.host);
      out.tls = oneOf(c.tls, ['explicit', 'implicit', 'none'], { label: 'Encryption', dflt: 'explicit' });
      out.port = int(c.port ?? (out.tls === 'implicit' ? 990 : 21), { label: 'Port', min: 1, max: 65535 });
      out.user = str(c.user, { label: 'Username', max: 200, required: true });
      out.allowUnencrypted = bool(c.allowUnencrypted);
      if (out.tls === 'none') {
        if (!settings.security?.allowUnencryptedFtp) bad('Unencrypted FTP is disabled. Enable it in Backup Settings → Security first (passwords and data would cross the network in plain text).');
        if (!out.allowUnencrypted) bad('Confirm that you accept an unencrypted FTP connection.');
      }
      out.skipVerifyTls = false;
      break;
    case 'webdav':
      out.url = httpUrl(c.url, { label: 'WebDAV URL', requireHttps: !bool(c.allowHttp) });
      out.allowHttp = bool(c.allowHttp) && /^http:\/\/(localhost|127\.|\[::1\])/.test(out.url);
      if (out.url.startsWith('http:') && !out.allowHttp) bad('WebDAV URL must use https:// (plain http is only allowed to this machine).');
      out.vendor = oneOf(c.vendor, ['other', 'nextcloud', 'owncloud', 'sharepoint', 'rclone'], { label: 'Vendor', dflt: 'other' });
      out.user = str(c.user, { label: 'Username', max: 200 });
      break;
    case 'nextcloud':
      out.url = httpUrl(c.url, { label: 'Nextcloud address' });
      out.user = str(c.user, { label: 'Username', max: 200, required: true });
      break;
    case 'seafile':
      out.url = httpUrl(c.url, { label: 'Seafile address' });
      out.user = str(c.user, { label: 'Username (email)', max: 320, required: true });
      out.library = str(c.library, { label: 'Library', max: 200, required: true });
      break;
    case 's3':
      out.region = str(c.region, { label: 'Region', max: 64, required: true, re: /^[a-z0-9-]+$/ });
      out.bucket = str(c.bucket, { label: 'Bucket', max: 63, required: true, re: /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/ });
      out.storageClass = oneOf(c.storageClass, ['', 'STANDARD', 'STANDARD_IA', 'ONEZONE_IA', 'INTELLIGENT_TIERING'], { label: 'Storage class', dflt: '' });
      break;
    case 's3compat':
      out.provider = oneOf(c.provider, S3_PROVIDERS, { label: 'Provider', dflt: 'Other' });
      out.endpoint = httpUrl(c.endpoint, { label: 'Endpoint', requireHttps: !bool(c.allowHttp) });
      out.allowHttp = bool(c.allowHttp) && /^http:\/\/(localhost|127\.|\[::1\])/.test(out.endpoint);
      if (out.endpoint.startsWith('http:') && !out.allowHttp) bad('Endpoint must use https:// (plain http is only allowed to this machine).');
      out.region = str(c.region, { label: 'Region', max: 64, re: /^[A-Za-z0-9-]+$/ });
      out.bucket = str(c.bucket, { label: 'Bucket', max: 63, required: true, re: /^[A-Za-z0-9][A-Za-z0-9._-]{1,62}$/ });
      out.pathStyle = c.pathStyle !== false;
      break;
    case 'r2':
      out.accountId = str(c.accountId, { label: 'Account ID', max: 64, required: true, re: /^[a-f0-9]{32}$/ });
      out.bucket = str(c.bucket, { label: 'Bucket', max: 63, required: true, re: /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/ });
      out.jurisdiction = oneOf(c.jurisdiction, ['default', 'eu', 'fedramp'], { label: 'Jurisdiction', dflt: 'default' });
      break;
    case 'b2':
      out.bucket = str(c.bucket, { label: 'Bucket', max: 63, required: true, re: /^[A-Za-z0-9-]{6,50}$/ });
      out.hardDelete = c.hardDelete !== false;
      break;
    case 'onedrive':
      out.driveId = str(c.driveId, { label: 'Drive ID', max: 200, re: /^[A-Za-z0-9!_.-]+$/ });
      out.driveType = oneOf(c.driveType, ['personal', 'business', 'documentLibrary'], { label: 'Drive type', dflt: 'personal' });
      out.account = str(c.account, { label: 'Account', max: 320 });
      break;
    case 'gdrive':
      out.scope = 'drive.file'; // least privilege: only files this app created
      out.account = str(c.account, { label: 'Account', max: 320 });
      break;
    case 'dropbox':
      out.account = str(c.account, { label: 'Account', max: 320 });
      break;
    case 'rest':
    case 'server': {
      out.url = httpUrl(c.url, { label: 'Server address' });
      out.user = str(c.user, { label: 'Username', max: 200 });
      out.cacert = str(c.cacert, { label: 'CA certificate', max: 16_384, trim: true, multiline: true });
      if (out.cacert && !/^-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----$/.test(out.cacert.replace(/\r/g, ''))) bad('CA certificate must be PEM.');
      if (type === 'server') {
        out.peerServerId = str(c.peerServerId, { label: 'Server', max: 36, re: /^[0-9a-f-]{36}$/i });
        out.peerName = str(c.peerName, { label: 'Server name', max: 100 });
        out.receiverId = str(c.receiverId, { label: 'Receiver', max: 40, re: ID_RE });
      }
      break;
    }
    case 'rclone': {
      const backend = str(c.backend, { label: 'rclone backend', max: 40, required: true, re: /^[a-z0-9 ]+$/ });
      if (!CUSTOM_RCLONE_BACKENDS.has(backend)) bad(`rclone backend "${backend}" is not supported here.`);
      out.backend = backend;
      out.options = {};
      const opts = c.options && typeof c.options === 'object' ? c.options : {};
      const keys = Object.keys(opts);
      if (keys.length > 40) bad('Too many rclone options.');
      for (const k of keys) {
        if (!RCLONE_OPTION_KEY.test(k) || RESERVED_RCLONE_KEYS.has(k)) bad(`Invalid rclone option name "${k}".`);
        out.options[k] = str(opts[k], { label: `Option ${k}`, max: 2048 });
      }
      out.secretOptionNames = Array.isArray(c.secretOptionNames)
        ? [...new Set(c.secretOptionNames.map(String))].filter(k => RCLONE_OPTION_KEY.test(k)).slice(0, 20) : [];
      out.obscuredOptionNames = Array.isArray(c.obscuredOptionNames)
        ? [...new Set(c.obscuredOptionNames.map(String))].filter(k => RCLONE_OPTION_KEY.test(k)).slice(0, 20) : [];
      break;
    }
    default: bad('Unknown storage type.');
  }
  return out;
}

function normalizeSecrets(type, s = {}) {
  const allowed = DEST_TYPES[type].secrets;
  const out = {};
  for (const k of allowed) {
    if (s[k] === undefined || s[k] === null) continue;
    if (k === 'options') {
      if (typeof s.options !== 'object') bad('Secret options must be an object.');
      out.options = {};
      for (const [ok, ov] of Object.entries(s.options).slice(0, 20)) {
        if (!RCLONE_OPTION_KEY.test(ok)) bad(`Invalid secret option name "${ok}".`);
        out.options[ok] = str(ov, { label: `Secret ${ok}`, max: 8192, trim: false });
      }
      continue;
    }
    const max = k === 'privateKey' || k === 'token' ? 16_384 : 2048;
    const v = str(s[k], { label: k, max, trim: k !== 'password' && k !== 'keyPassphrase' && k !== 'libraryPassword', multiline: k === 'privateKey' });
    if (v === '') continue;
    if (k === 'token') {
      let tok;
      try { tok = JSON.parse(v); } catch { bad('The authorisation token must be the JSON shown by "rclone authorize".'); }
      if (!tok || typeof tok !== 'object' || typeof tok.access_token !== 'string') bad('The authorisation token is missing access_token.');
      out.token = JSON.stringify({
        access_token: tok.access_token, token_type: tok.token_type || 'Bearer',
        refresh_token: typeof tok.refresh_token === 'string' ? tok.refresh_token : undefined,
        expiry: typeof tok.expiry === 'string' ? tok.expiry : undefined,
      });
      continue;
    }
    if (k === 'privateKey' && !/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(v)) bad('Private key must be in PEM / OpenSSH format.');
    out[k] = v;
  }
  return out;
}

const ENCRYPTION_MODES = ['generated', 'passphrase'];

function normalizeDestination(input, { existing = null, settings = {} } = {}) {
  if (!input || typeof input !== 'object') bad('Invalid storage connection.');
  const type = existing ? existing.type : str(input.type, { label: 'Storage type', max: 20, required: true });
  if (!DEST_TYPES[type]) bad('Unknown storage type.');
  const o = input.options || {};
  const lim = input.limits || {};
  const dest = {
    id: existing ? existing.id : newId('dst'),
    name: str(input.name, { label: 'Connection name', max: 80, required: true }),
    type,
    config: normalizeDestinationConfig(type, input.config || {}, { settings }),
    remotePath: DEST_TYPES[type].engine === 'local' ? '' : remotePath(input.remotePath ?? 'dashboard-backups'),
    options: {
      connectTimeoutSec: int(o.connectTimeoutSec ?? 30, { label: 'Connection timeout', min: 5, max: 600 }),
      uploadKiB: int(o.uploadKiB, { label: 'Upload limit', min: 64, max: 10_000_000, optional: true }),
      downloadKiB: int(o.downloadKiB, { label: 'Download limit', min: 64, max: 10_000_000, optional: true }),
      appendOnly: bool(o.appendOnly),
    },
    limits: {
      storageLimitGB: num(lim.storageLimitGB, { label: 'Storage limit', min: 0.1, max: 1_000_000, optional: true }),
      warnPercent: int(lim.warnPercent ?? 90, { label: 'Warning threshold', min: 50, max: 99 }),
    },
    encryption: existing ? existing.encryption : { mode: oneOf(input.encryption?.mode, ENCRYPTION_MODES, { label: 'Encryption key', dflt: 'generated' }) },
    repo: existing ? existing.repo : { initialized: false, imported: false, repoId: null },
    createdAt: existing ? existing.createdAt : new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  if (type === 'server' && !dest.options.appendOnly && input.options?.appendOnly === undefined && !existing) dest.options.appendOnly = true;
  return dest;
}

// What the dashboard may see about a connection.
function publicDestination(d, vaultEntry = {}) {
  const secretsSet = {};
  for (const k of DEST_TYPES[d.type].secrets) {
    if (k === 'options') secretsSet.options = Object.keys(vaultEntry.options || {});
    else secretsSet[k] = Boolean(vaultEntry[k]);
  }
  return {
    ...d, typeLabel: DEST_TYPES[d.type].label, oauth: Boolean(DEST_TYPES[d.type].oauth),
    secretsSet, hasRepoPassword: Boolean(vaultEntry.repoPassword),
  };
}

// ─── Jobs ────────────────────────────────────────────────────────────────────
const DB_ENGINES = ['postgres', 'mysql', 'mongodb', 'redis'];
const EXCLUDE_PRESETS = {
  tempFiles: ['*.tmp', '*.temp', '*.swp', '*~', '/tmp', '/var/tmp'],
  caches: ['.cache', '/var/cache', '__pycache__', '*.pyc'],
  logs: ['*.log', '/var/log', '*.log.[0-9]*', '*.gz.log'],
  vcs: ['.git', '.svn', '.hg'],
  dependencies: ['node_modules', 'vendor/bundle', '.venv', 'venv'],
};
const VERIFY_MODES = ['metadata', 'sample', 'full'];
const METHODS = ['snapshot', 'full-rescan'];
const COMPRESSION = ['auto', 'off', 'max'];

function stringList(v, { label, max = 200, itemMax = 1024, re = null }) {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) bad(`${label} must be a list.`);
  if (v.length > max) bad(`${label}: too many entries (max ${max}).`);
  return [...new Set(v.map(x => str(x, { label, max: itemMax, re })).filter(Boolean))];
}

function normalizeRetention(r = {}) {
  const mode = oneOf(r.mode, ['keep-all', 'policy'], { label: 'Retention mode', dflt: 'policy' });
  if (mode === 'keep-all') return { mode, pruneAfter: false };
  const k = name => int(r[name], { label: name, min: 0, max: 100_000, optional: true });
  const within = r.keepWithinDays === undefined || r.keepWithinDays === null || r.keepWithinDays === ''
    ? null : int(r.keepWithinDays, { label: 'Maximum backup age (days)', min: 1, max: 36_500 });
  const out = {
    mode,
    keepLast: k('keepLast'), keepHourly: k('keepHourly'), keepDaily: k('keepDaily'),
    keepWeekly: k('keepWeekly'), keepMonthly: k('keepMonthly'), keepYearly: k('keepYearly'),
    keepWithinDays: within,
    maxSizeGB: num(r.maxSizeGB, { label: 'Maximum storage', min: 0.1, max: 1_000_000, optional: true }),
    pruneAfter: r.pruneAfter !== false,
  };
  const anyRule = ['keepLast', 'keepHourly', 'keepDaily', 'keepWeekly', 'keepMonthly', 'keepYearly', 'keepWithinDays'].some(x => out[x]);
  if (!anyRule && !out.maxSizeGB) bad('A retention policy needs at least one rule (or choose "keep all").');
  if (!anyRule) out.keepLast = 1; // a size-only policy still always keeps the newest backup
  return out;
}

function normalizeJob(input, { existing = null, destinations = [], defaultTz = 'UTC' } = {}) {
  if (!input || typeof input !== 'object') bad('Invalid backup job.');
  const src = input.sources || {};
  const ex = input.exclusions || {};
  const m = input.method || {};
  const so = input.scheduleOptions || {};
  const destIds = stringList(input.destinationIds, { label: 'Destinations', max: 5, itemMax: 40, re: ID_RE });
  if (!destIds.length) bad('Pick at least one backup destination.');
  for (const id of destIds) if (!destinations.some(d => d.id === id)) bad('A selected destination does not exist on this server.');

  const sources = {
    entireFilesystem: bool(src.entireFilesystem),
    paths: stringList(src.paths, { label: 'Selected files and folders', max: 500, itemMax: 4096 }).map(p => absPath(p, { label: 'Selected path' })),
    volumes: stringList(src.volumes, { label: 'Docker volumes', max: 100, itemMax: 255, re: /^[A-Za-z0-9][A-Za-z0-9_.-]*$/ }),
    databases: (Array.isArray(src.databases) ? src.databases : []).slice(0, 30).map(d => ({
      container: str(d && d.container, { label: 'Database container', max: 128, required: true, re: /^[A-Za-z0-9][A-Za-z0-9_.-]*$/ }),
      engine: oneOf(d && d.engine, DB_ENGINES, { label: 'Database engine', dflt: null }) || bad('Database engine is required.'),
    })),
  };
  if (!sources.entireFilesystem && !sources.paths.length && !sources.volumes.length && !sources.databases.length) {
    bad('Select at least one file, folder, Docker volume or database to back up.');
  }

  const presets = {};
  for (const p of Object.keys(EXCLUDE_PRESETS)) presets[p] = bool(ex.presets && ex.presets[p]);
  const exclusions = {
    presets,
    patterns: stringList(ex.patterns, { label: 'Exclusion patterns', max: 500, itemMax: 1024 }),
    extensions: stringList(ex.extensions, { label: 'Excluded extensions', max: 200, itemMax: 32, re: /^\.?[A-Za-z0-9_-]{1,31}$/ }).map(e => e.replace(/^\./, '')),
    directories: stringList(ex.directories, { label: 'Excluded directories', max: 500, itemMax: 4096 }).map(p => absPath(p, { label: 'Excluded directory' })),
    maxFileSizeMB: num(ex.maxFileSizeMB, { label: 'Maximum file size', min: 0.001, max: 10_000_000, optional: true }),
    excludeCacheDirs: ex.excludeCacheDirs !== false,
    oneFileSystem: bool(ex.oneFileSystem),
    excludeNetworkMounts: ex.excludeNetworkMounts !== false,
  };

  const method = {
    mode: oneOf(m.mode, METHODS, { label: 'Backup method', dflt: 'snapshot' }),
    compression: oneOf(m.compression, COMPRESSION, { label: 'Compression', dflt: 'auto' }),
    verify: oneOf(m.verify, VERIFY_MODES, { label: 'Verification', dflt: 'metadata' }),
    samplePercent: num(m.samplePercent ?? 5, { label: 'Verification sample', min: 0.1, max: 100 }),
    skipIfUnchanged: bool(m.skipIfUnchanged),
  };

  const schedules = (Array.isArray(input.schedules) ? input.schedules : []).slice(0, 10).map(s => {
    const n = cron.normalizeSchedule(s, { defaultTz });
    if (!n.id) n.id = newId('sch');
    return n;
  });

  const retry = so.retry || {};
  const scheduleOptions = {
    runMissed: so.runMissed !== false,
    retry: {
      enabled: retry.enabled !== false,
      intervalMinutes: int(retry.intervalMinutes ?? 15, { label: 'Retry interval', min: 1, max: 1440 }),
      maxAttempts: int(retry.maxAttempts ?? 3, { label: 'Maximum retries', min: 0, max: 20 }),
    },
    maxDurationMinutes: int(so.maxDurationMinutes, { label: 'Maximum duration', min: 5, max: 7 * 24 * 60, optional: true }),
    window: so.window ? cron.normalizeWindow(so.window, { defaultTz }) : null,
  };

  const hooks = input.hooks || {};
  return {
    id: existing ? existing.id : newId('job'),
    name: str(input.name, { label: 'Job name', max: 80, required: true }),
    description: str(input.description, { label: 'Description', max: 500 }),
    enabled: input.enabled !== false,
    paused: existing ? Boolean(existing.paused) : false,
    destinationIds: destIds,
    sources, exclusions, method,
    retention: normalizeRetention(input.retention || {}),
    schedules, scheduleOptions,
    hooks: {
      pauseContainers: stringList(hooks.pauseContainers, { label: 'Containers to pause', max: 30, itemMax: 128, re: /^[A-Za-z0-9][A-Za-z0-9_.-]*$/ }),
    },
    createdAt: existing ? existing.createdAt : new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
}

// ─── Settings ────────────────────────────────────────────────────────────────
function defaultSettings() {
  return {
    timezone: cron.systemTimeZone(),
    limits: {
      maxConcurrentJobs: 1, cpuPercent: null, memoryMB: null, ioPriority: 'low', nice: 10,
      uploadKiB: null, downloadKiB: null, transferRetries: 5, tempStorageGB: 20, readConcurrency: 2,
    },
    security: { allowUnencryptedFtp: false, maxDownloadMB: 512 },
    verification: { enabled: true, schedule: { type: 'weekly', days: [0], time: '04:00' }, readDataPercent: 2 },
    storageWarnPercent: 90,
  };
}

function normalizeSettings(input = {}, current = defaultSettings()) {
  const l = input.limits || {};
  const s = input.security || {};
  const v = input.verification || {};
  const timezone = input.timezone ? String(input.timezone) : current.timezone;
  if (!cron.isValidTimeZone(timezone)) bad(`Unknown time zone "${timezone}".`);
  let schedule = current.verification.schedule;
  if (v.schedule) schedule = cron.normalizeSchedule({ ...v.schedule, timezone }, { defaultTz: timezone });
  return {
    timezone,
    limits: {
      maxConcurrentJobs: int(l.maxConcurrentJobs ?? current.limits.maxConcurrentJobs, { label: 'Maximum concurrent jobs', min: 1, max: 8 }),
      cpuPercent: int(l.cpuPercent === undefined ? current.limits.cpuPercent : l.cpuPercent, { label: 'CPU limit', min: 5, max: 6400, optional: true }),
      memoryMB: int(l.memoryMB === undefined ? current.limits.memoryMB : l.memoryMB, { label: 'Memory limit', min: 128, max: 1_048_576, optional: true }),
      ioPriority: oneOf(l.ioPriority ?? current.limits.ioPriority, ['normal', 'low', 'idle'], { label: 'Disk I/O priority', dflt: 'low' }),
      nice: int(l.nice ?? current.limits.nice, { label: 'CPU priority (nice)', min: 0, max: 19 }),
      uploadKiB: int(l.uploadKiB === undefined ? current.limits.uploadKiB : l.uploadKiB, { label: 'Upload limit', min: 64, max: 10_000_000, optional: true }),
      downloadKiB: int(l.downloadKiB === undefined ? current.limits.downloadKiB : l.downloadKiB, { label: 'Download limit', min: 64, max: 10_000_000, optional: true }),
      transferRetries: int(l.transferRetries ?? current.limits.transferRetries, { label: 'Transfer retries', min: 0, max: 50 }),
      tempStorageGB: num(l.tempStorageGB ?? current.limits.tempStorageGB, { label: 'Temporary storage limit', min: 0.1, max: 100_000 }),
      readConcurrency: int(l.readConcurrency ?? current.limits.readConcurrency, { label: 'Read concurrency', min: 1, max: 32 }),
    },
    security: {
      allowUnencryptedFtp: s.allowUnencryptedFtp === undefined ? current.security.allowUnencryptedFtp : bool(s.allowUnencryptedFtp),
      maxDownloadMB: int(s.maxDownloadMB ?? current.security.maxDownloadMB, { label: 'Maximum file download', min: 1, max: 65_536 }),
    },
    verification: {
      enabled: v.enabled === undefined ? current.verification.enabled : bool(v.enabled),
      schedule,
      readDataPercent: num(v.readDataPercent ?? current.verification.readDataPercent, { label: 'Data read percentage', min: 0, max: 100 }),
    },
    storageWarnPercent: int(input.storageWarnPercent ?? current.storageWarnPercent, { label: 'Storage warning', min: 50, max: 99 }),
  };
}

// ─── Restore requests ────────────────────────────────────────────────────────
const CONFLICT_MODES = ['overwrite', 'skip', 'missing', 'rename'];

function normalizeRestore(input = {}) {
  const target = input.target || {};
  const type = oneOf(target.type, ['original', 'alternate', 'server'], { label: 'Restore destination', dflt: 'alternate' });
  const out = {
    snapshotId: str(input.snapshotId, { label: 'Restore point', max: 64, required: true, re: /^[a-f0-9]{8,64}$/ }),
    destinationId: str(input.destinationId, { label: 'Storage connection', max: 40, required: true, re: ID_RE }),
    paths: stringList(input.paths, { label: 'Items to restore', max: 1000, itemMax: 4096 }).map(p => snapshotPath(p)),
    target: { type },
    conflict: oneOf(input.conflict, CONFLICT_MODES, { label: 'Conflict handling', dflt: 'skip' }),
    verify: input.verify !== false,
    restoreXattrs: input.restoreXattrs !== false,
    preRestoreBackup: bool(input.preRestoreBackup),
    stopContainers: stringList(input.stopContainers, { label: 'Containers to stop', max: 30, itemMax: 128, re: /^[A-Za-z0-9][A-Za-z0-9_.-]*$/ }),
    database: input.database ? {
      container: str(input.database.container, { label: 'Database container', max: 128, required: true, re: /^[A-Za-z0-9][A-Za-z0-9_.-]*$/ }),
      engine: oneOf(input.database.engine, DB_ENGINES, { label: 'Database engine', dflt: null }) || bad('Database engine is required.'),
      dumpPath: snapshotPath(input.database.dumpPath),
    } : null,
  };
  if (type === 'alternate') out.target.path = absPath(target.path, { label: 'Restore directory', allowRoot: false });
  if (type === 'server') {
    out.target.path = absPath(target.path, { label: 'Restore directory on the other server', allowRoot: false });
  }
  return out;
}

// A path inside a snapshot, as restic shows it ("/home/x", or "/C/x" for a
// Windows source).
function snapshotPath(v) {
  const s = str(v, { label: 'Path in backup', max: 4096, required: true, trim: false });
  if (!s.startsWith('/')) bad('Paths inside a backup start with "/".');
  if (s.split('/').some(seg => seg === '.' || seg === '..')) bad('Paths inside a backup may not contain "." or "..".');
  return s.length > 1 ? s.replace(/\/+$/, '') : s;
}

module.exports = {
  ModelError, DEST_TYPES, EXCLUDE_PRESETS, DB_ENGINES, CONFLICT_MODES, VERIFY_MODES, CUSTOM_RCLONE_BACKENDS,
  newId, isId, absPath, remotePath, snapshotPath,
  normalizeDestination, normalizeSecrets, publicDestination,
  normalizeJob, normalizeRetention, normalizeSettings, defaultSettings, normalizeRestore,
};
