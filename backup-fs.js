'use strict';
// Filesystem and application discovery for backup jobs, always on THIS server:
//  • directory listing for the dashboard's file picker (never follows
//    symlinks, never reads file contents);
//  • mount table analysis: virtual / temporary / network filesystems that a
//    whole-system backup must skip;
//  • Docker volumes and database containers, and application-consistent
//    database dumps / restores using each database's native tools.

const fsSync = require('fs');
const fs = fsSync.promises;
const path = require('path');
const { spawn } = require('child_process');

const IS_WIN = process.platform === 'win32';
const MAX_LIST = 5000;

const VIRTUAL_FS = new Set([
  'proc', 'sysfs', 'devtmpfs', 'devpts', 'tmpfs', 'cgroup', 'cgroup2', 'pstore', 'bpf', 'tracefs', 'debugfs', 'securityfs',
  'configfs', 'fusectl', 'mqueue', 'hugetlbfs', 'autofs', 'binfmt_misc', 'rpc_pipefs', 'efivarfs', 'nsfs', 'overlay',
  'squashfs', 'ramfs', 'selinuxfs', 'fuse.gvfsd-fuse', 'fuse.portal', 'fuse.lxcfs', 'nfsd', 'devfs', 'tracefs',
]);
const NETWORK_FS = new Set(['nfs', 'nfs4', 'cifs', 'smb3', 'smbfs', 'sshfs', 'fuse.sshfs', 'fuse.rclone', 'glusterfs', 'ceph', 'fuse.s3fs', 'davfs', 'fuse.davfs2', '9p', 'afs']);

// Paths a whole-system backup never includes (beyond virtual mounts).
const SYSTEM_EXCLUDES = [
  '/proc', '/sys', '/dev', '/run', '/tmp', '/var/tmp', '/lost+found', '/mnt', '/media',
  '/var/cache/apt/archives', '/var/lib/docker/overlay2', '/var/lib/docker/image', '/var/lib/docker/containers/*/mounts',
  '/var/lib/containerd', '/var/lib/docker/buildkit', '/snap', '/swapfile', '/swap.img',
];

function decodeMountField(s) { return s.replace(/\\([0-7]{3})/g, (_, o) => String.fromCharCode(parseInt(o, 8))); }

// Parse /proc/self/mountinfo (preferred) or /proc/mounts content.
function parseMountInfo(text) {
  const out = [];
  for (const line of String(text || '').split('\n')) {
    if (!line.trim()) continue;
    const parts = line.split(' ');
    const sep = parts.indexOf('-');
    if (sep > 0 && parts.length > sep + 2) {
      out.push({ mountPoint: decodeMountField(parts[4]), fsType: parts[sep + 1], source: decodeMountField(parts[sep + 2] || '') });
    } else if (parts.length >= 3) {
      out.push({ mountPoint: decodeMountField(parts[1]), fsType: parts[2], source: decodeMountField(parts[0]) });
    }
  }
  return out;
}

let mountCache = { at: 0, list: [] };
function mounts() {
  if (IS_WIN) return [];
  if (Date.now() - mountCache.at < 10_000) return mountCache.list;
  let text = '';
  try { text = fsSync.readFileSync('/proc/self/mountinfo', 'utf-8'); }
  catch { try { text = fsSync.readFileSync('/proc/mounts', 'utf-8'); } catch {} }
  mountCache = { at: Date.now(), list: parseMountInfo(text) };
  return mountCache.list;
}

function classifyMount(m) {
  if (!m) return null;
  if (VIRTUAL_FS.has(m.fsType)) return 'virtual';
  if (NETWORK_FS.has(m.fsType) || /^fuse\.(sshfs|rclone|s3fs)/.test(m.fsType)) return 'network';
  return 'disk';
}

// Mount points a whole-system backup should exclude automatically.
function autoExcludedMounts({ includeNetwork = false } = {}) {
  const out = [];
  for (const m of mounts()) {
    const kind = classifyMount(m);
    if (m.mountPoint === '/') continue;
    if (kind === 'virtual' || (kind === 'network' && !includeNetwork)) out.push({ path: m.mountPoint, fsType: m.fsType, reason: kind });
  }
  return out;
}

function isInside(child, parent) {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function systemExcludeReason(p, extraExcluded = []) {
  for (const e of extraExcluded) if (isInside(p, e.path)) return e.reason;
  for (const e of SYSTEM_EXCLUDES) if (!e.includes('*') && isInside(p, e)) return 'system';
  return null;
}

// List one directory of the host for the file picker.
async function listDirectory(dir, { agentDataDir = null } = {}) {
  const st = await fs.lstat(dir).catch(err => { throw Object.assign(new Error(err.code === 'ENOENT' ? 'That folder does not exist.' : err.code === 'EACCES' ? 'Permission denied.' : 'That folder cannot be read.'), { status: err.code === 'ENOENT' ? 404 : 403, expose: true }); });
  if (!st.isDirectory()) throw Object.assign(new Error('That path is not a folder.'), { status: 400, expose: true });
  const mountList = mounts();
  const mountByPoint = new Map(mountList.map(m => [m.mountPoint, m]));
  const excluded = autoExcludedMounts({ includeNetwork: false });
  let entries = await fs.readdir(dir, { withFileTypes: true });
  const truncated = entries.length > MAX_LIST;
  entries = entries.slice(0, MAX_LIST);
  const out = [];
  for (const e of entries) {
    const full = path.join(dir, e.name);
    let info = null;
    try { info = await fs.lstat(full); } catch { info = null; }
    const type = !info ? 'unknown' : info.isSymbolicLink() ? 'symlink' : info.isDirectory() ? 'dir' : info.isFile() ? 'file' : 'other';
    const mount = mountByPoint.get(full);
    const item = {
      name: e.name, path: full, type,
      size: type === 'file' && info ? info.size : null,
      mtime: info ? info.mtime.toISOString() : null,
      mount: mount ? { fsType: mount.fsType, kind: classifyMount(mount) } : null,
      excluded: null,
    };
    if (type === 'symlink') { try { item.target = await fs.readlink(full); } catch {} }
    const reason = systemExcludeReason(full, excluded);
    if (reason) item.excluded = reason;
    if (agentDataDir && isInside(full, agentDataDir)) item.excluded = 'agent-data';
    out.push(item);
  }
  out.sort((a, b) => (a.type === 'dir') === (b.type === 'dir') ? a.name.localeCompare(b.name) : a.type === 'dir' ? -1 : 1);
  const parent = path.dirname(dir) === dir ? null : path.dirname(dir);
  return { path: dir, parent, entries: out, truncated };
}

// Top-level choices for the picker: "/" on Linux, drive letters on Windows.
function roots() {
  if (!IS_WIN) return ['/'];
  const out = [];
  for (const l of 'CDEFGHIJKLMNOPQRSTUVWXYZ') { try { fsSync.accessSync(`${l}:\\`); out.push(`${l}:\\`); } catch {} }
  return out;
}

async function diskSpace(p) {
  let probe = p;
  for (let i = 0; i < 64; i++) {
    try {
      const s = await fs.statfs(probe);
      return { path: probe, freeBytes: Number(s.bavail) * Number(s.bsize), totalBytes: Number(s.blocks) * Number(s.bsize) };
    } catch (err) {
      const up = path.dirname(probe);
      if (up === probe) break;
      probe = up;
    }
  }
  return null;
}

// ─── Docker ──────────────────────────────────────────────────────────────────
const DB_IMAGE_PATTERNS = [
  ['postgres', /(^|\/)(postgres|postgis\/postgis|timescale\/timescaledb[\w-]*|bitnami\/postgresql|supabase\/postgres)(:|$)/i],
  ['mysql', /(^|\/)(mysql|mariadb|percona(-server)?|bitnami\/(mysql|mariadb)|linuxserver\/mariadb)(:|$)/i],
  ['mongodb', /(^|\/)(mongo|mongodb\/mongodb-community-server|bitnami\/mongodb)(:|$)/i],
  ['redis', /(^|\/)(redis|valkey\/valkey|bitnami\/redis|redis\/redis-stack[\w-]*)(:|$)/i],
];

function detectDbEngine(image) {
  for (const [engine, re] of DB_IMAGE_PATTERNS) if (re.test(String(image || ''))) return engine;
  return null;
}

const CONTAINER_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;

function dockerTools(ctx) {
  const run = async (args, timeout = 30_000) => {
    const { stdout } = await ctx.execCmd(`${ctx.DOCKER} ${args}`, timeout);
    return stdout;
  };
  const jsonLines = text => String(text || '').split('\n').map(l => l.trim()).filter(Boolean).map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
  return {
    async volumes() {
      const list = jsonLines(await run(`volume ls --format ${ctx.shQuote('{{json .}}')}`));
      const out = [];
      for (const v of list.slice(0, 500)) {
        const name = v.Name;
        if (!CONTAINER_RE.test(String(name || ''))) continue;
        let mountpoint = v.Mountpoint || null;
        if (!mountpoint) {
          try { mountpoint = (await run(`volume inspect --format ${ctx.shQuote('{{.Mountpoint}}')} ${ctx.shQuote(name)}`)).trim() || null; } catch {}
        }
        out.push({ name, driver: v.Driver || 'local', mountpoint });
      }
      return out;
    },
    async containers() {
      const list = jsonLines(await run(`ps -a --format ${ctx.shQuote('{{json .}}')}`));
      return list.slice(0, 500).map(c => {
        const name = String(c.Names || '').split(',')[0];
        return {
          id: String(c.ID || ''), name, image: c.Image || '', state: c.State || '', status: c.Status || '',
          dbEngine: detectDbEngine(c.Image), mounts: String(c.Mounts || '').split(',').filter(Boolean),
        };
      }).filter(c => CONTAINER_RE.test(c.name));
    },
    async inspectRunning(name) {
      if (!CONTAINER_RE.test(name)) throw Object.assign(new Error('Invalid container name.'), { status: 400, expose: true });
      const out = (await run(`inspect --format ${ctx.shQuote('{{.State.Running}}|{{.Config.Image}}|{{.Id}}')} ${ctx.shQuote(name)}`)).trim();
      const [running, image, id] = out.split('|');
      return { running: running === 'true', image, id };
    },
    async volumeUsers(volumeName) {
      const out = await run(`ps -a --filter ${ctx.shQuote(`volume=${volumeName}`)} --format ${ctx.shQuote('{{.Names}}|{{.State}}')}`).catch(() => '');
      return out.split('\n').filter(Boolean).map(l => { const [name, state] = l.split('|'); return { name, state }; });
    },
    pause: name => run(`pause ${ctx.shQuote(name)}`, 60_000),
    unpause: name => run(`unpause ${ctx.shQuote(name)}`, 60_000),
    stop: name => run(`stop ${ctx.shQuote(name)}`, 120_000),
    start: name => run(`start ${ctx.shQuote(name)}`, 120_000),
  };
}

// Native dump / restore commands, run INSIDE the database container so the
// credentials come from the container's own environment and never cross this
// process's arguments. The scripts are constants; only the validated
// container name is variable.
const DUMP = {
  postgres: { ext: 'sql', script: 'set -e; exec pg_dumpall --clean --if-exists -U "${POSTGRES_USER:-postgres}"' },
  mysql: {
    ext: 'sql',
    script: 'P="${MARIADB_ROOT_PASSWORD:-${MYSQL_ROOT_PASSWORD:-}}"; '
      + 'if [ -z "$P" ] && [ -n "${MARIADB_ROOT_PASSWORD_FILE:-${MYSQL_ROOT_PASSWORD_FILE:-}}" ]; then P="$(cat "${MARIADB_ROOT_PASSWORD_FILE:-$MYSQL_ROOT_PASSWORD_FILE}")"; fi; '
      + 'export MYSQL_PWD="$P"; O="-uroot --all-databases --single-transaction --quick --routines --events --triggers --hex-blob"; '
      + 'if command -v mariadb-dump >/dev/null 2>&1; then exec mariadb-dump $O; else exec mysqldump $O; fi',
  },
  mongodb: {
    ext: 'archive.gz',
    script: 'if [ -n "${MONGO_INITDB_ROOT_USERNAME:-}" ]; then exec mongodump --quiet --archive --gzip --username "$MONGO_INITDB_ROOT_USERNAME" --password "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin; fi; exec mongodump --quiet --archive --gzip',
  },
  redis: { ext: 'rdb', script: 'if [ -n "${REDIS_PASSWORD:-}" ]; then export REDISCLI_AUTH="$REDIS_PASSWORD"; fi; exec redis-cli --rdb -' },
};
const RESTORE = {
  // pg_dumpall --clean drops and re-creates every role, including the admin
  // role psql is connected as, which PostgreSQL refuses ("current user cannot
  // be dropped"). Exactly those two statements for that one role are skipped;
  // every other error still stops the restore.
  postgres: 'U="${POSTGRES_USER:-postgres}"; '
    + 'sed -e "/^DROP ROLE IF EXISTS \\"\\{0,1\\}$U\\"\\{0,1\\};\\$/d" -e "/^CREATE ROLE \\"\\{0,1\\}$U\\"\\{0,1\\};\\$/d" '
    + '| psql -q -v ON_ERROR_STOP=1 -U "$U" -d postgres',
  mysql: 'P="${MARIADB_ROOT_PASSWORD:-${MYSQL_ROOT_PASSWORD:-}}"; export MYSQL_PWD="$P"; if command -v mariadb >/dev/null 2>&1; then exec mariadb -uroot; else exec mysql -uroot; fi',
  mongodb: 'if [ -n "${MONGO_INITDB_ROOT_USERNAME:-}" ]; then exec mongorestore --quiet --archive --gzip --drop --username "$MONGO_INITDB_ROOT_USERNAME" --password "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin; fi; exec mongorestore --quiet --archive --gzip --drop',
};

// Stream `docker exec <container> sh -c <script>` stdout into `file`, aborting
// when `maxBytes` would be exceeded.
function dumpDatabase(ctx, { container, engine, file, maxBytes, signal }) {
  const spec = DUMP[engine];
  if (!spec || !CONTAINER_RE.test(container)) return Promise.reject(Object.assign(new Error('Unsupported database.'), { status: 400, expose: true }));
  return new Promise((resolve, reject) => {
    const out = fsSync.createWriteStream(file, { mode: 0o600 });
    const child = spawn(`${ctx.DOCKER} exec ${ctx.shQuote(container)} sh -c ${ctx.shQuote(spec.script)}`, { shell: true, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    let bytes = 0, stderr = '', overLimit = false;
    const onAbort = () => { try { child.kill(); } catch {} };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    child.stdout.on('data', d => {
      bytes += d.length;
      if (maxBytes && bytes > maxBytes && !overLimit) { overLimit = true; try { child.kill(); } catch {} }
    });
    child.stdout.pipe(out);
    child.stderr.on('data', d => { stderr += d; if (stderr.length > 8192) stderr = stderr.slice(-4096); });
    child.on('error', err => reject(err));
    child.on('close', code => {
      if (signal) signal.removeEventListener('abort', onAbort);
      out.end(() => {
        if (overLimit) return reject(Object.assign(new Error(`The ${engine} dump of ${container} exceeded the temporary storage limit.`), { status: 507, expose: true, kind: 'temp_limit' }));
        if (signal && signal.aborted) return reject(Object.assign(new Error('Cancelled.'), { kind: 'cancelled' }));
        if (code !== 0) return reject(Object.assign(new Error(`The ${engine} dump of ${container} failed: ${stderr.trim().split('\n').slice(-2).join(' ').slice(0, 300) || `exit ${code}`}`), { status: 502, expose: true, kind: 'db_dump' }));
        resolve({ bytes });
      });
    });
  });
}

// Pipe a readable stream into the database inside the container.
function restoreDatabase(ctx, { container, engine, input, signal }) {
  const script = RESTORE[engine];
  if (!script) return Promise.reject(Object.assign(new Error(`Automatic restore is not available for ${engine}. Restore the dump file to a folder and load it with the database's own tools.`), { status: 400, expose: true }));
  if (!CONTAINER_RE.test(container)) return Promise.reject(Object.assign(new Error('Invalid container.'), { status: 400, expose: true }));
  return new Promise((resolve, reject) => {
    const child = spawn(`${ctx.DOCKER} exec -i ${ctx.shQuote(container)} sh -c ${ctx.shQuote(script)}`, { shell: true, stdio: ['pipe', 'ignore', 'pipe'], windowsHide: true });
    let stderr = '';
    const onAbort = () => { try { child.kill(); } catch {} };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    child.stdin.on('error', () => {});
    input.pipe(child.stdin);
    child.stderr.on('data', d => { stderr += d; if (stderr.length > 8192) stderr = stderr.slice(-4096); });
    child.on('error', reject);
    child.on('close', code => {
      if (signal) signal.removeEventListener('abort', onAbort);
      if (code !== 0) return reject(Object.assign(new Error(`Loading the dump into ${container} failed: ${stderr.trim().split('\n').slice(-2).join(' ').slice(0, 300) || `exit ${code}`}`), { status: 502, expose: true }));
      resolve();
    });
  });
}

module.exports = {
  parseMountInfo, mounts, classifyMount, autoExcludedMounts, listDirectory, roots, diskSpace, isInside,
  dockerTools, detectDbEngine, dumpDatabase, restoreDatabase, DUMP, RESTORE, SYSTEM_EXCLUDES, VIRTUAL_FS, NETWORK_FS, CONTAINER_RE,
};
