// Networking: firewall rules (firewalld), listening sockets and interfaces.
//
// Read side: one overview that joins firewalld's runtime and permanent
// configuration with what is actually listening on the host, so the dashboard
// can say, per port, whether it is reachable and which rule opens it.
//
// Write side: allow / revoke ports, services and source-restricted rules,
// save temporary rules, reload. Every change goes through `firewall-cmd`
// with execFile (never a shell) after strict validation, one at a time.
// Changes the dashboard makes apply immediately (runtime) and, unless they
// are temporary, are saved (permanent) so they survive a reboot.
'use strict';

const { execFile } = require('child_process');
const fs = require('fs');
const path = require('path');
const net = require('net');

// A command is either a binary name or a JSON array [binary, ...leadingArgs]
// (the tests point these at fakes).
function commandSpec(value, fallback) {
  const v = String(value || '').trim();
  if (v.startsWith('[')) {
    try {
      const arr = JSON.parse(v);
      if (Array.isArray(arr) && arr.length && arr.every(s => typeof s === 'string')) return arr;
    } catch {}
  }
  return [v || fallback];
}

const FIREWALL_CMD = commandSpec(process.env.AGENT_FIREWALL_CMD, 'firewall-cmd');
const SS_CMD = commandSpec(process.env.AGENT_SS_CMD, 'ss');
const IP_CMD = commandSpec(process.env.AGENT_IP_CMD, 'ip');
const NFT_CMD = commandSpec(process.env.AGENT_NFT_CMD, 'nft');
const UFW_CMD = commandSpec(process.env.AGENT_UFW_CMD, 'ufw');
const SERVICE_DIRS = (process.env.AGENT_FIREWALLD_SERVICE_DIRS || '/usr/lib/firewalld/services:/etc/firewalld/services')
  .split(path.delimiter).filter(Boolean);

// Resolves { code, stdout, stderr } for any exit status; rejects only when the
// program could not be started (code 'ENOENT' when it is not installed).
function run(spec, args, timeout = 20000) {
  return new Promise((resolve, reject) => {
    execFile(spec[0], [...spec.slice(1), ...args], { timeout, maxBuffer: 8 * 1024 * 1024, env: { ...process.env, LC_ALL: 'C' } },
      (error, stdout, stderr) => {
        if (error && typeof error.code !== 'number') {
          if (error.code === 'ENOENT') return reject(Object.assign(new Error(`${spec[0]} is not installed.`), { code: 'ENOENT' }));
          if (error.killed) return reject(Object.assign(new Error(`${spec[0]} timed out.`), { code: 'ETIMEDOUT' }));
          return reject(error);
        }
        resolve({ code: error ? error.code : 0, stdout: String(stdout || ''), stderr: String(stderr || '') });
      });
  });
}

const stripAnsi = s => String(s || '').replace(/\x1b\[[0-9;]*m/g, '');

// ─── Parsers ────────────────────────────────────────────────────────────────

const LIST_KEYS = {
  interfaces: 'interfaces', sources: 'sources', services: 'services', ports: 'ports', protocols: 'protocols',
  'source-ports': 'sourcePorts', 'icmp-blocks': 'icmpBlocks',
};
const MULTILINE_KEYS = { 'forward-ports': 'forwardPorts', 'rich rules': 'richRules' };

function emptyZone(name, flags = []) {
  return {
    name, isDefault: flags.includes('default'), active: flags.includes('active'), target: 'default',
    interfaces: [], sources: [], services: [], ports: [], protocols: [], sourcePorts: [], icmpBlocks: [],
    forwardPorts: [], richRules: [], masquerade: false, forward: null,
  };
}

// `firewall-cmd [--permanent] --list-all-zones`. Zones are separated by blank
// lines; a header is the zone name with optional "(default, active)"; keys are
// indented by two spaces; forward ports and rich rules continue on lines that
// start with a tab.
function parseZones(text) {
  const zones = [];
  let cur = null;
  let multi = null;
  for (const raw of stripAnsi(text).split('\n')) {
    const line = raw.replace(/\r$/, '');
    if (!line.trim()) { multi = null; continue; }
    if (line.startsWith('\t')) {
      if (cur && multi) cur[multi].push(line.trim());
      continue;
    }
    if (!/^\s/.test(line)) {
      const m = line.match(/^(\S+)(?:\s+\(([^)]*)\))?\s*$/);
      if (!m) { cur = null; continue; }
      cur = emptyZone(m[1], (m[2] || '').split(',').map(s => s.trim()));
      zones.push(cur);
      multi = null;
      continue;
    }
    if (!cur) continue;
    const kv = line.trim().match(/^([a-z][a-z -]*?):\s?(.*)$/);
    if (!kv) continue;
    const key = kv[1];
    const value = kv[2].trim();
    multi = null;
    if (LIST_KEYS[key]) cur[LIST_KEYS[key]] = value ? value.split(/\s+/) : [];
    else if (MULTILINE_KEYS[key]) {
      multi = MULTILINE_KEYS[key];
      if (value) cur[multi].push(value);
    } else if (key === 'target') cur.target = value || 'default';
    else if (key === 'masquerade') cur.masquerade = value === 'yes';
    else if (key === 'forward') cur.forward = value === 'yes';
  }
  return zones;
}

function parsePortToken(token) {
  const m = String(token || '').match(/^(\d{1,5})(?:-(\d{1,5}))?\/([a-z]+)$/);
  if (!m) return null;
  return { port: m[2] ? `${m[1]}-${m[2]}` : m[1], protocol: m[3] };
}

function portRange(port) {
  const m = String(port).match(/^(\d+)(?:-(\d+))?$/);
  if (!m) return null;
  const a = Number(m[1]);
  return [a, m[2] ? Number(m[2]) : a];
}

function portCovers(rulePort, port) {
  const r = portRange(rulePort);
  return Boolean(r) && port >= r[0] && port <= r[1];
}

// Rich rules are kept verbatim (that exact string is what removal needs);
// the fields below are only for display and exposure checks.
function parseRichRule(rule) {
  const s = String(rule);
  const bare = s.replace(/"[^"]*"/g, '""');
  const family = (s.match(/\bfamily="(ipv4|ipv6)"/) || [])[1] || null;
  const src = s.match(/\bsource(\s+NOT)?\s+(address|ipset|mac)="([^"]+)"/);
  const port = s.match(/(?:^|\s)port\s+port="([^"]+)"\s+protocol="([^"]+)"/);
  const service = (s.match(/(?:^|\s)service\s+name="([^"]+)"/) || [])[1] || null;
  const action = (bare.match(/\b(accept|reject|drop|mark)\b/) || [])[1] || null;
  return {
    family,
    source: src ? src[3] : null,
    sourceKind: src ? src[2] : null,
    sourceNot: Boolean(src && src[1]),
    port: port ? port[1] : null,
    protocol: port ? port[2] : null,
    service,
    action,
    forward: /(?:^|\s)forward-port\s/.test(s),
    log: /(?:^|\s)(log|audit|nflog)\b/.test(bare),
  };
}

// `ss -H -tulnp`: netid state recv-q send-q local peer [process]
function splitHostPort(local) {
  const m = String(local).match(/^(.*):(\d+|\*)$/);
  if (!m) return null;
  let host = m[1];
  let device = null;
  if (host.startsWith('[')) host = host.replace(/^\[|\]$/g, '');
  const pct = host.lastIndexOf('%');
  if (pct > -1) { device = host.slice(pct + 1); host = host.slice(0, pct); }
  host = host.replace(/^\[|\]$/g, '');
  return { address: host, device, port: m[2] === '*' ? null : Number(m[2]) };
}

function parseSs(text) {
  const out = [];
  for (const line of String(text || '').split('\n')) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 5) continue;
    const proto = parts[0].replace(/\d+$/, '');
    if (!['tcp', 'udp'].includes(proto)) continue;
    const local = splitHostPort(parts[4]);
    if (!local || !local.port) continue;
    const processes = [];
    const rest = parts.slice(6).join(' ');
    for (const p of rest.matchAll(/\("([^"]+)",pid=(\d+)/g)) processes.push({ name: p[1], pid: Number(p[2]) });
    out.push({ protocol: proto, address: local.address, device: local.device, port: local.port, processes });
  }
  return out;
}

// `docker ps --format '{{.Names}}\t{{.Ports}}'` → published host ports.
function parseDockerPorts(text) {
  const map = [];
  for (const line of String(text || '').split('\n')) {
    const tab = line.indexOf('\t');
    if (tab < 1) continue;
    const name = line.slice(0, tab).trim().split(',')[0];
    for (const entry of line.slice(tab + 1).split(',')) {
      const m = entry.trim().match(/^(.*):(\d+)(?:-(\d+))?->(\d+)(?:-(\d+))?\/(tcp|udp|sctp)$/);
      if (!m) continue;
      const from = Number(m[2]);
      const to = m[3] ? Number(m[3]) : from;
      map.push({ container: name, hostAddress: m[1].replace(/^\[|\]$/g, ''), from, to, containerPort: Number(m[4]), protocol: m[6] });
    }
  }
  return map;
}

function interfaceKind(name) {
  if (name === 'lo') return 'loopback';
  if (/^tailscale/.test(name)) return 'tailscale';
  if (/^(wg|nm-wg)/.test(name)) return 'wireguard';
  if (/^(docker|br-|veth|podman|cni|virbr|vnet|flannel|cali|vxlan|kube)/.test(name)) return 'container';
  if (/^(wl|wlan|ath)/.test(name)) return 'wifi';
  if (/^(en|eth|eno|ens|enp|bond|team)/.test(name)) return 'ethernet';
  if (/^(tun|tap|ppp|zt)/.test(name)) return 'vpn';
  return 'other';
}

function parseIpJson(text) {
  let rows;
  try { rows = JSON.parse(text); } catch { return []; }
  if (!Array.isArray(rows)) return [];
  return rows.filter(r => r && r.ifname).map(r => ({
    name: String(r.ifname),
    kind: interfaceKind(String(r.ifname)),
    state: String(r.operstate || 'UNKNOWN').toLowerCase(),
    up: Array.isArray(r.flags) ? r.flags.includes('UP') : r.operstate === 'UP',
    mac: r.address && r.link_type === 'ether' ? String(r.address) : null,
    addresses: (r.addr_info || []).filter(a => a && a.local).map(a => ({
      family: a.family === 'inet6' ? 'ipv6' : 'ipv4', address: String(a.local), prefix: a.prefixlen, scope: a.scope || null,
    })),
  }));
}

// firewalld service definitions (XML). /etc overrides /usr/lib.
function parseServiceXml(xml) {
  const short = (xml.match(/<short>([^<]*)<\/short>/) || [])[1] || null;
  const ports = [];
  for (const m of xml.matchAll(/<port\b([^>]*)\/?>/g)) {
    const attrs = m[1];
    const port = (attrs.match(/\bport="([^"]*)"/) || [])[1];
    const protocol = (attrs.match(/\bprotocol="([^"]*)"/) || [])[1];
    if (port && protocol && portRange(port)) ports.push({ port, protocol });
  }
  const includes = [...xml.matchAll(/<include\s+service="([^"]+)"/g)].map(m => m[1]);
  return { short, ports, includes };
}

let serviceDefsCache = { at: 0, value: null };
function loadServiceDefs() {
  if (serviceDefsCache.value && Date.now() - serviceDefsCache.at < 10 * 60_000) return serviceDefsCache.value;
  const defs = {};
  for (const dir of SERVICE_DIRS) {
    let files = [];
    try { files = fs.readdirSync(dir).filter(f => f.endsWith('.xml')); } catch { continue; }
    for (const f of files) {
      try { defs[f.slice(0, -4)] = parseServiceXml(fs.readFileSync(path.join(dir, f), 'utf-8')); } catch {}
    }
  }
  // Fold included services' ports in (one level is all firewalld ships).
  for (const def of Object.values(defs)) {
    for (const inc of def.includes || []) for (const p of defs[inc]?.ports || []) def.ports.push(p);
  }
  serviceDefsCache = { at: Date.now(), value: defs };
  return defs;
}

// `nft list ruleset`: does any base chain on the input hook filter traffic
// (policy drop, or a reject/drop rule of its own)? Rules in chains that are
// only jumped to (e.g. Tailscale's ts-input) are ignored: on their own they
// do not make a host "firewalled".
function nftFiltersInput(text) {
  let chain = null;
  const filtering = [];
  for (const raw of String(text || '').split('\n')) {
    const line = raw.trim();
    const start = line.match(/^chain\s+(\S+)\s*\{$/);
    if (start) { chain = { name: start[1], input: false, filters: false }; continue; }
    if (!chain) continue;
    if (line === '}') { if (chain.input && chain.filters) filtering.push(chain.name); chain = null; continue; }
    if (/^type\s+filter\s+hook\s+input\b/.test(line)) {
      chain.input = true;
      if (/policy\s+drop/.test(line)) chain.filters = true;
      continue;
    }
    if (/\b(reject|drop)\b/.test(line.replace(/"[^"]*"/g, '""'))) chain.filters = true;
  }
  return filtering;
}

// ─── Model ──────────────────────────────────────────────────────────────────

function ruleKey(r) {
  if (r.type === 'port') return `port:${r.port}/${r.protocol}`;
  if (r.type === 'service') return `service:${r.service}`;
  if (r.type === 'rich') return `rich:${r.rule}`;
  if (r.type === 'forward') return `forward:${r.value}`;
  return `${r.type}:${JSON.stringify(r)}`;
}

function zoneRules(zone, defs) {
  const rules = [];
  for (const s of zone.services) rules.push({ type: 'service', service: s, label: defs[s]?.short || s, ports: defs[s]?.ports || [] });
  for (const p of zone.ports) { const pp = parsePortToken(p); if (pp) rules.push({ type: 'port', ...pp }); }
  for (const r of zone.richRules) {
    const info = parseRichRule(r);
    const ports = info.port ? [{ port: info.port, protocol: info.protocol }] : info.service ? (defs[info.service]?.ports || []) : [];
    rules.push({ type: 'rich', rule: r, ...info, ports });
  }
  for (const f of zone.forwardPorts) rules.push({ type: 'forward', value: f });
  return rules;
}

// Join runtime (what is enforced now) with permanent (what survives a reboot).
function mergeZones(runtime, permanent, defs) {
  const byName = new Map();
  for (const z of runtime) byName.set(z.name, { runtime: z, permanent: null });
  for (const z of permanent) {
    const e = byName.get(z.name) || { runtime: null, permanent: null };
    e.permanent = z;
    byName.set(z.name, e);
  }
  const zones = [];
  for (const [name, { runtime: rz, permanent: pz }] of byName) {
    const base = rz || pz;
    const rRules = rz ? zoneRules(rz, defs) : [];
    const pRules = pz ? zoneRules(pz, defs) : [];
    const pKeys = new Set(pRules.map(ruleKey));
    const rKeys = new Set(rRules.map(ruleKey));
    const rules = [];
    for (const r of rRules) rules.push({ ...r, id: ruleKey(r), status: pKeys.has(ruleKey(r)) ? 'active' : 'temporary' });
    for (const r of pRules) if (!rKeys.has(ruleKey(r))) rules.push({ ...r, id: ruleKey(r), status: 'pending' });
    zones.push({
      name,
      isDefault: Boolean(rz?.isDefault || pz?.isDefault),
      active: Boolean(rz?.active),
      target: base.target,
      interfaces: rz ? rz.interfaces : pz.interfaces,
      sources: rz ? rz.sources : pz.sources,
      masquerade: Boolean(rz ? rz.masquerade : pz.masquerade),
      forward: rz ? rz.forward : pz.forward,
      runtimeOnly: !pz,
      rules,
    });
  }
  return zones;
}

// Is `port/protocol` allowed by `zone` right now (runtime rules only)?
function zoneVerdict(zone, port, protocol) {
  if (!zone) return { state: 'blocked' };
  if (String(zone.target).toUpperCase() === 'ACCEPT') return { state: 'open', via: { type: 'target', zone: zone.name } };
  let limited = null;
  for (const r of zone.rules) {
    if (r.status === 'pending') continue;
    if (r.type === 'port' && r.protocol === protocol && portCovers(r.port, port)) return { state: 'open', via: { id: r.id, zone: zone.name } };
    if (r.type === 'service' && r.ports.some(p => p.protocol === protocol && portCovers(p.port, port))) return { state: 'open', via: { id: r.id, zone: zone.name } };
    if (r.type === 'rich' && r.action === 'accept' && !r.forward) {
      const matchesPort = r.ports.length
        ? r.ports.some(p => p.protocol === protocol && portCovers(p.port, port))
        : (!r.port && !r.service && !/(?:^|\s)(protocol\s+value|icmp-)/.test(r.rule));
      if (!matchesPort) continue;
      if (!r.source) return { state: 'open', via: { id: r.id, zone: zone.name } };
      if (!limited) limited = { state: 'limited', via: { id: r.id, zone: zone.name, source: r.sourceNot ? `not ${r.source}` : r.source } };
    }
  }
  return limited || { state: 'blocked' };
}

const isLoopbackAddr = a => /^127\./.test(a) || a === '::1' || a === 'localhost';
const isWildcard = a => a === '0.0.0.0' || a === '::' || a === '*' || a === '';

// firewallMode: 'firewalld' (zones decide), 'none' (nothing filters: every
// bound port is reachable) or 'unknown' (the rules could not be read).
function buildListening(sockets, interfaces, zones, defaultZone, dockerPorts, firewallMode = 'firewalld') {
  const zoneByIface = new Map();
  for (const z of zones) if (z.active) for (const i of z.interfaces) zoneByIface.set(i, z);
  const defZone = zones.find(z => z.name === defaultZone) || null;
  const sourceZones = zones.filter(z => z.active && z.sources.length);
  const addrOwner = new Map();
  for (const i of interfaces) for (const a of i.addresses) addrOwner.set(a.address.toLowerCase(), i);
  const reachableIfaces = interfaces.filter(i => i.kind !== 'loopback' && i.kind !== 'container' && i.state !== 'down');

  // Merge 0.0.0.0 + [::] (and duplicate fds) into one row per program+port.
  const rows = new Map();
  for (const s of sockets) {
    const procName = s.processes[0]?.name || null;
    const key = `${s.protocol}/${s.port}/${procName || ''}`;
    let row = rows.get(key);
    if (!row) {
      row = { id: key, protocol: s.protocol, port: s.port, process: procName, pids: [], addresses: [], containers: [] };
      rows.set(key, row);
    }
    for (const p of s.processes) if (!row.pids.includes(p.pid)) row.pids.push(p.pid);
    const addr = s.device ? `${s.address}%${s.device}` : s.address;
    if (!row.addresses.some(a => a.raw === addr)) row.addresses.push({ raw: addr, address: s.address, device: s.device });
  }

  const out = [];
  for (const row of rows.values()) {
    for (const d of dockerPorts) {
      if (d.protocol === row.protocol && row.port >= d.from && row.port <= d.to && !row.containers.includes(d.container)) row.containers.push(d.container);
    }
    const ifaces = new Map();
    let local = true;
    for (const a of row.addresses) {
      if (isLoopbackAddr(a.address) || a.device === 'lo') continue;
      local = false;
      if (isWildcard(a.address)) {
        for (const i of reachableIfaces) if (!a.device || a.device === i.name) ifaces.set(i.name, i);
      } else {
        const owner = addrOwner.get(a.address.toLowerCase()) || (a.device ? interfaces.find(i => i.name === a.device) : null);
        if (owner && owner.kind !== 'loopback') ifaces.set(owner.name, owner);
      }
    }
    const bypass = row.process === 'docker-proxy';
    const exposure = [];
    for (const i of ifaces.values()) {
      const zone = zoneByIface.get(i.name) || defZone;
      let verdict = firewallMode === 'none' ? { state: 'open', via: { type: 'nofirewall' } }
        : firewallMode === 'unknown' ? { state: 'unknown' }
          : zoneVerdict(zone, row.port, row.protocol);
      if (verdict.state === 'blocked') {
        for (const sz of sourceZones) {
          const v = zoneVerdict(sz, row.port, row.protocol);
          if (v.state !== 'blocked') { verdict = { state: 'limited', via: { ...(v.via || {}), zone: sz.name, source: sz.sources.join(', ') } }; break; }
        }
      }
      exposure.push({ interface: i.name, kind: i.kind, zone: zone ? zone.name : null, zoneImplicit: !zoneByIface.has(i.name), ...verdict });
    }
    let state = 'local';
    if (bypass && !local) state = 'bypass';
    else if (exposure.some(e => e.state === 'open')) state = 'open';
    else if (exposure.some(e => e.state === 'limited')) state = 'limited';
    else if (exposure.some(e => e.state === 'unknown')) state = 'unknown';
    else if (!local && exposure.length) state = 'blocked';
    else if (!local) state = 'unbound';
    // Rootless Docker's slirp4netns keeps UDP sockets on random ports for
    // containers' outgoing traffic (DNS and the like); they are not services.
    if (row.process === 'slirp4netns' && row.protocol === 'udp' && !row.containers.length) state = 'helper';
    out.push({ ...row, scope: local ? 'local' : row.addresses.some(a => isWildcard(a.address)) ? 'all' : 'specific', state, exposure });
  }
  const order = { open: 0, bypass: 1, limited: 2, unknown: 3, blocked: 4, unbound: 5, local: 6, helper: 7 };
  return out.sort((a, b) => (order[a.state] - order[b.state]) || a.port - b.port || a.protocol.localeCompare(b.protocol));
}

// ─── Validation ─────────────────────────────────────────────────────────────

function httpErr(status, message, code) { return Object.assign(new Error(message), { status, code }); }

const ZONE_RE = /^[A-Za-z0-9_+.-]{1,64}$/;
const SERVICE_RE = /^[A-Za-z0-9_+.-]{1,64}$/;
const PROTOCOLS = new Set(['tcp', 'udp', 'sctp', 'dccp']);
const DURATIONS = { permanent: null, session: null, '15m': '15m', '1h': '1h', '4h': '4h', '24h': '24h' };

function validPort(v) {
  const s = String(v ?? '').trim();
  const r = /^\d{1,5}(-\d{1,5})?$/.test(s) ? portRange(s) : null;
  if (!r || r[0] < 1 || r[1] > 65535 || r[0] > r[1]) throw httpErr(400, 'Enter a port from 1 to 65535, or a range such as 8000-8100.');
  return r[0] === r[1] ? String(r[0]) : `${r[0]}-${r[1]}`;
}

function validSource(v) {
  const s = String(v ?? '').trim();
  if (!s) return null;
  const [addr, prefix, extra] = s.split('/');
  const fam = net.isIP(addr);
  if (!fam || extra !== undefined) throw httpErr(400, 'Enter an IP address or range such as 192.168.1.0/24.');
  if (prefix !== undefined) {
    const n = Number(prefix);
    if (!/^\d{1,3}$/.test(prefix) || n < 0 || n > (fam === 4 ? 32 : 128)) throw httpErr(400, 'That address range is not valid.');
  }
  return { value: s, family: fam === 4 ? 'ipv4' : 'ipv6' };
}

function firewallError(res, fallback) {
  const text = stripAnsi(`${res.stderr}\n${res.stdout}`).trim();
  const line = text.split('\n').map(l => l.trim()).filter(Boolean).find(l => /^Error:/.test(l)) || text.split('\n').filter(Boolean).pop();
  if (/Authorization failed|not authorized/i.test(text)) return 'The agent is not allowed to change the firewall (it must run as root).';
  if (/not running/i.test(text)) return 'firewalld is not running on this server.';
  return (line || fallback || 'firewall-cmd failed.').replace(/^Error:\s*/, '').slice(0, 300);
}
const benign = res => /ALREADY_ENABLED|NOT_ENABLED|ZONE_ALREADY_SET/.test(`${res.stderr}${res.stdout}`);

// ─── Registration ───────────────────────────────────────────────────────────

function register(app, deps = {}) {
  const runCmd = deps.run || run;
  const execCmd = deps.execCmd;
  const DOCKER = deps.DOCKER || 'docker';

  const fw = (args, timeout) => runCmd(FIREWALL_CMD, args, timeout);

  async function readFirewall() {
    const result = { tool: 'firewalld', installed: true, running: false, version: null, defaultZone: null, zones: [], error: null, canManage: true };
    let state;
    try { state = await fw(['--state'], 10000); }
    catch (e) {
      if (e.code === 'ENOENT') return { ...result, installed: false, error: 'firewalld is not installed on this server.' };
      return { ...result, error: e.message };
    }
    result.running = state.code === 0 && /running/.test(state.stdout) && !/not running/.test(state.stdout);
    if (!result.running) {
      const txt = `${state.stdout}${state.stderr}`;
      if (/Authorization failed|not authorized/i.test(txt)) { result.canManage = false; result.error = 'The agent cannot read the firewall (it must run as root).'; }
      else result.error = 'firewalld is installed but not running. Nothing is filtered by it right now.';
      return result;
    }
    const [ver, runtime, permanent, def] = await Promise.all([
      fw(['--version'], 10000).catch(() => null),
      fw(['--list-all-zones'], 20000),
      fw(['--permanent', '--list-all-zones'], 20000),
      fw(['--get-default-zone'], 10000).catch(() => null),
    ]);
    if (runtime.code !== 0) { result.error = firewallError(runtime, 'Could not read the firewall rules.'); return result; }
    result.version = ver && ver.code === 0 ? ver.stdout.trim() : null;
    const defs = loadServiceDefs();
    const rz = parseZones(runtime.stdout);
    const pz = permanent.code === 0 ? parseZones(permanent.stdout) : [];
    result.zones = mergeZones(rz, pz, defs);
    result.permanentReadable = permanent.code === 0;
    result.defaultZone = (def && def.code === 0 && def.stdout.trim()) || (result.zones.find(z => z.isDefault) || {}).name || null;
    for (const z of result.zones) if (z.name === result.defaultZone) z.isDefault = true;
    return result;
  }

  async function readSockets() {
    try {
      const res = await runCmd(SS_CMD, ['-H', '-tulnp'], 10000);
      if (res.code !== 0) return { sockets: [], error: (res.stderr || 'ss failed').trim().slice(0, 200) };
      return { sockets: parseSs(res.stdout), error: null };
    } catch (e) { return { sockets: [], error: e.code === 'ENOENT' ? 'The ss tool is not installed.' : e.message }; }
  }

  async function readInterfaces() {
    try {
      const res = await runCmd(IP_CMD, ['-j', 'addr', 'show'], 10000);
      if (res.code !== 0) return { interfaces: [], error: (res.stderr || 'ip failed').trim().slice(0, 200) };
      return { interfaces: parseIpJson(res.stdout), error: null };
    } catch (e) { return { interfaces: [], error: e.code === 'ENOENT' ? 'The ip tool is not installed.' : e.message }; }
  }

  async function readDockerPorts() {
    if (!execCmd) return [];
    try {
      const { stdout } = await execCmd(`${DOCKER} ps --format "{{.Names}}\t{{.Ports}}"`, 10000);
      return parseDockerPorts(stdout);
    } catch { return []; }
  }

  // When firewalld is not in charge, something else may still filter (ufw,
  // hand-written iptables/nftables rules such as Oracle Cloud's images). Only
  // claim "nothing filters" when the ruleset was read and proves it.
  async function readOtherFirewall() {
    try {
      const u = await runCmd(UFW_CMD, ['status'], 10000);
      if (u.code === 0 && /Status:\s*active/i.test(u.stdout)) return { state: 'filtering', tool: 'ufw' };
    } catch {}
    try {
      const n = await runCmd(NFT_CMD, ['list', 'ruleset'], 15000);
      if (n.code !== 0) return { state: 'unchecked', tool: null };
      const chains = nftFiltersInput(n.stdout);
      return chains.length ? { state: 'filtering', tool: 'nftables', chains } : { state: 'clear', tool: null };
    } catch { return { state: 'unchecked', tool: null }; }
  }

  async function overview() {
    const [firewall, sock, ifs, dockerPorts] = await Promise.all([readFirewall(), readSockets(), readInterfaces(), readDockerPorts()]);
    const zones = firewall.zones || [];
    let mode = 'firewalld';
    if (!firewall.running) {
      firewall.other = firewall.canManage === false ? { state: 'unchecked', tool: null } : await readOtherFirewall();
      mode = firewall.other.state === 'clear' ? 'none' : 'unknown';
    }
    const listening = buildListening(sock.sockets, ifs.interfaces, zones, firewall.defaultZone, dockerPorts, mode);
    const sshPorts = new Set([22, ...listening.filter(l => l.process === 'sshd' && l.protocol === 'tcp').map(l => l.port)]);

    // Which zone each interface is in (explicit, or the default zone).
    const interfaces = ifs.interfaces.map(i => {
      const z = zones.find(zz => zz.active && zz.interfaces.includes(i.name));
      return { ...i, zone: z ? z.name : (i.kind === 'loopback' ? null : firewall.defaultZone), zoneImplicit: !z && i.kind !== 'loopback' };
    });
    for (const z of zones) {
      z.implicitInterfaces = z.name === firewall.defaultZone
        ? interfaces.filter(i => i.zoneImplicit && i.state !== 'down' && i.kind !== 'container' && i.kind !== 'loopback').map(i => i.name) : [];
      // Rules that keep SSH reachable are flagged so removal needs an explicit acknowledgement.
      for (const r of z.rules) {
        const list = r.type === 'port' ? [{ port: r.port, protocol: r.protocol }] : (r.ports || []);
        r.protectsSsh = r.type !== 'forward' && list.some(p => p.protocol === 'tcp' && [...sshPorts].some(sp => portCovers(p.port, sp)));
        r.usedBy = r.type === 'forward' ? [] : listening.filter(l => l.state !== 'local' && list.some(p => p.protocol === l.protocol && portCovers(p.port, l.port)))
          .map(l => ({ port: l.port, protocol: l.protocol, program: l.containers[0] || l.process || null }));
      }
    }
    const services = Object.entries(loadServiceDefs()).map(([name, d]) => ({ name, label: d.short || name, ports: d.ports }))
      .sort((a, b) => a.name.localeCompare(b.name));
    return {
      success: true,
      generatedAt: new Date().toISOString(),
      firewall: { ...firewall, zones, unsaved: zones.some(z => z.rules.some(r => r.status !== 'active')) },
      listening,
      listeningError: sock.error,
      interfaces,
      interfacesError: ifs.error,
      services,
    };
  }

  // One change at a time; a failed change does not block the next.
  let queue = Promise.resolve();
  const serialized = fn => { const p = queue.then(fn, fn); queue = p.catch(() => {}); return p; };

  async function requireRunningZone(zone) {
    if (!ZONE_RE.test(String(zone || ''))) throw httpErr(400, 'Choose a firewall zone.');
    const fwState = await readFirewall();
    if (!fwState.installed) throw httpErr(409, fwState.error, 'no_firewall');
    if (!fwState.running) throw httpErr(409, fwState.error || 'firewalld is not running.', 'firewall_stopped');
    const z = fwState.zones.find(x => x.name === zone);
    if (!z) throw httpErr(400, `There is no firewall zone called "${zone}".`);
    return { fwState, z };
  }

  async function applyChange(runtimeArgs, permanentArgs, label) {
    let runtimeChanged = false;
    if (runtimeArgs) {
      const r = await fw(runtimeArgs);
      if (r.code !== 0 && !benign(r)) throw httpErr(400, firewallError(r, `Could not ${label}.`));
      runtimeChanged = !benign(r);
    }
    if (permanentArgs) {
      const p = await fw(['--permanent', ...permanentArgs]);
      if (p.code !== 0 && !benign(p)) {
        // Keep runtime and permanent consistent: undo the runtime half (only
        // if this call made it; never touch a rule that was already there).
        if (runtimeChanged && runtimeArgs.some(a => a.startsWith('--add-'))) {
          await fw(runtimeArgs.map(a => a.replace(/^--add-/, '--remove-')).filter(a => !a.startsWith('--timeout'))).catch(() => {});
        }
        throw httpErr(400, firewallError(p, `Could not save the change to ${label}.`));
      }
    }
  }

  function richRuleFor({ family, source, port, protocol, service }) {
    const target = service ? `service name="${service}"` : `port port="${port}" protocol="${protocol}"`;
    return `rule family="${family}" source address="${source}" ${target} accept`;
  }

  const send = (res, fn) => serialized(fn).then(
    body => res.json({ success: true, ...body }),
    err => res.status(err.status || 500).json({ success: false, error: err.status ? err.message : `Firewall change failed: ${err.message}`, ...(err.code && err.status ? { code: err.code } : {}) }),
  );

  app.get('/api/network/overview', async (req, res) => {
    try { res.json(await overview()); }
    catch (err) { res.status(500).json({ success: false, error: `Could not read the network configuration: ${err.message}` }); }
  });

  app.post('/api/network/firewall/allow', (req, res) => send(res, async () => {
    const b = req.body || {};
    const { z } = await requireRunningZone(b.zone);
    const duration = Object.prototype.hasOwnProperty.call(DURATIONS, b.duration) ? b.duration : 'permanent';
    const timeout = DURATIONS[duration];
    const keep = duration === 'permanent';
    const src = validSource(b.source);
    const zoneArg = `--zone=${z.name}`;
    const added = [];

    if (b.type === 'service') {
      const name = String(b.service || '');
      if (!SERVICE_RE.test(name)) throw httpErr(400, 'Choose a service.');
      const defs = loadServiceDefs();
      if (!defs[name]) {
        const list = await fw(['--get-services'], 10000);
        if (!list.stdout.split(/\s+/).includes(name)) throw httpErr(400, `firewalld has no service called "${name}".`);
      }
      if (src) {
        const rule = richRuleFor({ family: src.family, source: src.value, service: name });
        const rt = [zoneArg, `--add-rich-rule=${rule}`, ...(timeout ? [`--timeout=${timeout}`] : [])];
        await applyChange(rt, keep ? [zoneArg, `--add-rich-rule=${rule}`] : null, `allow ${name}`);
        added.push(rule);
      } else {
        const rt = [zoneArg, `--add-service=${name}`, ...(timeout ? [`--timeout=${timeout}`] : [])];
        await applyChange(rt, keep ? [zoneArg, `--add-service=${name}`] : null, `allow ${name}`);
        added.push(`service ${name}`);
      }
    } else if (b.type === 'port' || b.type === undefined) {
      const port = validPort(b.port);
      const protos = b.protocol === 'both' ? ['tcp', 'udp'] : [String(b.protocol || 'tcp')];
      for (const proto of protos) if (!PROTOCOLS.has(proto)) throw httpErr(400, 'Choose TCP, UDP or both.');
      for (const proto of protos) {
        if (src) {
          const rule = richRuleFor({ family: src.family, source: src.value, port, protocol: proto });
          const rt = [zoneArg, `--add-rich-rule=${rule}`, ...(timeout ? [`--timeout=${timeout}`] : [])];
          await applyChange(rt, keep ? [zoneArg, `--add-rich-rule=${rule}`] : null, `allow ${port}/${proto}`);
          added.push(rule);
        } else {
          const rt = [zoneArg, `--add-port=${port}/${proto}`, ...(timeout ? [`--timeout=${timeout}`] : [])];
          await applyChange(rt, keep ? [zoneArg, `--add-port=${port}/${proto}`] : null, `allow ${port}/${proto}`);
          added.push(`${port}/${proto}`);
        }
      }
    } else throw httpErr(400, 'Choose a port or a service to allow.');
    return { zone: z.name, added, duration };
  }));

  app.post('/api/network/firewall/revoke', (req, res) => send(res, async () => {
    const b = req.body || {};
    const { z } = await requireRunningZone(b.zone);
    const id = String(b.id || '');
    const rule = z.rules.find(r => r.id === id);
    if (!rule) throw httpErr(404, 'That rule is no longer in the firewall. Refresh and try again.', 'rule_gone');
    if (rule.type !== 'forward') {
      const sock = await readSockets();
      const sshPorts = new Set([22, ...sock.sockets.filter(s => s.processes.some(p => p.name === 'sshd') && s.protocol === 'tcp').map(s => s.port)]);
      const list = rule.type === 'port' ? [{ port: rule.port, protocol: rule.protocol }] : (rule.ports || []);
      const risky = list.some(p => p.protocol === 'tcp' && [...sshPorts].some(sp => portCovers(p.port, sp)));
      if (risky && b.acknowledgeSshRisk !== true) {
        throw httpErr(409, 'This rule keeps SSH reachable. Confirm that you understand you may lose SSH access.', 'ssh_lockout_risk');
      }
    }
    const zoneArg = `--zone=${z.name}`;
    const arg = rule.type === 'port' ? `--remove-port=${rule.port}/${rule.protocol}`
      : rule.type === 'service' ? `--remove-service=${rule.service}`
        : rule.type === 'rich' ? `--remove-rich-rule=${rule.rule}`
          : rule.type === 'forward' ? `--remove-forward-port=${rule.value}` : null;
    if (!arg) throw httpErr(400, 'This kind of rule cannot be removed here.');
    const inRuntime = rule.status !== 'pending';
    const inPermanent = rule.status !== 'temporary';
    await applyChange(inRuntime ? [zoneArg, arg] : null, inPermanent ? [zoneArg, arg] : null, 'remove the rule');
    return { zone: z.name, removed: id };
  }));

  // Make every temporary (runtime-only) rule permanent.
  app.post('/api/network/firewall/save', (req, res) => send(res, async () => {
    const r = await fw(['--runtime-to-permanent'], 30000);
    if (r.code !== 0) throw httpErr(400, firewallError(r, 'Could not save the firewall rules.'));
    return { saved: true };
  }));

  // Re-apply the saved (permanent) rules; temporary rules are dropped.
  app.post('/api/network/firewall/reload', (req, res) => send(res, async () => {
    const r = await fw(['--reload'], 60000);
    if (r.code !== 0) throw httpErr(400, firewallError(r, 'Could not reload the firewall.'));
    return { reloaded: true };
  }));
}

module.exports = {
  register,
  // exported for tests
  parseZones, parseRichRule, parseSs, parseDockerPorts, parseIpJson, parseServiceXml, nftFiltersInput,
  mergeZones, zoneVerdict, buildListening, validPort, validSource, commandSpec,
  _resetCaches: () => { serviceDefsCache = { at: 0, value: null }; },
};
