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
const IPT_SAVE_CMD = commandSpec(process.env.AGENT_IPTABLES_SAVE_CMD, 'iptables-save');
const IP6T_SAVE_CMD = commandSpec(process.env.AGENT_IP6TABLES_SAVE_CMD, 'ip6tables-save');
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

// ─── iptables / nftables rulesets (read-only) ───────────────────────────────
//
// When firewalld is not in charge, the agent reads the kernel's rules itself
// (`nft -j list ruleset`, `iptables-save`, `ip6tables-save`) into one model:
// chains of rules, each a list of conditions and a verdict. A port's verdict
// comes from walking the input-hook chains for the first packet of a new
// connection from an ordinary internet address. Conditions the model does not
// understand are followed both ways; if the two paths disagree the answer is
// "unknown", never a guess.

const PROTO_NUM = { 1: 'icmp', 2: 'igmp', 6: 'tcp', 17: 'udp', 33: 'dccp', 47: 'gre', 50: 'esp', 51: 'ah', 58: 'ipv6-icmp', 132: 'sctp', 136: 'udplite' };
const L4_PROTOS = new Set(['tcp', 'udp', 'sctp', 'dccp', 'udplite', 'icmp', 'icmpv6', 'ipv6-icmp', 'igmp', 'esp', 'ah', 'comp', 'gre']);
const PORT_NAMES = { ssh: 22, smtp: 25, domain: 53, http: 80, pop3: 110, imap: 143, https: 443, submissions: 465, submission: 587, imaps: 993, pop3s: 995, ntp: 123 };

function protoName(v) {
  const s = String(v).toLowerCase();
  if (/^\d+$/.test(s)) return PROTO_NUM[s] || s;
  if (s === 'icmpv6' || s === 'icmp6') return 'ipv6-icmp';
  return s;
}

function ipBig(addr, fam) {
  if (fam === 4) return addr.split('.').reduce((n, o) => (n << 8n) + BigInt(Number(o)), 0n);
  let a = addr;
  const v4 = a.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const n = ipBig(v4[1], 4);
    a = `${a.slice(0, -v4[1].length)}${(n >> 16n).toString(16)}:${(n & 0xffffn).toString(16)}`;
  }
  const dbl = a.indexOf('::');
  let groups;
  if (dbl === -1) groups = a.split(':');
  else {
    const head = a.slice(0, dbl) ? a.slice(0, dbl).split(':') : [];
    const tail = a.slice(dbl + 2) ? a.slice(dbl + 2).split(':') : [];
    groups = [...head, ...Array(Math.max(0, 8 - head.length - tail.length)).fill('0'), ...tail];
  }
  return groups.reduce((n, g) => (n << 16n) + BigInt(parseInt(g || '0', 16)), 0n);
}

// An address, CIDR or nft prefix/range → { family, lo, hi, text } (BigInt bounds).
function addrRange(v) {
  if (v && typeof v === 'object') {
    if (v.prefix) return addrRange(`${v.prefix.addr}/${v.prefix.len}`);
    if (Array.isArray(v.range)) {
      const a = addrRange(v.range[0]);
      const b = addrRange(v.range[1]);
      return a && b && a.family === b.family ? { family: a.family, lo: a.lo, hi: b.hi, text: `${a.text}-${b.text}` } : null;
    }
    return null;
  }
  const text = String(v ?? '').trim();
  const [rawAddr, len, extra] = text.split('/');
  const addr = rawAddr.replace(/%.*$/, '');
  const fam = net.isIP(addr);
  if (!fam || extra !== undefined) return null;
  const bits = fam === 4 ? 32 : 128;
  const prefix = len === undefined ? bits : (/^\d{1,3}$/.test(len) ? Number(len) : NaN);
  if (!(prefix >= 0 && prefix <= bits)) return null;
  const host = (1n << BigInt(bits - prefix)) - 1n;
  const lo = ipBig(addr, fam) & ~host;
  return { family: fam === 4 ? 'ipv4' : 'ipv6', lo, hi: lo | host, text: len === undefined || prefix === bits ? addr : `${addr}/${prefix}` };
}

const LOOPBACK4 = { family: 'ipv4', lo: 127n << 24n, hi: (128n << 24n) - 1n };
const LOOPBACK6 = { family: 'ipv6', lo: 1n, hi: 1n };
const rangeWithin = (inner, outer) => inner.family === outer.family && outer.lo <= inner.lo && inner.hi <= outer.hi;
const ifMatch = (pattern, name) => {
  const p = String(pattern);
  return p.endsWith('*') ? String(name).startsWith(p.slice(0, -1)) : p === name;
};

function portValue(v) {
  if (typeof v === 'number') return v;
  const s = String(v).trim().toLowerCase();
  if (/^\d{1,5}$/.test(s)) return Number(s);
  return PORT_NAMES[s] ?? null;
}

// "22", "8000:8100", "80,443,8000:8100", or nft values → [[lo, hi]], or null.
function portRanges(values) {
  const out = [];
  for (const v of values) {
    if (v && typeof v === 'object' && Array.isArray(v.range)) {
      const a = portValue(v.range[0]);
      const b = portValue(v.range[1]);
      if (a == null || b == null) return null;
      out.push([a, b]);
      continue;
    }
    for (const part of String(v).split(',')) {
      const [x, y] = part.split(/[:-]/);
      const a = portValue(x);
      const b = y === undefined ? a : portValue(y);
      if (a == null || b == null) return null;
      out.push([a, b]);
    }
  }
  return out;
}

// Does one condition hold for `pkt`? true | false | 'unknown' | 'rate'.
// pkt: { family, proto, port, iface, localAddrs: [range], source: null | range | { set } }
// A null source is an ordinary internet client: not in any listed range or set.
function condValue(c, pkt) {
  if (c.family && c.family !== pkt.family) return false;
  switch (c.k) {
    case 'iif': return c.neg !== c.values.some(v => ifMatch(v, pkt.iface));
    case 'family': return c.neg !== c.values.includes(pkt.family);
    case 'l4proto': return c.neg !== c.values.some(v => v === 'all' || v === pkt.proto);
    case 'l4implied': return c.proto === pkt.proto ? 'unknown' : false;
    case 'dport':
    case 'sport': {
      if (c.proto && c.proto !== 'th' && c.proto !== pkt.proto) return false;
      if (c.k === 'sport') return c.neg; // clients connect from ephemeral ports
      if (!c.ranges) return 'unknown';
      return c.neg !== c.ranges.some(([a, b]) => pkt.port >= a && pkt.port <= b);
    }
    case 'saddr': {
      let m = false;
      if (pkt.source && pkt.source.set) m = (c.sets || []).includes(pkt.source.set);
      else if (pkt.source) m = (c.ranges || []).some(r => rangeWithin(pkt.source, r));
      return c.neg !== m;
    }
    case 'daddr': {
      if (c.sets) return 'unknown';
      const mine = pkt.localAddrs.filter(a => a.family === pkt.family);
      if (!mine.length || !c.ranges) return 'unknown';
      return c.neg !== mine.some(a => c.ranges.some(r => rangeWithin(a, r)));
    }
    case 'ct': return c.neg !== c.values.includes('new');
    case 'addrtype': return c.neg !== c.values.includes('local');
    case 'srctype': return c.neg !== c.values.includes('unicast');
    case 'pkttype': return c.neg !== c.values.some(v => v === 'host' || v === 'unicast');
    case 'syn': return c.proto && c.proto !== pkt.proto ? false : !c.neg;
    case 'frag': return c.neg;
    case 'rate': return 'rate';
    default: return 'unknown';
  }
}

function ruleMatch(rule, pkt) {
  let unknown = false;
  for (const c of rule.conds) {
    const v = condValue(c, pkt);
    if (v === false) return false;
    // Rate limits and "recent" lists: ordinary traffic stays under them, so a
    // limited accept still accepts and a limited drop/jump does not fire.
    if (v === 'rate') { if (rule.verdict.kind !== 'accept') return false; continue; }
    if (v === 'unknown') unknown = true;
  }
  return unknown ? 'unknown' : true;
}

const chainKey = (family, table, name) => `${family}|${table}|${name}`;
const MAX_OUTCOMES = 256;

// Outcomes of running `chain` from rule `start`: { v: accept|drop|end|unknown, chain, rule, doubt }.
// 'end' means the chain returned (fell off its end or hit `return`).
function runChain(model, chain, pkt, start = 0, depth = 0) {
  if (depth > 40 || ++pkt.steps.n > 20000) return [{ v: 'unknown', chain, rule: null }];
  for (let i = start; i < chain.rules.length; i++) {
    const rule = chain.rules[i];
    if (rule.verdict.kind === 'none') continue; // logging, counters, marks: never decide
    const m = ruleMatch(rule, pkt);
    if (m === false) continue;
    const taken = applyVerdict(model, chain, i, pkt, depth, rule.verdict);
    if (m === true) return taken;
    const skipped = runChain(model, chain, pkt, i + 1, depth);
    const doubt = { chain, rule };
    const all = [...taken, ...skipped].map(o => (o.doubt ? o : { ...o, doubt }));
    return all.length > MAX_OUTCOMES ? [{ v: 'unknown', chain, rule: null, doubt }] : all;
  }
  return [{ v: 'end', chain, rule: null }];
}

function applyVerdict(model, chain, i, pkt, depth, vd) {
  const rule = chain.rules[i];
  switch (vd.kind) {
    case 'accept': return [{ v: 'accept', chain, rule }];
    case 'drop':
    case 'reject': return [{ v: 'drop', chain, rule }];
    case 'return': return [{ v: 'end', chain, rule }];
    case 'none': return runChain(model, chain, pkt, i + 1, depth);
    case 'jump':
    case 'goto': {
      const target = model.chains.get(chainKey(chain.family, chain.table, vd.target));
      if (!target) return [{ v: 'unknown', chain, rule, doubt: { chain, rule } }];
      const sub = runChain(model, target, pkt, 0, depth + 1);
      // Remember the jumps taken, to name the rule that picked this port.
      const out = sub.filter(o => o.v !== 'end').map(o => ({ ...o, path: [{ chain, rule }, ...(o.path || [])] }));
      if (out.length < sub.length) {
        if (vd.kind === 'jump') out.push(...runChain(model, chain, pkt, i + 1, depth));
        else out.push({ v: 'end', chain, rule: null });
      }
      return out;
    }
    case 'vmap': {
      for (const e of vd.entries) {
        const m = condValue(e.cond, pkt);
        if (m === true) return applyVerdict(model, chain, i, pkt, depth, e.verdict);
        if (m !== false) return [{ v: 'unknown', chain, rule, doubt: { chain, rule } }];
      }
      return runChain(model, chain, pkt, i + 1, depth);
    }
    default: return [{ v: 'unknown', chain, rule, doubt: { chain, rule } }];
  }
}

const appliesTo = (chainFamily, family) => chainFamily === 'inet' || (chainFamily === 'ip' ? family === 'ipv4' : chainFamily === 'ip6' && family === 'ipv6');
const isPortRule = rule => Boolean(rule && rule.conds.some(c => c.k === 'dport' && !c.neg));
// The rule to show for an outcome: the deciding rule if it names a port,
// else the last port-specific jump that led to it (ufw's per-port chains).
const portEntry = o => (isPortRule(o.rule) ? o : [...(o.path || [])].reverse().find(p => isPortRule(p.rule)) || null);

function describe(o) {
  if (!o) return null;
  return {
    chain: o.chain ? o.chain.name : null,
    table: o.chain ? o.chain.table : null,
    family: o.chain ? o.chain.family : null,
    origin: o.chain ? o.chain.origin : null,
    rule: o.rule ? o.rule.text : null,
    ...(o.policy ? { policy: o.chain.policy } : {}),
  };
}

// The first packet of a new connection through every input-hook chain, in
// priority order: a drop anywhere is final, an accept moves on to the next chain.
function evaluatePacket(model, pkt) {
  let doubt = null;
  let accepted = null;
  let score = -1;
  for (const chain of model.inputChains) {
    if (!appliesTo(chain.family, pkt.family)) continue;
    const outs = runChain(model, chain, { ...pkt, steps: { n: 0 } }).map(o => (o.v === 'end'
      ? { ...o, v: chain.policy === 'drop' ? 'drop' : 'accept', rule: null, policy: true } : o));
    if (outs.every(o => o.v === 'drop')) return { state: 'blocked', via: describe(outs.find(o => o.rule) || outs[0]) };
    if (outs.every(o => o.v === 'accept')) {
      const entry = outs.map(portEntry).find(Boolean);
      const pick = entry || outs.find(o => o.rule) || outs[0];
      const s = entry ? 2 : pick.rule ? 1 : 0;
      if (s > score) { accepted = pick; score = s; }
      continue;
    }
    if (!doubt) {
      const o = outs.find(x => x.doubt) || outs.find(x => x.v === 'unknown') || outs[0];
      doubt = o.doubt || o;
    }
  }
  if (doubt) return { state: 'unknown', via: describe(doubt) };
  return { state: 'open', via: accepted ? describe(accepted) : { type: 'nofilter' } };
}

// Per-interface verdict for one listening port. Blocked ports are re-checked
// from each address range that some accept rule names, to find "only from X".
function rulesVerdict(model, iface, row, families) {
  const results = families.map(family => {
    const pkt = {
      family, proto: row.protocol, port: row.port, iface: iface.name, source: null,
      localAddrs: iface.addresses.map(a => addrRange(a.address)).filter(Boolean),
    };
    let r = evaluatePacket(model, pkt);
    if (r.state === 'blocked') {
      const allowed = [];
      for (const src of model.probeSources) {
        if (src.family && src.family !== family) continue;
        const p = evaluatePacket(model, { ...pkt, source: src });
        if (p.state === 'open') allowed.push({ src, via: p.via });
      }
      if (allowed.length) r = { state: 'limited', via: { ...allowed[0].via, source: allowed.map(a => a.src.text).join(', ') } };
    }
    return r;
  });
  const pick = s => results.find(r => r.state === s);
  return pick('open') || pick('limited') || pick('unknown') || results[0] || { state: 'blocked' };
}

// ── nftables JSON (`nft -j list ruleset`) ──

function nftFlatValues(right, sets, family, table) {
  if (right === null || right === undefined) return [];
  if (Array.isArray(right)) return right.flatMap(v => nftFlatValues(v, sets, family, table));
  if (typeof right === 'string' && right.startsWith('@')) {
    const s = sets.get(chainKey(family, table, right.slice(1)));
    return s ? nftFlatValues(s.elem || [], sets, family, table) : null;
  }
  if (typeof right === 'object') {
    if (Array.isArray(right.set)) return nftFlatValues(right.set, sets, family, table);
    if (right.elem && typeof right.elem === 'object' && 'val' in right.elem) return nftFlatValues(right.elem.val, sets, family, table);
    if (right.prefix || right.range) return [right];
    return null;
  }
  return [right];
}

const UNKNOWN = { k: 'unknown' };

function nftCond(m, sets, family, table) {
  const op = m.op || '==';
  const neg = op === '!=';
  const left = m.left || {};
  const vals = nftFlatValues(m.right, sets, family, table);
  const cmp = ['==', '!=', 'in'].includes(op);
  if (vals && vals.some(v => v === null)) return UNKNOWN;
  if (left.meta) {
    if (!cmp || !vals) return UNKNOWN;
    const key = left.meta.key;
    if (key === 'iifname' || key === 'iif') return { k: 'iif', values: vals.map(String), neg };
    if (key === 'l4proto') return { k: 'l4proto', values: vals.map(protoName), neg };
    if (key === 'nfproto') return { k: 'family', values: vals.map(String), neg };
    if (key === 'pkttype') return { k: 'pkttype', values: vals.map(String), neg };
    return UNKNOWN;
  }
  if (left.payload) {
    const { protocol, field } = left.payload;
    if (protocol === 'ip' || protocol === 'ip6') {
      const fam = protocol === 'ip' ? 'ipv4' : 'ipv6';
      if ((field === 'saddr' || field === 'daddr') && cmp && vals) {
        const ranges = vals.map(addrRange);
        if (ranges.some(r => !r)) return { k: 'unknown', family: fam };
        return { k: field, family: fam, ranges, neg };
      }
      if ((field === 'protocol' || field === 'nexthdr') && cmp && vals) return { k: 'l4proto', family: fam, values: vals.map(protoName), neg };
      return { k: 'unknown', family: fam };
    }
    if (field === 'dport' || field === 'sport') {
      const proto = protocol === 'th' ? 'th' : protoName(protocol);
      if (vals && vals.length === 1 && ['<', '>', '<=', '>='].includes(op)) {
        const n = portValue(vals[0]);
        if (n == null) return { k: field, proto, ranges: null, neg: false };
        const r = op === '<' ? [0, n - 1] : op === '<=' ? [0, n] : op === '>' ? [n + 1, 65535] : [n, 65535];
        return { k: field, proto, ranges: [r], neg: false };
      }
      return { k: field, proto, ranges: cmp && vals ? portRanges(vals) : null, neg };
    }
    if (L4_PROTOS.has(protocol)) return { k: 'l4implied', proto: protoName(protocol) };
    return UNKNOWN;
  }
  if (left.ct && left.ct.key === 'state' && cmp && vals) return { k: 'ct', values: vals.map(v => String(v).toLowerCase()), neg };
  if (left.fib && left.fib.result === 'type' && (left.fib.flags || []).includes('daddr') && cmp && vals) {
    return { k: 'addrtype', values: vals.map(v => String(v).toLowerCase()), neg };
  }
  if (Array.isArray(left['&'])) {
    const p = left['&'][0] && left['&'][0].payload;
    if (p && p.protocol === 'tcp' && p.field === 'flags' && vals && vals.length === 1 && vals[0] === 'syn' && op !== '!=') return { k: 'syn', proto: 'tcp', neg: false };
    if (p && L4_PROTOS.has(p.protocol)) return { k: 'l4implied', proto: protoName(p.protocol) };
  }
  return UNKNOWN;
}

function nftVerdict(v) {
  if (!v || typeof v !== 'object') return null;
  if ('accept' in v) return { kind: 'accept' };
  if ('drop' in v) return { kind: 'drop' };
  if ('reject' in v) return { kind: 'reject' };
  if ('return' in v) return { kind: 'return' };
  if ('continue' in v) return { kind: 'none' };
  if (v.jump) return { kind: 'jump', target: v.jump.target };
  if (v.goto) return { kind: 'goto', target: v.goto.target };
  if ('queue' in v) return { kind: 'unknown' };
  return null;
}

const NFT_NON_TERMINAL = new Set(['counter', 'log', 'mangle', 'notrack', 'set', 'map', 'dup', 'ct helper', 'ct timeout', 'ct expectation',
  'flow', 'meter', 'synproxy', 'tproxy', 'secmark', 'snat', 'dnat', 'masquerade', 'redirect', 'fwd', 'xt']);
const RATE_XT = new Set(['limit', 'hashlimit', 'recent', 'connlimit', 'quota']);
const LOG_TARGETS = new Set(['LOG', 'NFLOG', 'ULOG', 'MARK', 'CONNMARK', 'CT', 'TRACE', 'NOTRACK', 'AUDIT', 'CLASSIFY', 'DSCP', 'TOS', 'TTL', 'HL',
  'TCPMSS', 'SET', 'CHECKSUM', 'TEE', 'LED', 'SECMARK', 'CONNSECMARK', 'IDLETIMER', 'RATEEST', 'TCPOPTSTRIP']);

// Readable text for an nft JSON expression (display only).
function nftText(e) {
  const k = Object.keys(e || {})[0];
  const v = e && e[k];
  const val = r => {
    if (r === null || r === undefined) return '';
    if (Array.isArray(r)) return r.map(val).join(',');
    if (typeof r !== 'object') return typeof r === 'string' && !r.startsWith('@') && !/^[\w.:/-]+$/.test(r) ? JSON.stringify(r) : String(r);
    if (r.set) return `{ ${r.set.map(x => (Array.isArray(x) ? `${val(x[0])} : ${val(x[1])}` : val(x))).join(', ')} }`;
    if (r.prefix) return `${r.prefix.addr}/${r.prefix.len}`;
    if (r.range) return `${val(r.range[0])}-${val(r.range[1])}`;
    if (r.meta) return r.meta.key === 'iifname' || r.meta.key === 'oifname' || r.meta.key === 'iif' || r.meta.key === 'oif' ? r.meta.key : `meta ${r.meta.key}`;
    if (r.payload) return `${r.payload.protocol} ${r.payload.field}`;
    if (r.ct) return `ct ${r.ct.key}`;
    if (r.fib) return `fib ${(r.fib.flags || []).join(' . ')} ${r.fib.result}`;
    if (r['&']) return `${val(r['&'][0])} & ${val(r['&'][1])}`;
    if (r.elem) return val(r.elem.val);
    const vd = nftVerdict(r);
    if (vd) return vd.target ? `${vd.kind} ${vd.target}` : vd.kind === 'none' ? 'continue' : vd.kind;
    return Object.keys(r)[0] || '';
  };
  if (k === 'match') {
    const left = val(v.left);
    const right = (v.left && v.left.meta && /^(iif|oif)name$/.test(v.left.meta.key) && typeof v.right === 'string') ? JSON.stringify(v.right) : val(v.right);
    return `${left} ${v.op === '==' || v.op === 'in' ? '' : `${v.op} `}${right}`;
  }
  if (k === 'counter') return '';
  if (k === 'log') return v && v.prefix ? `log prefix ${JSON.stringify(v.prefix)}` : 'log';
  if (k === 'limit') return v ? `limit rate ${v.inv ? 'over ' : ''}${v.rate}/${v.per}` : 'limit';
  if (k === 'reject') return v && v.expr ? `reject with ${v.type || 'icmp'} ${v.expr}` : 'reject';
  if (k === 'vmap') return `${val(v.key)} vmap ${val(v.data)}`;
  if (k === 'xt') return v ? `xt ${v.type} "${v.name}"` : 'xt';
  const vd = nftVerdict(e);
  if (vd) return vd.target ? `${vd.kind} ${vd.target}` : vd.kind === 'none' ? 'continue' : vd.kind;
  return k || '';
}

function nftRule(r, sets) {
  const conds = [];
  let verdict = null;
  for (const e of r.expr || []) {
    const k = Object.keys(e || {})[0];
    const v = e[k];
    if (verdict) break;
    if (k === 'match') { conds.push(nftCond(v, sets, r.family, r.table)); continue; }
    if (k === 'limit' || k === 'quota') { conds.push({ k: 'rate' }); continue; }
    if (k === 'xt') {
      if (!v) { conds.push(UNKNOWN); continue; }
      if (v.type === 'target') {
        const t = String(v.name || '').toUpperCase();
        if (t === 'ACCEPT') verdict = { kind: 'accept' };
        else if (t === 'DROP') verdict = { kind: 'drop' };
        else if (t === 'REJECT') verdict = { kind: 'reject' };
        else if (!LOG_TARGETS.has(t)) verdict = { kind: 'unknown' };
        continue;
      }
      if (v.name === 'comment') continue;
      conds.push(RATE_XT.has(v.name) ? { k: 'rate' } : UNKNOWN);
      continue;
    }
    if (k === 'vmap') {
      const entries = [];
      let pairs = null;
      if (v.data && Array.isArray(v.data.set)) pairs = v.data.set;
      else if (typeof v.data === 'string' && v.data.startsWith('@')) {
        const named = sets.get(chainKey(r.family, r.table, v.data.slice(1)));
        pairs = named && Array.isArray(named.elem) ? named.elem : null;
      }
      if (!pairs) { verdict = { kind: 'unknown' }; continue; }
      for (const p of pairs) {
        const pair = Array.isArray(p) && p.length === 2 ? p : null;
        const vd = pair && nftVerdict(pair[1]);
        if (!vd) { entries.length = 0; break; }
        entries.push({ cond: nftCond({ op: '==', left: v.key, right: pair[0] }, sets, r.family, r.table), verdict: vd });
      }
      verdict = entries.length ? { kind: 'vmap', entries } : { kind: 'unknown' };
      continue;
    }
    const vd = nftVerdict(e);
    if (vd) { verdict = vd; continue; }
    if (NFT_NON_TERMINAL.has(k)) continue;
    conds.push(UNKNOWN);
  }
  const text = (r.expr || []).map(nftText).filter(Boolean).join(' ') + (r.comment ? ` comment ${JSON.stringify(r.comment)}` : '');
  return { conds, verdict: verdict || { kind: 'none' }, text: text.trim() || '(empty rule)', handle: r.handle };
}

function parseNftJson(text) {
  let doc;
  try { doc = JSON.parse(text); } catch { return null; }
  const items = doc && Array.isArray(doc.nftables) ? doc.nftables : null;
  if (!items) return null;
  const sets = new Map();
  const byKey = new Map();
  const chains = [];
  const tables = [];
  for (const it of items) {
    const s = it.set || it.map;
    if (s) sets.set(chainKey(s.family, s.table, s.name), s);
    if (it.table) tables.push({ family: it.table.family, name: it.table.name });
  }
  for (const it of items) {
    if (!it.chain) continue;
    const c = it.chain;
    const prio = typeof c.prio === 'number' ? c.prio : Number(c.prio);
    const ch = {
      family: c.family, table: c.table, name: c.name, hook: c.hook || null, type: c.type || null,
      priority: Number.isFinite(prio) ? prio : 0, policy: c.hook ? (c.policy || 'accept') : null, rules: [], origin: 'nftables',
    };
    chains.push(ch);
    byKey.set(chainKey(c.family, c.table, c.name), ch);
  }
  for (const it of items) {
    if (!it.rule) continue;
    const ch = byKey.get(chainKey(it.rule.family, it.rule.table, it.rule.chain));
    if (ch) ch.rules.push(nftRule(it.rule, sets));
  }
  return { chains, tables };
}

// ── iptables-save / ip6tables-save ──

function tokenize(line) {
  const out = [];
  const re = /"((?:[^"\\]|\\.)*)"|(\S+)/g;
  let m;
  while ((m = re.exec(line))) out.push(m[1] !== undefined ? m[1].replace(/\\(.)/g, '$1') : m[2]);
  return out;
}

const IPT_PRIORITY = { raw: -300, mangle: -150, filter: 0, security: 50 };
const NO_ARG = new Set(['--syn', '--set', '--update', '--rcheck', '--remove', '--rsource', '--rdest', '--rttl', '--reap', '--log-tcp-sequence',
  '--log-tcp-options', '--log-ip-options', '--log-uid', '--log-macdecode', '-f', '--fragment', '--limit-iface-in', '--limit-iface-out',
  '--connlimit-saddr', '--connlimit-daddr', '--return-nomatch', '--update-counters', '--update-subcounters', '--no-match-subcounters']);
const TWO_ARG = new Set(['--tcp-flags', '--match-set']);

function iptRule(t, family, text) {
  const fam = family === 'ip' ? 'ipv4' : 'ipv6';
  const conds = [];
  let verdict = { kind: 'none' };
  let proto = null;
  let neg = false;
  let target = false;
  let rate = false;
  const addRate = () => { if (!rate) { rate = true; conds.push({ k: 'rate' }); } };
  for (let i = 0; i < t.length; i++) {
    const tok = t[i];
    if (tok === '!') { neg = true; continue; }
    const arity = NO_ARG.has(tok) ? 0 : TWO_ARG.has(tok) ? 2 : 1;
    const args = t.slice(i + 1, i + 1 + arity);
    let used = arity;
    const n = neg;
    neg = false;
    if (target) {
      // Target options (--reject-with, --log-prefix, ...): skip with their values.
      if (!tok.startsWith('-')) continue;
      used = NO_ARG.has(tok) ? 0 : 1;
    } else if (tok === '-i' || tok === '--in-interface') conds.push({ k: 'iif', values: [args[0].replace(/\+$/, '*')], neg: n });
    else if (tok === '-o' || tok === '--out-interface') { /* never set on input */ }
    else if (tok === '-s' || tok === '--source' || tok === '--src' || tok === '-d' || tok === '--destination' || tok === '--dst') {
      const ranges = String(args[0]).split(',').map(addrRange);
      const k = tok.startsWith('-s') || tok === '--source' || tok === '--src' ? 'saddr' : 'daddr';
      conds.push(ranges.some(r => !r) ? UNKNOWN : { k, family: fam, ranges, neg: n });
    } else if (tok === '--src-range' || tok === '--dst-range') {
      const [a, b] = String(args[0]).split('-');
      const r = addrRange({ range: [a, b] });
      conds.push(r ? { k: tok === '--src-range' ? 'saddr' : 'daddr', family: fam, ranges: [r], neg: n } : UNKNOWN);
    } else if (tok === '-p' || tok === '--protocol') {
      const p = protoName(args[0]);
      if (!n) proto = p;
      conds.push({ k: 'l4proto', values: [p], neg: n });
    } else if (tok === '-m' || tok === '--match') {
      if (['limit', 'hashlimit', 'connlimit'].includes(args[0])) addRate();
    } else if (tok === '--dport' || tok === '--destination-port' || tok === '--dports' || tok === '--destination-ports' || tok === '--ports') {
      conds.push({ k: 'dport', proto, ranges: portRanges([args[0]]), neg: n });
    } else if (tok === '--sport' || tok === '--source-port' || tok === '--sports' || tok === '--source-ports') {
      conds.push({ k: 'sport', proto, ranges: portRanges([args[0]]), neg: n });
    } else if (tok === '--state' || tok === '--ctstate') conds.push({ k: 'ct', values: String(args[0]).toLowerCase().split(','), neg: n });
    else if (tok === '--dst-type') conds.push({ k: 'addrtype', values: String(args[0]).toLowerCase().split(','), neg: n });
    else if (tok === '--src-type') conds.push({ k: 'srctype', values: String(args[0]).toLowerCase().split(','), neg: n });
    else if (tok === '--pkt-type') conds.push({ k: 'pkttype', values: [String(args[0]).toLowerCase()], neg: n });
    else if (tok === '--syn') conds.push({ k: 'syn', neg: n });
    else if (tok === '--tcp-flags') conds.push(String(args[1]).toUpperCase() === 'SYN' && /SYN/i.test(args[0]) && /ACK/i.test(args[0]) ? { k: 'syn', neg: n } : UNKNOWN);
    else if (tok === '-f' || tok === '--fragment') conds.push({ k: 'frag', neg: n });
    else if (tok === '--match-set') conds.push(args[1] === 'src' ? { k: 'saddr', sets: [args[0]], neg: n } : UNKNOWN);
    else if (tok === '--mac-source') conds.push({ k: 'saddr', sets: [`MAC ${args[0]}`], neg: n });
    else if (tok === '--update' || tok === '--rcheck' || tok === '--remove') addRate();
    else if (['--set', '--rsource', '--rdest', '--rttl', '--reap'].includes(tok)) { /* recent: bookkeeping only */ }
    else if (tok === '-j' || tok === '--jump' || tok === '-g' || tok === '--goto') {
      const name = String(args[0]);
      const up = name.toUpperCase();
      if (tok === '-g' || tok === '--goto') verdict = { kind: 'goto', target: name };
      else if (up === 'ACCEPT') verdict = { kind: 'accept' };
      else if (up === 'DROP') verdict = { kind: 'drop' };
      else if (up === 'REJECT') verdict = { kind: 'reject' };
      else if (up === 'RETURN') verdict = { kind: 'return' };
      else if (LOG_TARGETS.has(name)) verdict = { kind: 'none' };
      else if (['QUEUE', 'NFQUEUE', 'DNAT', 'SNAT', 'MASQUERADE', 'REDIRECT', 'TPROXY', 'SYNPROXY'].includes(name)) verdict = { kind: 'unknown' };
      else verdict = { kind: 'jump', target: name };
      target = true;
    } else if (/^--(comment|icmp-type|icmpv6-type|limit|limit-burst|hashlimit-|seconds|hitcount|name|mask|connlimit-|log-|reject-with)/.test(tok)) {
      /* options that do not change the verdict for a first packet */
      if (tok === '--icmp-type' || tok === '--icmpv6-type') used = 1;
    } else if (tok === '-c') used = 2;
    else if (tok.startsWith('-')) {
      // Unknown option: consume its values and admit we cannot evaluate it.
      used = 0;
      while (t[i + 1 + used] !== undefined && !t[i + 1 + used].startsWith('-') && t[i + 1 + used] !== '!') used++;
      conds.push(UNKNOWN);
    } else used = 0;
    i += used;
  }
  return { conds, verdict, text };
}

function parseIptablesSave(text, family) {
  const s = String(text || '');
  const header = (s.match(/^# Generated by (.*)$/m) || [])[1] || '';
  const chains = [];
  const tables = [];
  let table = null;
  let byName = null;
  for (const raw of s.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    if (line.startsWith('*')) { table = line.slice(1).trim(); byName = new Map(); tables.push(table); continue; }
    if (line === 'COMMIT') { table = null; continue; }
    if (!table) continue;
    if (line.startsWith(':')) {
      const m = line.match(/^:(\S+)\s+(\S+)/);
      if (!m) continue;
      const builtin = m[2] !== '-';
      const ch = {
        family, table, name: m[1], hook: builtin ? m[1].toLowerCase() : null, type: table === 'nat' ? 'nat' : 'filter',
        priority: IPT_PRIORITY[table] ?? 0, policy: builtin ? m[2].toLowerCase() : null, rules: [], origin: 'iptables',
      };
      chains.push(ch);
      byName.set(m[1], ch);
      continue;
    }
    const a = line.match(/^(?:\[\d+:\d+\]\s+)?-A\s+(\S+)\s*(.*)$/);
    if (a && byName.has(a[1])) byName.get(a[1]).rules.push(iptRule(tokenize(a[2]), family, a[2]));
  }
  return { family, chains, tables, header, nftBackend: /nf_tables|nft/i.test(header) };
}

// One model from everything that was readable. iptables-save is preferred for
// the tables it prints (with the nf_tables backend nft shows the same tables,
// sometimes as opaque xt expressions).
function buildRuleset({ nft, ipt4, ipt6 }) {
  const chains = new Map();
  const add = c => chains.set(chainKey(c.family, c.table, c.name), c);
  const ipt = [ipt4, ipt6].filter(x => x && x.chains.length);
  for (const x of ipt) for (const c of x.chains) add(c);
  if (nft) {
    for (const c of nft.chains) {
      const same = ipt.find(x => x.family === c.family && x.tables.includes(c.table));
      if (same) {
        const names = new Set(same.chains.filter(k => k.table === c.table).map(k => k.name));
        const nftNames = nft.chains.filter(k => k.family === c.family && k.table === c.table).map(k => k.name);
        if (same.nftBackend || nftNames.every(nm => names.has(nm))) continue;
      }
      add(c);
    }
  }
  const inputChains = [...chains.values()]
    .filter(c => c.hook === 'input' && c.type !== 'nat' && c.type !== 'route' && ['ip', 'ip6', 'inet'].includes(c.family))
    .sort((a, b) => a.priority - b.priority);

  // Chains reachable from the input hook, in the order a packet meets them.
  const reachable = [];
  const seen = new Set();
  for (const base of inputChains) {
    const queue = [base];
    while (queue.length) {
      const c = queue.shift();
      const key = chainKey(c.family, c.table, c.name);
      if (seen.has(key)) continue;
      seen.add(key);
      reachable.push(c);
      for (const r of c.rules) {
        const vds = r.verdict.kind === 'vmap' ? r.verdict.entries.map(e => e.verdict) : [r.verdict];
        for (const vd of vds) {
          if (vd.target) { const t = chains.get(chainKey(c.family, c.table, vd.target)); if (t) queue.push(t); }
        }
      }
    }
  }

  // Address ranges that accept rules name: blocked ports are re-checked from these.
  const probes = new Map();
  for (const c of reachable) {
    for (const r of c.rules) {
      const allows = ['accept', 'jump', 'goto'].includes(r.verdict.kind);
      const denies = ['drop', 'reject'].includes(r.verdict.kind);
      for (const cond of r.conds) {
        if (cond.k !== 'saddr' || !(allows ? !cond.neg : denies && cond.neg)) continue;
        for (const rg of cond.ranges || []) {
          if (rangeWithin(rg, LOOPBACK4) || rangeWithin(rg, LOOPBACK6)) continue;
          if (rg.hi - rg.lo === (rg.family === 'ipv4' ? (1n << 32n) - 1n : (1n << 128n) - 1n)) continue;
          if (!probes.has(rg.text)) probes.set(rg.text, rg);
        }
        for (const s of cond.sets || []) if (!probes.has(`set:${s}`)) probes.set(`set:${s}`, { set: s, text: s.startsWith('MAC ') ? s : `addresses in the ${s} set` });
      }
    }
  }
  return { chains, inputChains, reachable, probeSources: [...probes.values()].slice(0, 24) };
}

const ACTIONS = { accept: 'accept', drop: 'drop', reject: 'reject', jump: 'jump', goto: 'goto', return: 'return', none: 'none', vmap: 'map' };

function rulesetForDisplay(model) {
  return model.reachable
    .filter(c => model.inputChains.includes(c) || c.rules.length)
    .map(c => ({
      id: chainKey(c.family, c.table, c.name),
      family: c.family, table: c.table, name: c.name, origin: c.origin,
      base: model.inputChains.includes(c), policy: c.policy, priority: c.priority,
      total: c.rules.length,
      rules: c.rules.slice(0, 300).map((r, i) => ({ n: i + 1, text: r.text, action: ACTIONS[r.verdict.kind] || 'other', target: r.verdict.target || null })),
    }));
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

// firewallMode: 'firewalld' (zones decide), 'rules' (iptables/nftables rules
// read by the agent decide, through `ruleset`), 'none' (nothing filters: every
// bound port is reachable) or 'unknown' (the rules could not be read).
function buildListening(sockets, interfaces, zones, defaultZone, dockerPorts, firewallMode = 'firewalld', ruleset = null) {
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
    const families = new Map(); // interface → IP families the socket accepts there
    const reach = (i, fams) => {
      ifaces.set(i.name, i);
      const set = families.get(i.name) || new Set();
      for (const f of fams) set.add(f);
      families.set(i.name, set);
    };
    let local = true;
    for (const a of row.addresses) {
      if (isLoopbackAddr(a.address) || a.device === 'lo') continue;
      local = false;
      // 0.0.0.0 is IPv4 only; [::] and * also take IPv4 (dual-stack sockets).
      const fams = a.address === '0.0.0.0' ? ['ipv4'] : isWildcard(a.address) ? ['ipv4', 'ipv6']
        : net.isIPv4(a.address) || /^::ffff:/i.test(a.address) ? ['ipv4'] : ['ipv6'];
      if (isWildcard(a.address)) {
        for (const i of reachableIfaces) if (!a.device || a.device === i.name) reach(i, fams);
      } else {
        const owner = addrOwner.get(a.address.toLowerCase()) || (a.device ? interfaces.find(i => i.name === a.device) : null);
        if (owner && owner.kind !== 'loopback') reach(owner, fams);
      }
    }
    const bypass = row.process === 'docker-proxy';
    const exposure = [];
    for (const i of ifaces.values()) {
      const zone = zoneByIface.get(i.name) || defZone;
      let verdict;
      if (firewallMode === 'rules') {
        // Only the families this interface has a usable address in.
        const has = new Set(i.addresses.filter(x => x.scope !== 'link').map(x => x.family));
        const want = [...families.get(i.name)];
        const fams = want.filter(f => has.has(f));
        verdict = rulesVerdict(ruleset, i, row, fams.length ? fams : want);
      } else {
        verdict = firewallMode === 'none' ? { state: 'open', via: { type: 'nofirewall' } }
          : firewallMode === 'unknown' ? { state: 'unknown' }
            : zoneVerdict(zone, row.port, row.protocol);
      }
      if (verdict.state === 'blocked' && firewallMode === 'firewalld') {
        for (const sz of sourceZones) {
          const v = zoneVerdict(sz, row.port, row.protocol);
          if (v.state !== 'blocked') { verdict = { state: 'limited', via: { ...(v.via || {}), zone: sz.name, source: sz.sources.join(', ') } }; break; }
        }
      }
      exposure.push({
        interface: i.name, kind: i.kind,
        zone: firewallMode === 'firewalld' && zone ? zone.name : null, zoneImplicit: firewallMode === 'firewalld' && !zoneByIface.has(i.name),
        ...verdict,
      });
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
  // hand-written iptables/nftables rules such as Oracle Cloud's images). The
  // agent reads those rules (read-only) so each port gets a real verdict. Only
  // claim "nothing filters" when the ruleset was read and proves it.
  async function readOtherFirewall() {
    let ufw = false;
    try {
      const u = await runCmd(UFW_CMD, ['status'], 10000);
      ufw = u.code === 0 && /Status:\s*active/i.test(u.stdout);
    } catch {}
    const out = (spec, args) => runCmd(spec, args, 15000).then(r => (r.code === 0 ? r.stdout : null), () => null);
    const [nftJson, ipt4Text, ipt6Text] = await Promise.all([
      out(NFT_CMD, ['-j', 'list', 'ruleset']), out(IPT_SAVE_CMD, []), out(IP6T_SAVE_CMD, []),
    ]);
    const nft = nftJson != null ? parseNftJson(nftJson) : null;
    const ipt4 = ipt4Text != null ? parseIptablesSave(ipt4Text, 'ip') : null;
    const ipt6 = ipt6Text != null ? parseIptablesSave(ipt6Text, 'ip6') : null;
    if (!nft && !(ipt4 && ipt4.chains.length) && !(ipt6 && ipt6.chains.length)) {
      // Nothing structured: fall back to spotting filtering chains in nft's text.
      if (ufw) return { state: 'filtering', tool: 'ufw' };
      try {
        const n = await runCmd(NFT_CMD, ['list', 'ruleset'], 15000);
        if (n.code !== 0) return { state: 'unchecked', tool: null };
        const chains = nftFiltersInput(n.stdout);
        return chains.length ? { state: 'filtering', tool: 'nftables', chains } : { state: 'clear', tool: null };
      } catch { return { state: 'unchecked', tool: null }; }
    }
    const model = buildRuleset({ nft, ipt4, ipt6 });
    const chains = [...new Set(model.inputChains
      .filter(c => c.policy === 'drop' || c.rules.some(r => r.verdict.kind === 'drop' || r.verdict.kind === 'reject'))
      .map(c => c.name))];
    const tool = ufw ? 'ufw'
      : model.inputChains.some(c => c.origin === 'iptables' && (c.rules.length || c.policy === 'drop')) ? 'iptables' : 'nftables';
    return { state: chains.length || ufw ? 'filtering' : 'clear', tool, chains, rules: rulesetForDisplay(model), model };
  }

  async function overview() {
    const [firewall, sock, ifs, dockerPorts] = await Promise.all([readFirewall(), readSockets(), readInterfaces(), readDockerPorts()]);
    const zones = firewall.zones || [];
    let mode = 'firewalld';
    let ruleset = null;
    if (!firewall.running) {
      const other = firewall.canManage === false ? { state: 'unchecked', tool: null } : await readOtherFirewall();
      ruleset = other.model || null;
      delete other.model;
      firewall.other = other;
      mode = ruleset ? 'rules' : other.state === 'clear' ? 'none' : 'unknown';
    }
    const listening = buildListening(sock.sockets, ifs.interfaces, zones, firewall.defaultZone, dockerPorts, mode, ruleset);
    // A jumped-to chain can filter even when no input chain drops on its own.
    if (ruleset && firewall.other.state === 'clear' && listening.some(l => l.exposure.some(e => e.state !== 'open'))) {
      firewall.other.state = 'filtering';
    }
    const sshPorts = new Set([22, ...listening.filter(l => l.process === 'sshd' && l.protocol === 'tcp').map(l => l.port)]);

    // Which zone each interface is in (explicit, or the default zone).
    const interfaces = ifs.interfaces.map(i => {
      const z = zones.find(zz => zz.active && zz.interfaces.includes(i.name));
      if (!firewall.running) return { ...i, zone: null, zoneImplicit: false };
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
  parseNftJson, parseIptablesSave, buildRuleset, evaluatePacket, rulesVerdict, rulesetForDisplay, addrRange,
  _resetCaches: () => { serviceDefsCache = { at: 0, value: null }; },
};
