// Networking module: parsers, exposure analysis and the firewall API, driven
// against an in-memory firewalld simulation (no real firewall is touched).
'use strict';
const { test, beforeEach, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const express = require('express');

const svcDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fw-services-'));
fs.writeFileSync(path.join(svcDir, 'ssh.xml'), '<?xml version="1.0"?><service><short>SSH</short><port protocol="tcp" port="22"/></service>');
fs.writeFileSync(path.join(svcDir, 'http.xml'), '<?xml version="1.0"?><service><short>WWW (HTTP)</short><port protocol="tcp" port="80"/></service>');
fs.writeFileSync(path.join(svcDir, 'cockpit.xml'), '<?xml version="1.0"?><service><short>Cockpit</short><port protocol="tcp" port="9090"/></service>');
fs.writeFileSync(path.join(svcDir, 'dhcpv6-client.xml'), '<?xml version="1.0"?><service><short>DHCPv6 Client</short><port protocol="udp" port="546"/></service>');
process.env.AGENT_FIREWALLD_SERVICE_DIRS = svcDir;

const network = require('../network');

// ─── Real-format fixtures ────────────────────────────────────────────────────
const ZONES_TEXT = [
  'FedoraServer (default, active)',
  '  target: default',
  '  ingress-priority: 0',
  '  egress-priority: 0',
  '  icmp-block-inversion: no',
  '  interfaces: wlan0',
  '  sources: ',
  '  services: cockpit dhcpv6-client ssh',
  '  ports: 80/tcp 443/tcp 443/udp 8000-8010/tcp',
  '  protocols: ',
  '  forward: yes',
  '  masquerade: no',
  '  forward-ports: ',
  '\tport=8888:proto=tcp:toport=80:toaddr=',
  '  source-ports: ',
  '  icmp-blocks: ',
  '  rich rules: ',
  '\trule family="ipv4" source address="192.168.50.0/24" port port="5910" protocol="tcp" accept',
  '\trule family="ipv4" source address="10.0.0.5" reject',
  '',
  'docker (active)',
  '  target: ACCEPT',
  '  interfaces: br-0123456789ab docker0',
  '  sources: ',
  '  services: ',
  '  ports: ',
  '  rich rules: ',
  '',
  'trusted',
  '  target: ACCEPT',
  '  interfaces: ',
  '  services: ',
  '  ports: ',
  '  rich rules: ',
  '',
].join('\n');

const SS_TEXT = [
  'udp   UNCONN 0      0            0.0.0.0:443        0.0.0.0:*    users:(("rootlesskit",pid=944,fd=19))',
  'udp   UNCONN 0      0      127.0.0.53%lo:53         0.0.0.0:*    users:(("systemd-resolve",pid=700,fd=14))',
  'udp   UNCONN 0      0               [::]:443           [::]:*    users:(("rootlesskit",pid=944,fd=21))',
  'tcp   LISTEN 0      4096         0.0.0.0:80         0.0.0.0:*    users:(("rootlesskit",pid=944,fd=12))',
  'tcp   LISTEN 0      4096            [::]:80            [::]:*    users:(("rootlesskit",pid=944,fd=15))',
  'tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=1200,fd=3))',
  'tcp   LISTEN 0      4096       127.0.0.1:5432       0.0.0.0:*    users:(("rootlesskit",pid=944,fd=24))',
  'tcp   LISTEN 0      4096   192.168.50.10:8010       0.0.0.0:*    users:(("rootlesskit",pid=944,fd=25))',
  'tcp   LISTEN 0      4096         0.0.0.0:5910       0.0.0.0:*    users:(("rootlesskit",pid=944,fd=30))',
  'tcp   LISTEN 0      4096 100.101.102.103:8443       0.0.0.0:*    users:(("rootlesskit",pid=944,fd=9))',
  'tcp   LISTEN 0      2                  *:3389             *:*    users:(("xrdp",pid=1300,fd=11))',
  'tcp   LISTEN 0      4096 [fd7a:115c:a1e0::1234]%tailscale0:54913 [::]:* users:(("tailscaled",pid=800,fd=20))',
  'udp   UNCONN 0      0            0.0.0.0:36150      0.0.0.0:*    users:(("slirp4netns",pid=1040,fd=15))',
].join('\n');

const IP_JSON = JSON.stringify([
  { ifname: 'lo', flags: ['LOOPBACK', 'UP'], operstate: 'UNKNOWN', link_type: 'loopback', addr_info: [{ family: 'inet', local: '127.0.0.1', prefixlen: 8 }, { family: 'inet6', local: '::1', prefixlen: 128 }] },
  { ifname: 'eth0', flags: ['NO-CARRIER', 'BROADCAST', 'UP'], operstate: 'DOWN', link_type: 'ether', address: 'aa:bb:cc:dd:ee:01', addr_info: [] },
  { ifname: 'wlan0', flags: ['BROADCAST', 'UP', 'LOWER_UP'], operstate: 'UP', link_type: 'ether', address: 'aa:bb:cc:dd:ee:02', addr_info: [{ family: 'inet', local: '192.168.50.10', prefixlen: 24, scope: 'global' }] },
  { ifname: 'tailscale0', flags: ['POINTOPOINT', 'UP', 'LOWER_UP'], operstate: 'UNKNOWN', link_type: 'none', addr_info: [{ family: 'inet', local: '100.101.102.103', prefixlen: 32, scope: 'global' }, { family: 'inet6', local: 'fd7a:115c:a1e0::1234', prefixlen: 128, scope: 'global' }] },
  { ifname: 'br-0123456789ab', flags: ['UP'], operstate: 'UP', link_type: 'ether', address: 'aa:bb:cc:dd:ee:03', addr_info: [{ family: 'inet', local: '172.31.0.1', prefixlen: 16 }] },
]);

const DOCKER_PS = 'caddy\t0.0.0.0:80->80/tcp, [::]:80->80/tcp, 0.0.0.0:443->443/tcp, 0.0.0.0:443->443/udp\nhubdb\t127.0.0.1:5432->5432/tcp\nvnc\t0.0.0.0:5910->5900/tcp\nfoo\t5000/tcp';

// ─── Parsers ─────────────────────────────────────────────────────────────────
test('parseZones reads headers, lists, forward ports and rich rules', () => {
  const zones = network.parseZones(ZONES_TEXT);
  assert.deepEqual(zones.map(z => z.name), ['FedoraServer', 'docker', 'trusted']);
  const fs0 = zones[0];
  assert.equal(fs0.isDefault, true);
  assert.equal(fs0.active, true);
  assert.deepEqual(fs0.interfaces, ['wlan0']);
  assert.deepEqual(fs0.services, ['cockpit', 'dhcpv6-client', 'ssh']);
  assert.deepEqual(fs0.ports, ['80/tcp', '443/tcp', '443/udp', '8000-8010/tcp']);
  assert.deepEqual(fs0.forwardPorts, ['port=8888:proto=tcp:toport=80:toaddr=']);
  assert.equal(fs0.richRules.length, 2);
  assert.equal(zones[1].target, 'ACCEPT');
  assert.equal(zones[2].active, false);
});

test('parseRichRule extracts source, port and action', () => {
  const r = network.parseRichRule('rule family="ipv4" source address="192.168.50.0/24" port port="5910" protocol="tcp" accept');
  assert.equal(r.source, '192.168.50.0/24');
  assert.equal(r.port, '5910');
  assert.equal(r.protocol, 'tcp');
  assert.equal(r.action, 'accept');
  const s = network.parseRichRule('rule family="ipv6" source NOT address="fd00::/8" service name="ssh" log prefix="reject ssh" level="info" reject');
  assert.equal(s.sourceNot, true);
  assert.equal(s.service, 'ssh');
  assert.equal(s.action, 'reject');
  assert.equal(s.log, true);
  const f = network.parseRichRule('rule family="ipv4" forward-port port="80" protocol="tcp" to-port="8080"');
  assert.equal(f.forward, true);
  assert.equal(f.port, null);
});

test('parseSs handles brackets, interface suffixes and wildcards', () => {
  const rows = network.parseSs(SS_TEXT);
  assert.equal(rows.length, 13);
  assert.deepEqual(rows[1], { protocol: 'udp', address: '127.0.0.53', device: 'lo', port: 53, processes: [{ name: 'systemd-resolve', pid: 700 }] });
  assert.equal(rows[2].address, '::');
  assert.equal(rows[10].address, '*');
  assert.equal(rows[11].address, 'fd7a:115c:a1e0::1234');
  assert.equal(rows[11].device, 'tailscale0');
});

test('parseDockerPorts maps published host ports to containers', () => {
  const m = network.parseDockerPorts(DOCKER_PS);
  assert.ok(m.some(x => x.container === 'caddy' && x.from === 443 && x.protocol === 'udp'));
  assert.ok(m.some(x => x.container === 'vnc' && x.from === 5910 && x.containerPort === 5900));
  assert.ok(!m.some(x => x.container === 'foo'));
});

test('validation rejects bad ports and sources', () => {
  assert.equal(network.validPort('8080'), '8080');
  assert.equal(network.validPort(' 8000-8100 '), '8000-8100');
  for (const bad of ['0', '65536', '90-80', 'abc', '80;rm -rf /', '', '1-2-3']) assert.throws(() => network.validPort(bad), /port/i);
  assert.deepEqual(network.validSource('192.168.50.0/24'), { value: '192.168.50.0/24', family: 'ipv4' });
  assert.deepEqual(network.validSource('fd7a::1'), { value: 'fd7a::1', family: 'ipv6' });
  assert.equal(network.validSource(''), null);
  for (const bad of ['1.2.3.4/33', 'example.com', '1.2.3.4" accept', '1.2.3.4/24/1']) assert.throws(() => network.validSource(bad));
  assert.deepEqual(network.commandSpec('["node","x.js"]', 'y'), ['node', 'x.js']);
  assert.deepEqual(network.commandSpec('', 'y'), ['y']);
});

test('exposure: per-interface verdicts from zones', () => {
  const defs = { ssh: { short: 'SSH', ports: [{ port: '22', protocol: 'tcp' }] }, cockpit: { ports: [{ port: '9090', protocol: 'tcp' }] }, 'dhcpv6-client': { ports: [] } };
  const zones = network.mergeZones(network.parseZones(ZONES_TEXT), network.parseZones(ZONES_TEXT), defs);
  const listening = network.buildListening(network.parseSs(SS_TEXT), network.parseIpJson(IP_JSON), zones, 'FedoraServer', network.parseDockerPorts(DOCKER_PS));
  const by = (port, proto = 'tcp') => listening.find(l => l.port === port && l.protocol === proto);
  assert.equal(by(80).state, 'open');
  assert.deepEqual(by(80).containers, ['caddy']);
  assert.equal(by(80).addresses.length, 2, '0.0.0.0 and [::] merge into one row');
  assert.equal(by(22).state, 'open');
  assert.equal(by(5432).state, 'local');
  assert.equal(by(8010).state, 'open', 'range 8000-8010 covers 8010');
  assert.deepEqual(by(8010).exposure.map(e => e.interface), ['wlan0']);
  assert.equal(by(5910).state, 'limited');
  assert.equal(by(5910).exposure.find(e => e.interface === 'wlan0').via.source, '192.168.50.0/24');
  assert.equal(by(8443).state, 'blocked', 'tailscale0 falls into the default zone, which does not allow 8443');
  assert.equal(by(8443).exposure[0].zoneImplicit, true);
  assert.equal(by(3389).state, 'blocked');
  assert.ok(!by(3389).exposure.some(e => e.interface === 'br-0123456789ab'), 'container bridges are not exposure paths');
  assert.ok(!by(3389).exposure.some(e => e.interface === 'eth0'), 'down interfaces are skipped');
  assert.equal(by(36150, 'udp').state, 'helper', "rootless Docker's outbound UDP sockets are not services");
  // No firewall at all: everything bound to the network is open.
  const open = network.buildListening(network.parseSs(SS_TEXT), network.parseIpJson(IP_JSON), [], null, [], 'none');
  assert.equal(open.find(l => l.port === 3389).state, 'open');
  assert.equal(open.find(l => l.port === 5432).state, 'local');
});

test('runtime vs permanent: temporary and pending rules', () => {
  const runtime = network.parseZones('public (default, active)\n  target: default\n  interfaces: eth0\n  services: ssh\n  ports: 80/tcp 9000/tcp\n  rich rules: \n');
  const permanent = network.parseZones('public (default)\n  target: default\n  interfaces: eth0\n  services: ssh\n  ports: 80/tcp 7000/udp\n  rich rules: \n');
  const [z] = network.mergeZones(runtime, permanent, {});
  const st = Object.fromEntries(z.rules.map(r => [r.id, r.status]));
  assert.deepEqual(st, { 'service:ssh': 'active', 'port:80/tcp': 'active', 'port:9000/tcp': 'temporary', 'port:7000/udp': 'pending' });
});

test('nftFiltersInput: base input chains only', () => {
  const oracle = [
    'table ip mangle {', '\tchain INPUT {', '\t\ttype filter hook input priority mangle; policy accept;', '\t}', '}',
    'table ip raw {', '\tchain PREROUTING {', '\t\ttype filter hook prerouting priority raw; policy accept;',
    '\t\tip daddr 172.18.0.2 iifname != "br-1" counter packets 0 bytes 0 drop', '\t}', '}',
    'table ip filter {', '\tchain INPUT {', '\t\ttype filter hook input priority filter; policy accept;',
    '\t\tcounter packets 1 bytes 2 jump ts-input', '\t\tip protocol tcp ct state new tcp dport 22 counter packets 1 bytes 2 accept',
    '\t\tcounter packets 164 bytes 51359 reject with icmp type host-prohibited', '\t}',
    '\tchain ts-input {', '\t\tiifname != "tailscale0" ip saddr 100.64.0.0/10 counter packets 0 bytes 0 drop', '\t}', '}',
  ].join('\n');
  assert.deepEqual(network.nftFiltersInput(oracle), ['INPUT']);
  const tailscaleOnly = [
    'table ip filter {', '\tchain INPUT {', '\t\ttype filter hook input priority filter; policy accept;', '\t\tcounter jump ts-input', '\t}',
    '\tchain ts-input {', '\t\tiifname != "tailscale0" ip saddr 100.64.0.0/10 counter drop', '\t}', '}',
  ].join('\n');
  assert.deepEqual(network.nftFiltersInput(tailscaleOnly), []);
  assert.deepEqual(network.nftFiltersInput('table inet x {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t}\n}'), ['input']);
  assert.deepEqual(network.nftFiltersInput(''), []);
});

// ─── API against a simulated firewalld ───────────────────────────────────────
function fakeFirewall() {
  const mk = () => ({ services: new Set(['ssh', 'dhcpv6-client', 'cockpit']), ports: new Set(), rich: [] });
  const state = { running: true, runtime: { public: mk(), trusted: { services: new Set(), ports: new Set(), rich: [] } }, permanent: { public: mk(), trusted: { services: new Set(), ports: new Set(), rich: [] } }, calls: [], failPermanent: false };
  const render = layer => Object.entries(state[layer]).map(([name, z]) => [
    `${name}${name === 'public' ? (layer === 'runtime' ? ' (default, active)' : ' (default)') : ''}`,
    `  target: ${name === 'trusted' ? 'ACCEPT' : 'default'}`,
    `  interfaces: ${name === 'public' ? 'wlan0' : ''}`,
    '  sources: ',
    `  services: ${[...z.services].join(' ')}`,
    `  ports: ${[...z.ports].join(' ')}`,
    '  forward-ports: ',
    `  rich rules: ${z.rich.length ? '\n\t' + z.rich.join('\n\t') : ''}`,
    '',
  ].join('\n')).join('\n');
  async function run(spec, args) {
    if (spec[0] === 'ss') return { code: 0, stdout: SS_TEXT, stderr: '' };
    if (spec[0] === 'ufw') { if (state.ufwActive) return { code: 0, stdout: 'Status: active\n', stderr: '' }; throw Object.assign(new Error('no ufw'), { code: 'ENOENT' }); }
    if (spec[0] === 'nft') {
      if (args[0] !== '-j') return { code: 0, stdout: state.nftRules || '', stderr: '' };
      return state.nftJson != null ? { code: 0, stdout: state.nftJson, stderr: '' } : { code: 1, stdout: '', stderr: 'Error: JSON support not compiled-in\n' };
    }
    if (spec[0] === 'iptables-save' || spec[0] === 'ip6tables-save') {
      const text = spec[0] === 'iptables-save' ? state.ipt4 : state.ipt6;
      if (text == null) throw Object.assign(new Error(`${spec[0]} is not installed.`), { code: 'ENOENT' });
      return { code: 0, stdout: text, stderr: '' };
    }
    if (spec[0] === 'firewall-cmd' && state.missing) throw Object.assign(new Error('firewall-cmd is not installed.'), { code: 'ENOENT' });
    if (spec[0] === 'ip') return { code: 0, stdout: IP_JSON, stderr: '' };
    state.calls.push(args.join(' '));
    if (args[0] === '--state') return state.running ? { code: 0, stdout: 'running\n', stderr: '' } : { code: 252, stdout: 'not running\n', stderr: '' };
    if (args[0] === '--version') return { code: 0, stdout: '2.3.1\n', stderr: '' };
    if (args[0] === '--get-default-zone') return { code: 0, stdout: 'public\n', stderr: '' };
    if (args[0] === '--get-services') return { code: 0, stdout: 'ssh http cockpit dhcpv6-client\n', stderr: '' };
    if (args[0] === '--reload') { for (const n of Object.keys(state.runtime)) state.runtime[n] = { services: new Set(state.permanent[n].services), ports: new Set(state.permanent[n].ports), rich: [...state.permanent[n].rich] }; return { code: 0, stdout: 'success\n', stderr: '' }; }
    if (args[0] === '--runtime-to-permanent') { for (const n of Object.keys(state.runtime)) state.permanent[n] = { services: new Set(state.runtime[n].services), ports: new Set(state.runtime[n].ports), rich: [...state.runtime[n].rich] }; return { code: 0, stdout: 'success\n', stderr: '' }; }
    const permanent = args[0] === '--permanent';
    const rest = permanent ? args.slice(1) : args;
    if (rest[0] === '--list-all-zones') return { code: 0, stdout: render(permanent ? 'permanent' : 'runtime'), stderr: '' };
    const zoneName = (rest.find(a => a.startsWith('--zone=')) || '').slice(7);
    const z = state[permanent ? 'permanent' : 'runtime'][zoneName];
    if (!z) return { code: 112, stdout: '', stderr: `Error: INVALID_ZONE: ${zoneName}\n` };
    if (permanent && state.failPermanent) return { code: 1, stdout: '', stderr: 'Error: COMMAND_FAILED: disk full\n' };
    for (const a of rest) {
      const m = a.match(/^--(add|remove)-(port|service|rich-rule)=(.*)$/s);
      if (!m) continue;
      const [, op, kind, val] = m;
      const coll = kind === 'port' ? z.ports : kind === 'service' ? z.services : null;
      if (coll) {
        if (op === 'add') { if (coll.has(val)) return { code: 0, stdout: '', stderr: `Warning: ALREADY_ENABLED: ${val}\n` }; coll.add(val); }
        else { if (!coll.has(val)) return { code: 0, stdout: '', stderr: `Warning: NOT_ENABLED: ${val}\n` }; coll.delete(val); }
      } else if (op === 'add') { if (!z.rich.includes(val)) z.rich.push(val); }
      else z.rich = z.rich.filter(r => r !== val);
      if (kind === 'port' && !/^\d+(-\d+)?\/(tcp|udp|sctp|dccp)$/.test(val)) return { code: 102, stdout: '', stderr: `Error: INVALID_PORT: ${val}\n` };
    }
    return { code: 0, stdout: 'success\n', stderr: '' };
  }
  return { state, run };
}

let fake, server, port;
async function call(method, p, body) {
  return new Promise((resolve, reject) => {
    const data = body !== undefined ? JSON.stringify(body) : null;
    const r = http.request({ host: '127.0.0.1', port, method, path: p, headers: data ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data) } : {} }, res => {
      let t = ''; res.on('data', d => { t += d; }); res.on('end', () => resolve({ status: res.statusCode, json: JSON.parse(t) }));
    });
    r.on('error', reject);
    if (data) r.write(data);
    r.end();
  });
}

beforeEach(async () => {
  if (server) await new Promise(r => server.close(r));
  network._resetCaches();
  fake = fakeFirewall();
  const app = express();
  app.use(express.json());
  network.register(app, { run: fake.run, execCmd: async () => ({ stdout: DOCKER_PS, stderr: '' }), DOCKER: 'docker' });
  await new Promise(r => { server = app.listen(0, '127.0.0.1', r); });
  port = server.address().port;
});

after(async () => { if (server) await new Promise(r => server.close(r)); fs.rmSync(svcDir, { recursive: true, force: true }); });

test('overview: zones, rules, listening ports and interfaces', async () => {
  const { status, json } = await call('GET', '/api/network/overview');
  assert.equal(status, 200);
  assert.equal(json.firewall.running, true);
  assert.equal(json.firewall.defaultZone, 'public');
  assert.equal(json.firewall.version, '2.3.1');
  const pub = json.firewall.zones.find(z => z.name === 'public');
  assert.deepEqual(pub.implicitInterfaces, ['tailscale0']);
  const ssh = pub.rules.find(r => r.id === 'service:ssh');
  assert.equal(ssh.protectsSsh, true);
  assert.equal(ssh.label, 'SSH');
  assert.deepEqual(ssh.usedBy, [{ port: 22, protocol: 'tcp', program: 'sshd' }]);
  assert.equal(json.listening.find(l => l.port === 80).state, 'blocked');
  assert.equal(json.interfaces.find(i => i.name === 'tailscale0').zone, 'public');
  assert.equal(json.interfaces.find(i => i.name === 'tailscale0').zoneImplicit, true);
  assert.ok(json.services.some(s => s.name === 'http' && s.ports[0].port === '80'));
});

test('allow a port permanently, then revoke it', async () => {
  let r = await call('POST', '/api/network/firewall/allow', { zone: 'public', type: 'port', port: '8080', protocol: 'both' });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.deepEqual(r.json.added, ['8080/tcp', '8080/udp']);
  assert.ok(fake.state.runtime.public.ports.has('8080/tcp') && fake.state.permanent.public.ports.has('8080/udp'));
  r = await call('GET', '/api/network/overview');
  const rule = r.json.firewall.zones.find(z => z.name === 'public').rules.find(x => x.id === 'port:8080/tcp');
  assert.equal(rule.status, 'active');
  r = await call('POST', '/api/network/firewall/revoke', { zone: 'public', id: 'port:8080/tcp' });
  assert.equal(r.status, 200);
  assert.ok(!fake.state.runtime.public.ports.has('8080/tcp') && !fake.state.permanent.public.ports.has('8080/tcp'));
  assert.ok(fake.state.permanent.public.ports.has('8080/udp'));
});

test('source-restricted and temporary rules', async () => {
  let r = await call('POST', '/api/network/firewall/allow', { zone: 'public', type: 'port', port: '5432', protocol: 'tcp', source: '192.168.50.0/24', duration: '1h' });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  const rule = 'rule family="ipv4" source address="192.168.50.0/24" port port="5432" protocol="tcp" accept';
  assert.deepEqual(fake.state.runtime.public.rich, [rule]);
  assert.deepEqual(fake.state.permanent.public.rich, [], 'timed rules are runtime only');
  assert.ok(fake.state.calls.some(c => c.includes('--timeout=1h')));
  r = await call('GET', '/api/network/overview');
  assert.equal(r.json.firewall.unsaved, true);
  assert.equal(r.json.firewall.zones.find(z => z.name === 'public').rules.find(x => x.type === 'rich').status, 'temporary');
  r = await call('POST', '/api/network/firewall/revoke', { zone: 'public', id: `rich:${rule}` });
  assert.equal(r.status, 200);
  assert.deepEqual(fake.state.runtime.public.rich, []);
  assert.ok(!fake.state.calls.some(c => c.startsWith('--permanent') && c.includes('remove-rich-rule')), 'a temporary rule is removed from runtime only');
});

test('allow a service, refuse unknown ones', async () => {
  let r = await call('POST', '/api/network/firewall/allow', { zone: 'public', type: 'service', service: 'http' });
  assert.equal(r.status, 200);
  assert.ok(fake.state.permanent.public.services.has('http'));
  r = await call('POST', '/api/network/firewall/allow', { zone: 'public', type: 'service', service: 'nope' });
  assert.equal(r.status, 400);
  assert.match(r.json.error, /no service called/);
});

test('input validation and unknown zones', async () => {
  for (const body of [
    { zone: 'public', type: 'port', port: '70000' },
    { zone: 'public', type: 'port', port: '80', protocol: 'icmp' },
    { zone: 'public', type: 'port', port: '80', source: '1.2.3.4" accept' },
    { zone: '--panic-on', type: 'port', port: '80' },
    { zone: 'public', type: 'service', service: 'ssh --panic-on' },
  ]) {
    const r = await call('POST', '/api/network/firewall/allow', body);
    assert.equal(r.status, 400, JSON.stringify(body));
  }
  const r = await call('POST', '/api/network/firewall/allow', { zone: 'nosuch', type: 'port', port: '80' });
  assert.equal(r.status, 400);
  assert.match(r.json.error, /no firewall zone/);
  assert.ok(!fake.state.calls.some(c => /panic/.test(c)), 'nothing unvalidated reached firewall-cmd');
});

test('revoking the SSH rule needs an explicit acknowledgement', async () => {
  let r = await call('POST', '/api/network/firewall/revoke', { zone: 'public', id: 'service:ssh' });
  assert.equal(r.status, 409);
  assert.equal(r.json.code, 'ssh_lockout_risk');
  assert.ok(fake.state.runtime.public.services.has('ssh'));
  r = await call('POST', '/api/network/firewall/revoke', { zone: 'public', id: 'service:ssh', acknowledgeSshRisk: true });
  assert.equal(r.status, 200);
  assert.ok(!fake.state.runtime.public.services.has('ssh'));
  r = await call('POST', '/api/network/firewall/revoke', { zone: 'public', id: 'service:ssh' });
  assert.equal(r.status, 404, 'a rule that is gone cannot be revoked again');
});

test('a failed permanent write undoes the runtime half', async () => {
  fake.state.failPermanent = true;
  const r = await call('POST', '/api/network/firewall/allow', { zone: 'public', type: 'port', port: '9999', protocol: 'tcp' });
  assert.equal(r.status, 400);
  assert.match(r.json.error, /disk full/);
  assert.ok(!fake.state.runtime.public.ports.has('9999/tcp'));
});

test('save and reload', async () => {
  await call('POST', '/api/network/firewall/allow', { zone: 'public', type: 'port', port: '7000', protocol: 'tcp', duration: 'session' });
  assert.ok(!fake.state.permanent.public.ports.has('7000/tcp'));
  let r = await call('POST', '/api/network/firewall/save', {});
  assert.equal(r.status, 200);
  assert.ok(fake.state.permanent.public.ports.has('7000/tcp'));
  await call('POST', '/api/network/firewall/allow', { zone: 'public', type: 'port', port: '7001', protocol: 'tcp', duration: 'session' });
  r = await call('POST', '/api/network/firewall/reload', {});
  assert.equal(r.status, 200);
  assert.ok(!fake.state.runtime.public.ports.has('7001/tcp'), 'reload drops temporary rules');
});

test('firewalld stopped: overview says so and changes are refused', async () => {
  fake.state.running = false;
  let r = await call('GET', '/api/network/overview');
  assert.equal(r.json.firewall.running, false);
  assert.equal(r.json.firewall.other.state, 'clear');
  assert.equal(r.json.listening.find(l => l.port === 3389).state, 'open', 'nothing filters when firewalld is stopped and no other rules exist');
  r = await call('POST', '/api/network/firewall/allow', { zone: 'public', type: 'port', port: '80' });
  assert.equal(r.status, 409);
});

test('no firewalld but other rules filter: reachability is unknown, never "open"', async () => {
  fake.state.missing = true;
  fake.state.nftRules = 'table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tcounter reject with icmp type host-prohibited\n\t}\n}\n';
  let r = await call('GET', '/api/network/overview');
  assert.equal(r.json.firewall.installed, false);
  assert.deepEqual(r.json.firewall.other, { state: 'filtering', tool: 'nftables', chains: ['INPUT'] });
  assert.equal(r.json.listening.find(l => l.port === 3389).state, 'unknown');
  fake.state.ufwActive = true;
  r = await call('GET', '/api/network/overview');
  assert.equal(r.json.firewall.other.tool, 'ufw');
});

// ─── iptables / nftables rulesets (no firewalld) ─────────────────────────────
// An Oracle Cloud style image: hand-written iptables rules plus Tailscale's.
const IPT_ORACLE = [
  '# Generated by iptables-nft-save v1.8.7 on Sat Dec 12 10:00:00 2026',
  '*filter',
  ':INPUT ACCEPT [0:0]',
  ':FORWARD ACCEPT [0:0]',
  ':OUTPUT ACCEPT [0:0]',
  ':InstanceServices - [0:0]',
  ':ts-input - [0:0]',
  '-A INPUT -j ts-input',
  '-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT',
  '-A INPUT -p icmp -j ACCEPT',
  '-A INPUT -i lo -j ACCEPT',
  '-A INPUT -p udp -m udp --sport 123 -j ACCEPT',
  '-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT',
  '-A INPUT -p tcp -m multiport --dports 25,587,993 -m comment --comment "mail ports" -j ACCEPT',
  '-A INPUT -s 192.0.2.0/24 -p tcp -m tcp --dport 5432 -j ACCEPT',
  '-A INPUT -p tcp -m tcp --dport 2222 -m recent --update --seconds 60 --hitcount 4 --name SSH --mask 255.255.255.255 --rsource -j DROP',
  '-A INPUT -p tcp -m tcp --dport 2222 -m recent --set --name SSH --mask 255.255.255.255 --rsource',
  '-A INPUT -p tcp -m tcp --dport 2222 -j ACCEPT',
  '-A INPUT -p tcp -m geoip --src-cc NL -m tcp --dport 9000 -j ACCEPT',
  '-A INPUT -p tcp -m limit --limit 3/min -j LOG --log-prefix "[REJECT] "',
  '-A INPUT -j REJECT --reject-with icmp-host-prohibited',
  '-A FORWARD -j REJECT --reject-with icmp-host-prohibited',
  '-A OUTPUT -d 169.254.0.0/16 -j InstanceServices',
  '-A InstanceServices -d 169.254.0.2/32 -p tcp -m owner --uid-owner 0 -m tcp --dport 3260 -j ACCEPT',
  '-A ts-input -s 100.101.102.103/32 -i lo -j ACCEPT',
  '-A ts-input -s 100.115.92.0/23 ! -i tailscale0 -j RETURN',
  '-A ts-input -s 100.64.0.0/10 ! -i tailscale0 -j DROP',
  '-A ts-input -i tailscale0 -j ACCEPT',
  '-A ts-input -p udp -m udp --dport 41641 -j ACCEPT',
  'COMMIT',
  '*nat',
  ':PREROUTING ACCEPT [0:0]',
  ':INPUT ACCEPT [0:0]',
  '-A INPUT -p tcp --dport 8080 -j DROP',
  'COMMIT',
  '',
].join('\n');
const IP6T_OPEN = '# Generated by ip6tables-nft-save v1.8.7\n*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n';

// Hand-written nftables: default drop, a verdict map, a named set and a jump.
const tcpDport = right => ({ match: { op: '==', left: { payload: { protocol: 'tcp', field: 'dport' } }, right } });
const nrule = (chain, expr) => ({ rule: { family: 'inet', table: 'filter', chain, handle: 1, expr } });
const NFT_NATIVE = JSON.stringify({ nftables: [
  { metainfo: { version: '1.0.9', json_schema_version: 1 } },
  { table: { family: 'inet', name: 'filter', handle: 1 } },
  { chain: { family: 'inet', table: 'filter', name: 'input', handle: 1, type: 'filter', hook: 'input', prio: 0, policy: 'drop' } },
  { chain: { family: 'inet', table: 'filter', name: 'services', handle: 2 } },
  { set: { family: 'inet', name: 'admins', table: 'filter', type: 'ipv4_addr', handle: 3, flags: ['interval'], elem: [{ prefix: { addr: '198.51.100.0', len: 24 } }] } },
  nrule('input', [{ vmap: { key: { ct: { key: 'state' } }, data: { set: [['established', { accept: null }], ['related', { accept: null }], ['invalid', { drop: null }]] } } }]),
  nrule('input', [{ match: { op: '==', left: { meta: { key: 'iifname' } }, right: 'lo' } }, { accept: null }]),
  nrule('input', [tcpDport({ set: [80, 443] }), { counter: { packets: 0, bytes: 0 } }, { accept: null }]),
  nrule('input', [{ match: { op: '==', left: { payload: { protocol: 'ip', field: 'saddr' } }, right: '@admins' } }, tcpDport(22), { accept: null }]),
  nrule('input', [{ match: { op: '==', left: { meta: { key: 'l4proto' } }, right: 'udp' } }, { match: { op: '==', left: { payload: { protocol: 'th', field: 'dport' } }, right: 51820 } }, { accept: null }]),
  nrule('input', [{ jump: { target: 'services' } }]),
  nrule('services', [tcpDport({ range: [8000, 8100] }), { accept: null }]),
  nrule('services', [{ xt: { type: 'match', name: 'geoip' } }, tcpDport(9443), { accept: null }]),
] });

const IFACE = { name: 'eth0', kind: 'ethernet', addresses: [{ family: 'ipv4', address: '203.0.113.10', prefix: 24, scope: 'global' }] };
const TS_IFACE = { name: 'tailscale0', kind: 'tailscale', addresses: [{ family: 'ipv4', address: '100.101.102.103', prefix: 32, scope: 'global' }] };
const verdict = (model, iface, port, protocol = 'tcp', families = ['ipv4']) => network.rulesVerdict(model, iface, { port, protocol }, families);

test('iptables-save: per-port verdicts through jumps, sources, rate limits and unknown matches', () => {
  const ipt4 = network.parseIptablesSave(IPT_ORACLE, 'ip');
  assert.equal(ipt4.nftBackend, true);
  assert.deepEqual(ipt4.tables, ['filter', 'nat']);
  const model = network.buildRuleset({ ipt4 });
  assert.deepEqual(model.inputChains.map(c => `${c.table}/${c.name}`), ['filter/INPUT'], 'the nat INPUT chain does not filter');
  assert.deepEqual(model.reachable.map(c => c.name), ['INPUT', 'ts-input']);

  const ssh = verdict(model, IFACE, 22);
  assert.equal(ssh.state, 'open');
  assert.match(ssh.via.rule, /--dport 22 -j ACCEPT/);
  assert.equal(ssh.via.chain, 'INPUT');
  assert.equal(verdict(model, IFACE, 587).state, 'open', 'multiport');
  assert.equal(verdict(model, IFACE, 2222).state, 'open', 'a rate-limited drop does not block ordinary connections');
  const pg = verdict(model, IFACE, 5432);
  assert.equal(pg.state, 'limited');
  assert.equal(pg.via.source, '192.0.2.0/24');
  const geo = verdict(model, IFACE, 9000);
  assert.equal(geo.state, 'unknown', 'a match the agent cannot evaluate is never guessed');
  assert.match(geo.via.rule, /geoip/);
  const web = verdict(model, IFACE, 8080);
  assert.equal(web.state, 'blocked');
  assert.match(web.via.rule, /REJECT/);
  assert.equal(verdict(model, IFACE, 5353, 'udp').state, 'blocked', 'the NTP source-port rule does not open other UDP ports');
  assert.equal(verdict(model, IFACE, 41641, 'udp').state, 'open');
  const ts = verdict(model, TS_IFACE, 8080);
  assert.equal(ts.state, 'open');
  assert.equal(ts.via.chain, 'ts-input');
  assert.equal(verdict(model, IFACE, 8080, 'tcp', ['ipv6']).state, 'open', 'no IPv6 rules were read: nothing filters IPv6');
});

test('nftables JSON: verdict maps, named sets, ranges, jumps and a default-drop policy', () => {
  const nft = network.parseNftJson(NFT_NATIVE);
  const model = network.buildRuleset({ nft });
  assert.equal(verdict(model, IFACE, 443).state, 'open');
  assert.equal(verdict(model, IFACE, 443, 'tcp', ['ipv6']).state, 'open', 'inet tables cover IPv6 too');
  const ssh = verdict(model, IFACE, 22);
  assert.equal(ssh.state, 'limited');
  assert.equal(ssh.via.source, '198.51.100.0/24');
  assert.equal(verdict(model, IFACE, 22, 'tcp', ['ipv6']).state, 'blocked', 'ip saddr rules do not match IPv6');
  const svc = verdict(model, IFACE, 8050);
  assert.equal(svc.state, 'open');
  assert.equal(svc.via.chain, 'services');
  assert.match(svc.via.rule, /tcp dport 8000-8100 accept/);
  assert.equal(verdict(model, IFACE, 9443).state, 'unknown');
  assert.equal(verdict(model, IFACE, 51820, 'udp').state, 'open');
  const db = verdict(model, IFACE, 3306);
  assert.equal(db.state, 'blocked');
  assert.equal(db.via.policy, 'drop');
  assert.equal(network.parseNftJson('not json'), null);
});

test('rulesets: iptables-save wins over nft for the tables it prints; addresses parse', () => {
  const nft = network.parseNftJson(JSON.stringify({ nftables: [
    { table: { family: 'ip', name: 'filter', handle: 1 } },
    { chain: { family: 'ip', table: 'filter', name: 'INPUT', handle: 1, type: 'filter', hook: 'input', prio: 0, policy: 'accept' } },
    { rule: { family: 'ip', table: 'filter', chain: 'INPUT', handle: 2, expr: [{ xt: { type: 'match', name: 'state' } }, { accept: null }] } },
    { table: { family: 'inet', name: 'extra', handle: 2 } },
    { chain: { family: 'inet', table: 'extra', name: 'in', handle: 1, type: 'filter', hook: 'input', prio: 10, policy: 'accept' } },
  ] }));
  const ipt4 = network.parseIptablesSave(IPT_ORACLE, 'ip');
  const model = network.buildRuleset({ nft, ipt4 });
  assert.deepEqual(model.inputChains.map(c => `${c.origin}:${c.table}/${c.name}`), ['iptables:filter/INPUT', 'nftables:extra/in']);
  const shown = network.rulesetForDisplay(model);
  assert.deepEqual(shown.map(c => c.name), ['INPUT', 'ts-input', 'in']);
  assert.equal(shown[0].rules[0].action, 'jump');
  assert.equal(shown[0].rules[0].target, 'ts-input');
  assert.doesNotThrow(() => JSON.stringify(shown), 'the display form is plain JSON');
  assert.equal(network.addrRange('100.64.0.0/10').text, '100.64.0.0/10');
  assert.equal(network.addrRange('2001:db8::1/32').family, 'ipv6');
  assert.equal(network.addrRange('not-an-ip'), null);
});

test('no firewalld, iptables rules read: the overview gives real verdicts', async () => {
  fake.state.missing = true;
  fake.state.ipt4 = IPT_ORACLE;
  fake.state.ipt6 = IP6T_OPEN;
  const r = await call('GET', '/api/network/overview');
  assert.equal(r.status, 200);
  const other = r.json.firewall.other;
  assert.equal(other.state, 'filtering');
  assert.equal(other.tool, 'iptables');
  assert.deepEqual(other.chains, ['INPUT']);
  assert.deepEqual(other.rules.map(c => c.name), ['INPUT', 'ts-input', 'INPUT']);
  const by = p => r.json.listening.find(l => l.port === p);
  const lan = l => l.exposure.find(e => e.interface === 'wlan0');
  assert.equal(lan(by(22)).state, 'open');
  assert.equal(lan(by(3389)).state, 'blocked');
  assert.equal(by(3389).exposure.find(e => e.interface === 'tailscale0').state, 'open', 'ts-input accepts everything from Tailscale');
  assert.equal(by(3389).state, 'open');
  assert.equal(lan(by(5910)).state, 'blocked');
  assert.equal(lan(by(5910)).zone, null);
  assert.ok(r.json.interfaces.every(i => i.zone === null), 'no firewalld zones without firewalld');
});

// ─── Update bundles (tools/make-update.js) ───────────────────────────────────
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const { build, parseArgs } = require('../tools/make-update');
const ROOT = path.resolve(__dirname, '..');
const sha = b => crypto.createHash('sha256').update(b).digest('hex');

test('builds update.sh and apply.sh with checksums and accepted builds', () => {
  const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT }).toString().trim();
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-update-'));
  try {
    const r = build(parseArgs(['--url', 'http://updates.example.test:8790/', '--out', out, '--from', head, '--files', 'network.js,server.js',
      '--accept', `server.js=${'a'.repeat(64)}`]));
    const dir = path.join(out, `dashboard-agent-${r.version}`);
    const update = fs.readFileSync(path.join(out, 'update.sh'), 'utf-8');
    const apply = fs.readFileSync(path.join(dir, 'apply.sh'), 'utf-8');
    assert.match(update, /BASE="\$\{DASHBOARD_AGENT_UPDATE_URL:-http:\/\/updates\.example\.test:8790\}\/dashboard-agent-/);
    for (const f of ['apply.sh', 'network.js', 'server.js']) {
      assert.ok(update.includes(`${sha(fs.readFileSync(path.join(dir, f)))}  ${f}`), `update.sh carries the checksum of ${f}`);
    }
    assert.match(apply, /\[server\.js\]="[0-9a-f]{64}.* a{64}"/);
    assert.ok(!fs.readFileSync(path.join(dir, 'server.js'), 'utf-8').includes('\r'), 'payload is LF');
    try { execFileSync('bash', ['-n', path.join(out, 'update.sh')]); execFileSync('bash', ['-n', path.join(dir, 'apply.sh')]); }
    catch (e) { if (e.code !== 'ENOENT') throw e; }
  } finally { fs.rmSync(out, { recursive: true, force: true }); }
});

test('refuses unsafe options', () => {
  assert.throws(() => parseArgs(['--url', 'http://x/$(id)', '--out', 'o', '--from', 'HEAD']), /url/);
  assert.throws(() => parseArgs(['--url', 'http://x', '--out', 'o']), /--from/);
  assert.throws(() => build(parseArgs(['--url', 'http://x', '--out', os.tmpdir(), '--from', 'HEAD', '--files', '../etc/passwd'])), /not an agent file/);
});
