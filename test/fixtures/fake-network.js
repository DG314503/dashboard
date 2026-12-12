#!/usr/bin/env node
// Fake firewall-cmd / ss / ip for the sandbox and manual testing. State lives
// in FAKE_NETWORK_STATE (a JSON file); nothing touches the real host.
//
//   node fake-network.js firewall-cmd [args…]
//   node fake-network.js ss -H -tulnp
//   node fake-network.js ip -j addr show
'use strict';
const fs = require('fs');

const STATE = process.env.FAKE_NETWORK_STATE;
const [tool, ...args] = process.argv.slice(2);

const zone = (extra = {}) => ({ target: 'default', interfaces: [], sources: [], services: [], ports: [], rich: [], forward: [], ...extra });
function initial() {
  const base = () => ({
    FedoraServer: zone({ interfaces: ['wlan0'], services: ['cockpit', 'dhcpv6-client', 'ssh'], ports: ['80/tcp', '443/tcp', '443/udp'],
      rich: ['rule family="ipv4" source address="192.168.50.0/24" port port="5910" protocol="tcp" accept'] }),
    docker: zone({ target: 'ACCEPT', interfaces: ['docker0', 'br-0123456789ab'] }),
    trusted: zone({ target: 'ACCEPT' }),
    public: zone({ services: ['ssh', 'dhcpv6-client'] }),
    block: zone({ target: '%%REJECT%%' }),
  });
  const s = { running: true, defaultZone: 'FedoraServer', runtime: base(), permanent: base() };
  s.runtime.FedoraServer.ports.push('8080/tcp'); // a temporary rule, to show the banner
  return s;
}
const load = () => { try { return JSON.parse(fs.readFileSync(STATE, 'utf-8')); } catch { return initial(); } };
const save = s => { if (STATE) fs.writeFileSync(STATE, JSON.stringify(s, null, 1)); };
class Done { constructor(text, code, err) { Object.assign(this, { text, code, err }); } }
const out = (text, code = 0, err = '') => { throw new Done(text, code, err); };

function main() {
if (tool === 'ss') {
  out([
    'udp   UNCONN 0 0 0.0.0.0:443 0.0.0.0:* users:(("rootlesskit",pid=944,fd=19))',
    'udp   UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=700,fd=14))',
    'udp   UNCONN 0 0 0.0.0.0:41641 0.0.0.0:* users:(("tailscaled",pid=800,fd=12))',
    'udp   UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:(("avahi-daemon",pid=650,fd=12))',
    'tcp   LISTEN 0 4096 0.0.0.0:80 0.0.0.0:* users:(("rootlesskit",pid=944,fd=12))',
    'tcp   LISTEN 0 4096 [::]:80 [::]:* users:(("rootlesskit",pid=944,fd=15))',
    'tcp   LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("rootlesskit",pid=944,fd=17))',
    'tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1200,fd=3))',
    'tcp   LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=1200,fd=4))',
    'tcp   LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:* users:(("rootlesskit",pid=944,fd=24))',
    'tcp   LISTEN 0 511 127.0.0.1:37001 0.0.0.0:* users:(("node",pid=4242,fd=21))',
    'tcp   LISTEN 0 4096 192.168.50.10:8010 0.0.0.0:* users:(("rootlesskit",pid=944,fd=25))',
    'tcp   LISTEN 0 4096 0.0.0.0:5910 0.0.0.0:* users:(("rootlesskit",pid=944,fd=30))',
    'tcp   LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:* users:(("rootlesskit",pid=944,fd=22))',
    'tcp   LISTEN 0 4096 100.101.102.103:8443 0.0.0.0:* users:(("rootlesskit",pid=944,fd=9))',
    'tcp   LISTEN 0 4096 *:9090 *:* users:(("systemd",pid=1,fd=60))',
    'tcp   LISTEN 0 2 *:3389 *:* users:(("gnome-remote-de",pid=1300,fd=11))',
  ].join('\n') + '\n');
}

if (tool === 'ip') {
  out(JSON.stringify([
    { ifname: 'lo', flags: ['LOOPBACK', 'UP'], operstate: 'UNKNOWN', link_type: 'loopback', addr_info: [{ family: 'inet', local: '127.0.0.1', prefixlen: 8, scope: 'host' }] },
    { ifname: 'eth0', flags: ['NO-CARRIER', 'UP'], operstate: 'DOWN', link_type: 'ether', address: '02:00:00:00:00:01', addr_info: [] },
    { ifname: 'wlan0', flags: ['UP', 'LOWER_UP'], operstate: 'UP', link_type: 'ether', address: '02:00:00:00:00:02', addr_info: [{ family: 'inet', local: '192.168.50.10', prefixlen: 24, scope: 'global' }, { family: 'inet6', local: 'fe80::1', prefixlen: 64, scope: 'link' }] },
    { ifname: 'tailscale0', flags: ['POINTOPOINT', 'UP', 'LOWER_UP'], operstate: 'UNKNOWN', link_type: 'none', addr_info: [{ family: 'inet', local: '100.101.102.103', prefixlen: 32, scope: 'global' }] },
    { ifname: 'br-0123456789ab', flags: ['UP'], operstate: 'UP', link_type: 'ether', address: '02:00:00:00:00:03', addr_info: [{ family: 'inet', local: '172.31.0.1', prefixlen: 16, scope: 'global' }] },
    { ifname: 'docker0', flags: ['NO-CARRIER', 'UP'], operstate: 'DOWN', link_type: 'ether', address: '02:00:00:00:00:04', addr_info: [{ family: 'inet', local: '172.17.0.1', prefixlen: 16, scope: 'global' }] },
  ]) + '\n');
}

if (tool === 'ufw') out('Status: inactive\n');
if (tool === 'nft') out('');
if (tool !== 'firewall-cmd') out('', 2, `unknown tool ${tool}\n`);

const s = load();
const render = (layer) => Object.entries(s[layer]).map(([name, z]) => {
  const flags = [name === s.defaultZone && 'default', layer === 'runtime' && (z.interfaces.length || z.sources.length) && 'active'].filter(Boolean);
  return [
    `${name}${flags.length ? ` (${flags.join(', ')})` : ''}`,
    `  target: ${z.target}`, '  icmp-block-inversion: no',
    `  interfaces: ${z.interfaces.join(' ')}`, `  sources: ${z.sources.join(' ')}`,
    `  services: ${z.services.join(' ')}`, `  ports: ${z.ports.join(' ')}`, '  protocols: ', '  forward: yes', '  masquerade: no',
    `  forward-ports: ${z.forward.length ? '\n\t' + z.forward.join('\n\t') : ''}`, '  source-ports: ', '  icmp-blocks: ',
    `  rich rules: ${z.rich.length ? '\n\t' + z.rich.join('\n\t') : ''}`, '',
  ].join('\n');
}).join('\n');
const copy = o => JSON.parse(JSON.stringify(o));

if (args[0] === '--state') s.running ? out('running\n') : out('not running\n', 252);
if (!s.running) out('', 252, 'FirewallD is not running\n');
if (args[0] === '--version') out('2.3.1\n');
if (args[0] === '--get-default-zone') out(`${s.defaultZone}\n`);
if (args[0] === '--get-services') out('cockpit dhcpv6-client http https ssh\n');
if (args[0] === '--reload') { s.runtime = copy(s.permanent); save(s); out('success\n'); }
if (args[0] === '--runtime-to-permanent') { s.permanent = copy(s.runtime); save(s); out('success\n'); }

const permanent = args[0] === '--permanent';
const rest = permanent ? args.slice(1) : args;
if (rest[0] === '--list-all-zones') out(render(permanent ? 'permanent' : 'runtime') + '\n');
const zoneName = (rest.find(a => a.startsWith('--zone=')) || '').slice(7) || s.defaultZone;
const z = s[permanent ? 'permanent' : 'runtime'][zoneName];
if (!z) out('', 112, `Error: INVALID_ZONE: ${zoneName}\n`);
let warning = '';
for (const a of rest) {
  const m = a.match(/^--(add|remove)-(port|service|rich-rule|forward-port)=(.*)$/s);
  if (!m) continue;
  const [, op, kind, val] = m;
  const key = { port: 'ports', service: 'services', 'rich-rule': 'rich', 'forward-port': 'forward' }[kind];
  if (kind === 'port' && !/^\d+(-\d+)?\/(tcp|udp|sctp|dccp)$/.test(val)) out('', 102, `Error: INVALID_PORT: ${val}\n`);
  const has = z[key].includes(val);
  if (op === 'add') { if (has) warning = `Warning: ALREADY_ENABLED: ${val}\n`; else z[key].push(val); }
  else { if (!has) warning = `Warning: NOT_ENABLED: ${val}\n`; else z[key] = z[key].filter(x => x !== val); }
}
save(s);
out('success\n', 0, warning);
}

try { main(); } catch (e) {
  if (!(e instanceof Done)) throw e;
  process.exitCode = e.code;
  process.stdout.write(e.text);
  process.stderr.write(e.err);
}
