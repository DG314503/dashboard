#!/usr/bin/env node
'use strict';
// Offline recovery of backup repository passwords from this server's own
// vault — for when no recovery kit was exported and the dashboard is gone.
//
//   sudo node backup-keys.js [backup-dir]
//
// backup-dir defaults to /var/lib/dashboard-agent/backup (or the directory
// uninstall-host.sh --purge keeps: /var/lib/dashboard-agent-backup-keys).
// Prints, per dashboard link and storage connection: the connection name,
// repository location and repository password. Treat the output as secret.

const fs = require('fs');
const path = require('path');
const { LinkStore } = require('./backup-store');

function main() {
  const dir = process.argv[2] || (process.env.AGENT_DATA_DIR ? path.join(process.env.AGENT_DATA_DIR, 'backup') : '/var/lib/dashboard-agent/backup');
  const keyFile = process.env.AGENT_BACKUP_KEY_FILE || path.join(dir, 'master.key');
  let key;
  try { key = fs.readFileSync(keyFile); } catch (err) { console.error(`Cannot read ${keyFile}: ${err.code}`); process.exit(1); }
  if (key.length !== 32) { console.error('The vault key file is corrupt.'); process.exit(1); }
  let links = [];
  try { links = fs.readdirSync(path.join(dir, 'links')); } catch { console.error(`No links directory in ${dir}.`); process.exit(1); }
  console.log('# KEEP THIS OUTPUT SECRET — anyone with it can read the backups.\n');
  (async () => {
    for (const id of links) {
      const store = new LinkStore(dir, id, () => key);
      let cfg = {};
      try { cfg = JSON.parse(fs.readFileSync(path.join(store.dir, 'config.json'), 'utf-8')); } catch {}
      let vault;
      try { vault = await store.readVault(); } catch (err) { console.log(`link ${id}: ${err.message}\n`); continue; }
      console.log(`Dashboard link (server id) ${id}`);
      for (const d of cfg.destinations || []) {
        const s = vault.destinations[d.id] || {};
        const loc = d.config && d.config.path ? d.config.path : d.config && d.config.url ? `rest:${d.config.url}/` : `${d.type}: ${[d.config && (d.config.bucket || d.config.share || d.config.host || d.config.library), d.remotePath].filter(Boolean).join('/')}`;
        console.log(`  - ${d.name} (${d.type})\n      location: ${loc}\n      repository password: ${s.repoPassword || '(none stored)'}`);
      }
      console.log('');
    }
  })().catch(err => { console.error(err.message); process.exit(1); });
}

main();
