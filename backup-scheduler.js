'use strict';
// Local backup scheduler. Runs inside the agent on the managed server, so
// scheduled backups continue when the dashboard is offline, the user is
// signed out or the browser is closed. Schedule state (last/next runs,
// pending retries) is persisted in each link's state.json and reloaded after
// an agent or server restart.
//
// Semantics
//  • Missed runs: when a run was due more than MISSED_GRACE_MS ago (agent or
//    server was down), a "missed" notification is emitted and — if the job
//    allows it — ONE catch-up run starts; multiple missed occurrences are
//    never replayed one by one.
//  • Overlap: a job never runs twice at the same time; a due run while the
//    previous one is still going is skipped and reported.
//  • Maintenance window: runs only start inside the window; a run that falls
//    due outside it is deferred to the next window opening.
//  • Retries: failed scheduled runs with a transient cause are retried after
//    the configured interval, up to the configured number of attempts.

const cron = require('./backup-cron');

const TICK_MS = parseInt(process.env.AGENT_BACKUP_TICK_MS, 10) || 20_000;
const MISSED_GRACE_MS = Math.max(TICK_MS * 3, parseInt(process.env.AGENT_BACKUP_MISSED_GRACE_MS, 10) || 120_000);

function scheduleState(js, sch, job) {
  js.schedules = js.schedules || {};
  if (!js.schedules[sch.id]) js.schedules[sch.id] = { anchorAt: Date.parse(job.updatedAt || job.createdAt) || Date.now(), lastFiredAt: null };
  return js.schedules[sch.id];
}

function dueAt(sch, ss) {
  const after = ss.lastFiredAt || ss.anchorAt;
  return cron.nextRunFor(sch, { afterMs: after, lastRunAt: ss.lastFiredAt, createdAt: ss.anchorAt });
}

// Next time this job will start on its own (for display).
function nextRunForJob(job, js, now) {
  if (!job.enabled || job.paused) return null;
  let best = null;
  for (const sch of job.schedules) {
    if (!sch.enabled) continue;
    const ss = (js && js.schedules && js.schedules[sch.id]) || { anchorAt: Date.parse(job.updatedAt || job.createdAt) || now, lastFiredAt: null };
    let n = dueAt(sch, ss);
    if (n == null) continue;
    if (n < now) n = now;
    if (job.scheduleOptions.window) n = cron.nextWindowStart(job.scheduleOptions.window, n) ?? n;
    if (best == null || n < best) best = n;
  }
  if (js && js.retry && js.retry.at && (best == null || js.retry.at < best)) best = js.retry.at;
  return best;
}

class Scheduler {
  constructor({ store, runtimeFor, log = () => {} }) {
    this.store = store;
    this.runtimeFor = runtimeFor;
    this.log = log;
    this.timer = null;
    this.running = false;
  }

  start() {
    if (this.timer) return;
    const loop = () => { this.tick().catch(err => this.log(`scheduler tick failed: ${err.message}`)); };
    setTimeout(loop, 2000).unref?.();
    this.timer = setInterval(loop, TICK_MS);
    this.timer.unref?.();
  }

  stop() { clearInterval(this.timer); this.timer = null; }

  async tick(now = Date.now()) {
    if (this.running) return;
    this.running = true;
    try {
      for (const linkId of this.store.linkIds()) {
        try {
          const rt = this.runtimeFor(linkId);
          await rt.load(); // first load also reconciles runs interrupted by a restart
          await this.tickLink(rt, now);
        } catch (err) {
          this.log(`scheduler: link ${linkId.slice(0, 8)}: ${err.message}`);
        }
      }
    } finally { this.running = false; }
  }

  async tickLink(rt, now) {
    const starts = [];
    const events = [];
    await rt.link.updateState(async st => {
      for (const job of rt.config.jobs) {
        const js = st.jobs[job.id] = st.jobs[job.id] || {};
        if (!job.enabled || job.paused) { js.nextRunAt = null; continue; }

        // Pending retry of a failed scheduled run.
        if (js.retry && js.retry.at <= now) {
          const retry = js.retry;
          js.retry = null;
          if (!rt.runningForJob(job.id)) starts.push({ job, trigger: 'retry', attempt: retry.attempt });
          js.nextRunAt = nextRunForJob(job, js, now);
          continue;
        }

        for (const sch of job.schedules) {
          if (!sch.enabled) continue;
          const ss = scheduleState(js, sch, job);
          const due = dueAt(sch, ss);
          if (due == null || due > now) continue;
          const win = job.scheduleOptions.window;
          if (win && !cron.inWindow(win, now)) {
            if (!ss.deferredSince) {
              ss.deferredSince = due;
              events.push({ type: 'backup.deferred', severity: 'info', jobId: job.id, jobName: job.name, message: `"${job.name}" is due but outside its maintenance window; it will start when the window opens.` });
            }
            continue;
          }
          let trigger = 'schedule';
          if (!ss.deferredSince && now - due > MISSED_GRACE_MS) {
            trigger = 'missed';
            events.push({ type: 'backup.missed', severity: 'warning', jobId: job.id, jobName: job.name, detail: { dueAt: new Date(due).toISOString() },
              message: `Scheduled backup "${job.name}" (due ${new Date(due).toISOString()}) was missed while this server or its agent was offline.${job.scheduleOptions.runMissed ? ' A catch-up backup is starting now.' : ''}` });
            if (!job.scheduleOptions.runMissed) { ss.lastFiredAt = now; continue; }
          }
          ss.deferredSince = null;
          ss.lastFiredAt = now;
          if (rt.runningForJob(job.id)) {
            events.push({ type: 'backup.skipped', severity: 'warning', jobId: job.id, jobName: job.name, message: `Scheduled run of "${job.name}" was skipped because the previous run is still in progress.` });
            continue;
          }
          starts.push({ job, trigger, attempt: 1 });
          break; // at most one start per job per tick
        }
        js.nextRunAt = nextRunForJob(job, js, now);
      }

      // Periodic integrity verification of every repository.
      const ver = rt.settings.verification;
      if (ver && ver.enabled && ver.schedule) {
        const vs = st.verificationSchedule = st.verificationSchedule || { anchorAt: now, lastFiredAt: null };
        const sch = { ...ver.schedule, timezone: ver.schedule.timezone || rt.settings.timezone };
        const due = cron.nextRunFor(sch, { afterMs: vs.lastFiredAt || vs.anchorAt, lastRunAt: vs.lastFiredAt, createdAt: vs.anchorAt });
        if (due != null && due <= now) {
          vs.lastFiredAt = now;
          for (const d of rt.config.destinations) if (d.repo && d.repo.initialized) starts.push({ check: d.id, readDataPercent: ver.readDataPercent });
        }
        vs.nextRunAt = cron.nextRunFor(sch, { afterMs: vs.lastFiredAt || now, lastRunAt: vs.lastFiredAt, createdAt: vs.anchorAt });
      }
    });
    for (const e of events) await rt.emit(e).catch(() => {});
    for (const s of starts) {
      try {
        if (s.check) rt.startCheck(s.check, { readDataPercent: s.readDataPercent, trigger: 'schedule' });
        else rt.startBackup(s.job.id, { trigger: s.trigger, attempt: s.attempt });
      } catch (err) { this.log(`scheduler: could not start ${s.job ? s.job.name : 'check'}: ${err.message}`); }
    }
  }
}

module.exports = { Scheduler, nextRunForJob, TICK_MS, MISSED_GRACE_MS };
