'use strict';
// Schedule arithmetic for the backup scheduler: cron parsing, time-zone aware
// "next run" computation and the friendly schedule types the dashboard
// offers. Pure functions only — no I/O — so they are unit-tested directly.
//
// Time zones use the IANA database built into Node (Intl). Daylight-saving
// rules: a wall-clock time that does not exist on a given day (spring forward)
// is skipped for that day; a wall-clock time that occurs twice (fall back)
// runs once, on its first occurrence.

const MINUTE = 60_000;
const MAX_SEARCH_ITERATIONS = 200_000;

const MONTH_NAMES = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };
const DOW_NAMES = { sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6 };
const MACROS = {
  '@yearly': '0 0 1 1 *', '@annually': '0 0 1 1 *', '@monthly': '0 0 1 * *',
  '@weekly': '0 0 * * 0', '@daily': '0 0 * * *', '@midnight': '0 0 * * *', '@hourly': '0 * * * *',
};

class ScheduleError extends Error {
  constructor(message) { super(message); this.status = 400; this.expose = true; }
}

// ─── Time zones ──────────────────────────────────────────────────────────────
const formatters = new Map();
function formatterFor(tz) {
  let f = formatters.get(tz);
  if (!f) {
    f = new Intl.DateTimeFormat('en-US', {
      timeZone: tz, hourCycle: 'h23', weekday: 'short',
      year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric',
    });
    formatters.set(tz, f);
  }
  return f;
}

function isValidTimeZone(tz) {
  if (typeof tz !== 'string' || !tz || tz.length > 64 || !/^[A-Za-z0-9_+\-/]+$/.test(tz)) return false;
  try { formatterFor(tz); return true; } catch { return false; }
}

function systemTimeZone() {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch { return 'UTC'; }
}

const WD = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };
// Wall-clock components of an instant in a time zone.
function zonedParts(ms, tz) {
  const parts = {};
  for (const p of formatterFor(tz).formatToParts(new Date(ms))) parts[p.type] = p.value;
  return {
    year: +parts.year, month: +parts.month, day: +parts.day,
    hour: +parts.hour % 24, minute: +parts.minute, dow: WD[parts.weekday],
  };
}

const localKey = p => `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}`;

// The first instant whose wall-clock time in `tz` is year-month-day hour:minute,
// or null when that wall-clock time does not exist (DST gap).
function zonedToUtc(year, month, day, hour, minute, tz) {
  const guess = Date.UTC(year, month - 1, day, hour, minute);
  const want = `${year}-${month}-${day} ${hour}:${minute}`;
  // Offsets are within ±14 h; scan candidate offsets in 15-minute steps and
  // keep the earliest exact match (the first occurrence of a repeated time).
  let best = null;
  for (let off = -14 * 60; off <= 14 * 60; off += 15) {
    const t = guess - off * MINUTE;
    if (localKey(zonedParts(t, tz)) === want && (best === null || t < best)) best = t;
  }
  return best;
}

// ─── Cron ────────────────────────────────────────────────────────────────────
function parseField(raw, min, max, names, label) {
  const out = new Set();
  const value = v => {
    const lower = String(v).toLowerCase();
    if (names && Object.prototype.hasOwnProperty.call(names, lower)) return names[lower];
    if (!/^\d{1,4}$/.test(v)) throw new ScheduleError(`Invalid ${label} value "${v}".`);
    return parseInt(v, 10);
  };
  for (const part of raw.split(',')) {
    if (!part) throw new ScheduleError(`Empty ${label} entry.`);
    const [rangePart, stepPart, extra] = part.split('/');
    if (extra !== undefined) throw new ScheduleError(`Invalid ${label} step "${part}".`);
    let step = 1;
    if (stepPart !== undefined) {
      if (!/^\d{1,4}$/.test(stepPart) || +stepPart < 1) throw new ScheduleError(`Invalid ${label} step "${part}".`);
      step = +stepPart;
    }
    let lo, hi;
    if (rangePart === '*') { lo = min; hi = max; }
    else if (rangePart.includes('-')) {
      const [a, b, c] = rangePart.split('-');
      if (c !== undefined) throw new ScheduleError(`Invalid ${label} range "${part}".`);
      lo = value(a); hi = value(b);
    } else {
      lo = value(rangePart);
      hi = stepPart !== undefined ? max : lo;
    }
    if (label === 'day-of-week') { if (lo === 7) lo = 0; if (hi === 7 && lo !== 0) hi = 6; }
    if (lo < min || hi > (label === 'day-of-week' ? 7 : max) || lo > hi) throw new ScheduleError(`${label} value out of range in "${part}".`);
    for (let v = lo; v <= hi; v += step) out.add(label === 'day-of-week' && v === 7 ? 0 : v);
  }
  return out;
}

function parseCron(expression) {
  if (typeof expression !== 'string') throw new ScheduleError('Cron expression must be text.');
  let expr = expression.trim().replace(/\s+/g, ' ');
  if (expr.length > 200) throw new ScheduleError('Cron expression is too long.');
  if (MACROS[expr.toLowerCase()]) expr = MACROS[expr.toLowerCase()];
  const fields = expr.split(' ');
  if (fields.length !== 5) throw new ScheduleError('Cron expressions need 5 fields: minute hour day-of-month month day-of-week.');
  const [mi, h, dom, mon, dow] = fields;
  const lastDay = dom.toUpperCase() === 'L';
  return {
    source: expr,
    minutes: parseField(mi, 0, 59, null, 'minute'),
    hours: parseField(h, 0, 23, null, 'hour'),
    dom: lastDay ? null : parseField(dom, 1, 31, null, 'day-of-month'),
    lastDayOfMonth: lastDay,
    months: parseField(mon, 1, 12, MONTH_NAMES, 'month'),
    dow: parseField(dow, 0, 6, DOW_NAMES, 'day-of-week'),
    domStar: dom === '*',
    dowStar: dow === '*',
  };
}

const daysInMonth = (y, m) => new Date(Date.UTC(y, m, 0)).getUTCDate();

function dayMatches(c, p) {
  const domOk = c.lastDayOfMonth ? p.day === daysInMonth(p.year, p.month) : c.dom.has(p.day);
  const dowOk = c.dow.has(p.dow);
  // Vixie cron: when both fields are restricted, either may match.
  if (!c.domStar && !c.dowStar && !c.lastDayOfMonth) return domOk || dowOk;
  if (c.lastDayOfMonth && !c.dowStar) return domOk && dowOk;
  if (!c.domStar || c.lastDayOfMonth) return domOk;
  if (!c.dowStar) return dowOk;
  return true;
}

// First instant strictly after `afterMs` matching the cron spec in `tz`.
// `skipLocalKey` suppresses a second run at a repeated wall-clock time.
function nextCronRun(cron, afterMs, tz, { skipLocalKey = null, horizonMs = 5 * 366 * 86400_000 } = {}) {
  let t = Math.floor(afterMs / MINUTE) * MINUTE + MINUTE;
  const limit = afterMs + horizonMs;
  for (let i = 0; i < MAX_SEARCH_ITERATIONS && t <= limit; i++) {
    const p = zonedParts(t, tz);
    if (!cron.months.has(p.month) || !dayMatches(cron, p)) {
      // Jump towards the next local midnight without overshooting it (a DST
      // change can shorten a day by up to an hour).
      const toMidnight = (24 * 60) - (p.hour * 60 + p.minute);
      t += Math.max(1, toMidnight - 60) * MINUTE;
      continue;
    }
    if (!cron.hours.has(p.hour)) { t += (60 - p.minute) * MINUTE; continue; }
    if (!cron.minutes.has(p.minute)) { t += MINUTE; continue; }
    if (skipLocalKey && localKey(p) === skipLocalKey) { t += MINUTE; continue; }
    return t;
  }
  return null;
}

// ─── Friendly schedule types ─────────────────────────────────────────────────
const TIME_RE = /^([01]?\d|2[0-3]):([0-5]\d)$/;
function parseTime(v, label = 'time') {
  const m = TIME_RE.exec(String(v || ''));
  if (!m) throw new ScheduleError(`Invalid ${label} "${v}" (use HH:MM, 24-hour).`);
  return { hour: +m[1], minute: +m[2] };
}

const SCHEDULE_TYPES = ['interval', 'hourly', 'daily', 'weekly', 'monthly', 'once', 'cron'];

// Validate and normalise a schedule definition coming from the dashboard.
function normalizeSchedule(input, { defaultTz = 'UTC' } = {}) {
  if (!input || typeof input !== 'object') throw new ScheduleError('Invalid schedule.');
  const type = String(input.type || '');
  if (!SCHEDULE_TYPES.includes(type)) throw new ScheduleError(`Unknown schedule type "${type}".`);
  const timezone = input.timezone ? String(input.timezone) : defaultTz;
  if (!isValidTimeZone(timezone)) throw new ScheduleError(`Unknown time zone "${timezone}".`);
  const out = {
    id: typeof input.id === 'string' && /^[a-z0-9-]{6,40}$/.test(input.id) ? input.id : null,
    type, timezone, enabled: input.enabled !== false,
  };
  switch (type) {
    case 'interval': {
      const n = parseInt(input.everyMinutes, 10);
      if (!Number.isFinite(n) || n < 5 || n > 44_640) throw new ScheduleError('Interval must be between 5 minutes and 31 days.');
      out.everyMinutes = n;
      break;
    }
    case 'hourly': {
      const m = parseInt(input.minute ?? 0, 10);
      if (!(m >= 0 && m <= 59)) throw new ScheduleError('Minute past the hour must be 0–59.');
      out.minute = m;
      const every = parseInt(input.everyHours ?? 1, 10);
      if (!(every >= 1 && every <= 12) || 24 % every !== 0) throw new ScheduleError('Hourly step must divide 24 (1, 2, 3, 4, 6, 8 or 12).');
      out.everyHours = every;
      break;
    }
    case 'daily': parseTime(input.time); out.time = String(input.time).padStart(5, '0'); break;
    case 'weekly': {
      parseTime(input.time); out.time = String(input.time).padStart(5, '0');
      const days = Array.isArray(input.days) ? [...new Set(input.days.map(d => parseInt(d, 10)))].filter(d => d >= 0 && d <= 6).sort() : [];
      if (!days.length) throw new ScheduleError('Pick at least one day of the week.');
      out.days = days;
      break;
    }
    case 'monthly': {
      parseTime(input.time); out.time = String(input.time).padStart(5, '0');
      if (input.dayOfMonth === 'last') out.dayOfMonth = 'last';
      else {
        const d = parseInt(input.dayOfMonth, 10);
        if (!(d >= 1 && d <= 31)) throw new ScheduleError('Day of month must be 1–31 or "last".');
        out.dayOfMonth = d;
      }
      break;
    }
    case 'once': {
      const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/.exec(String(input.at || ''));
      if (!m) throw new ScheduleError('One-off schedules need a date and time (YYYY-MM-DDTHH:MM).');
      if (zonedToUtc(+m[1], +m[2], +m[3], +m[4], +m[5], timezone) == null) {
        throw new ScheduleError('That time does not exist in the selected time zone (daylight-saving change).');
      }
      out.at = String(input.at);
      break;
    }
    case 'cron': parseCron(input.expression); out.expression = String(input.expression).trim().replace(/\s+/g, ' '); break;
  }
  return out;
}

function scheduleToCron(s) {
  switch (s.type) {
    case 'hourly': return `${s.minute} ${s.everyHours > 1 ? `*/${s.everyHours}` : '*'} * * *`;
    case 'daily': { const t = parseTime(s.time); return `${t.minute} ${t.hour} * * *`; }
    case 'weekly': { const t = parseTime(s.time); return `${t.minute} ${t.hour} * * ${s.days.join(',')}`; }
    case 'monthly': { const t = parseTime(s.time); return `${t.minute} ${t.hour} ${s.dayOfMonth === 'last' ? 'L' : s.dayOfMonth} * *`; }
    case 'cron': return s.expression;
    default: return null;
  }
}

// Next run strictly after `afterMs`.
//   lastRunAt   — when this schedule last fired (anchors interval schedules
//                 and suppresses a repeat at a duplicated DST wall time)
//   createdAt   — anchor for interval schedules that never ran
function nextRunFor(schedule, { afterMs, lastRunAt = null, createdAt = null } = {}) {
  if (!schedule || schedule.enabled === false) return null;
  const tz = schedule.timezone || 'UTC';
  if (schedule.type === 'interval') {
    const every = schedule.everyMinutes * MINUTE;
    const anchor = lastRunAt || createdAt || afterMs;
    let next = anchor + every;
    if (next <= afterMs) next = afterMs + MINUTE - (afterMs % MINUTE); // overdue → due now
    return next;
  }
  if (schedule.type === 'once') {
    const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/.exec(schedule.at);
    const at = zonedToUtc(+m[1], +m[2], +m[3], +m[4], +m[5], tz);
    if (at == null) return null;
    if (lastRunAt && lastRunAt >= at) return null; // already ran
    return at > afterMs ? at : (lastRunAt ? null : at);
  }
  const cron = parseCron(scheduleToCron(schedule));
  const skip = lastRunAt ? localKey(zonedParts(lastRunAt, tz)) : null;
  return nextCronRun(cron, afterMs, tz, { skipLocalKey: skip });
}

const DOW_LABEL = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
function describeSchedule(s) {
  const tz = s.timezone && s.timezone !== 'UTC' ? ` (${s.timezone})` : ' (UTC)';
  switch (s.type) {
    case 'interval': return s.everyMinutes % 60 === 0 ? `Every ${s.everyMinutes / 60} hour(s)` : `Every ${s.everyMinutes} minutes`;
    case 'hourly': return `${s.everyHours > 1 ? `Every ${s.everyHours} hours` : 'Hourly'} at :${String(s.minute).padStart(2, '0')}${tz}`;
    case 'daily': return `Daily at ${s.time}${tz}`;
    case 'weekly': return `${s.days.map(d => DOW_LABEL[d]).join(', ')} at ${s.time}${tz}`;
    case 'monthly': return `Monthly on ${s.dayOfMonth === 'last' ? 'the last day' : `day ${s.dayOfMonth}`} at ${s.time}${tz}`;
    case 'once': return `Once at ${s.at.replace('T', ' ')}${tz}`;
    case 'cron': return `Cron "${s.expression}"${tz}`;
    default: return 'Unknown schedule';
  }
}

// Maintenance window: runs may only start inside [start, end) local time on
// the listed days. A window whose end is earlier than its start spans midnight.
function normalizeWindow(input, { defaultTz = 'UTC' } = {}) {
  if (!input || input.enabled === false) return null;
  const start = parseTime(input.start, 'window start');
  const end = parseTime(input.end, 'window end');
  const timezone = input.timezone || defaultTz;
  if (!isValidTimeZone(timezone)) throw new ScheduleError(`Unknown time zone "${timezone}".`);
  const days = Array.isArray(input.days) && input.days.length
    ? [...new Set(input.days.map(d => parseInt(d, 10)))].filter(d => d >= 0 && d <= 6).sort() : [0, 1, 2, 3, 4, 5, 6];
  if (start.hour === end.hour && start.minute === end.minute) throw new ScheduleError('Maintenance window start and end must differ.');
  return { enabled: true, start: input.start.padStart(5, '0'), end: input.end.padStart(5, '0'), timezone, days };
}

function inWindow(win, ms) {
  if (!win) return true;
  const p = zonedParts(ms, win.timezone);
  const s = parseTime(win.start), e = parseTime(win.end);
  const cur = p.hour * 60 + p.minute, a = s.hour * 60 + s.minute, b = e.hour * 60 + e.minute;
  if (a < b) return win.days.includes(p.dow) && cur >= a && cur < b;
  // Spans midnight: the part after midnight belongs to the previous day's window.
  if (cur >= a) return win.days.includes(p.dow);
  if (cur < b) return win.days.includes((p.dow + 6) % 7);
  return false;
}

// Earliest instant >= fromMs inside the window (minute resolution).
function nextWindowStart(win, fromMs) {
  if (!win) return fromMs;
  let t = Math.ceil(fromMs / MINUTE) * MINUTE;
  for (let i = 0; i < 8 * 24 * 60; i++) {
    if (inWindow(win, t)) return t;
    t += MINUTE;
  }
  return null;
}

module.exports = {
  ScheduleError, parseCron, nextCronRun, nextRunFor, normalizeSchedule, scheduleToCron, describeSchedule,
  isValidTimeZone, systemTimeZone, zonedParts, zonedToUtc, normalizeWindow, inWindow, nextWindowStart,
  SCHEDULE_TYPES,
};
