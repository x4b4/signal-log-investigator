// Signal: getting logs off a real computer. Instructions for each system, and
// turning what people actually end up with (Event Viewer XML, UTF-16 files,
// .evtx files, AWS exports) into the one-event-per-line text the parsers read.
import { isEvtx, readEvtx } from './evtx.js';
import { joinLogInputs, countLogLines, UNREAD_AUDIT } from './parse.js';

const entity = s => s.replace(/&(lt|gt|quot|apos|amp|#\d+|#x[0-9a-f]+);/gi, (m, e) => {
  const named = { lt: '<', gt: '>', quot: '"', apos: "'", amp: '&' }[e.toLowerCase()]; if (named) return named;
  const n = /^#x/i.test(e) ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10); return n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : ' ';
});
// Log text can be written by an attacker, so a value can never close its own quotes and add a field.
const clean = s => entity(s).replace(/"/g, "'").replace(/\s+/g, ' ').trim();
const KEEP = ['TargetUserName', 'SubjectUserName', 'IpAddress', 'LogonType', 'NewProcessName', 'CommandLine', 'WorkstationName', 'Status', 'SubStatus', 'ServiceName', 'TicketEncryptionType', 'ServiceFileName', 'ImagePath', 'ParentProcessName'];
const DEFENDER_LOG = 'Microsoft-Windows-Windows Defender/Operational';
const KEEP_SYSMON = ['User', 'SourceUser', 'Image', 'CommandLine', 'ParentImage', 'Initiated', 'Protocol', 'SourceIp', 'DestinationIp', 'DestinationPort', 'SourceImage', 'TargetImage', 'GrantedAccess', 'TargetObject', 'Details', 'TargetFilename', 'QueryName'];

const KEEP_DEFENDER = ['ThreatName', 'SeverityName', 'Path', 'DetectionUser', 'User', 'ProcessName', 'ActionName', 'ErrorDescription', 'NewValue'];

/** One Windows <Event> block as one line, or null when it has no ID or time. */
function eventLine(xml) {
  const id = xml.match(/<EventID\b[^>]*>\s*(\d+)\s*</)?.[1], when = xml.match(/\bSystemTime\s*=\s*["']([^"']+)["']/)?.[1];
  if (!id || !when) return null;
  const host = clean(xml.match(/<Computer>([^<]*)</)?.[1] || 'windows').replace(/[^\w.-]/g, '-'), channel = clean(xml.match(/<Channel>([^<]*)</)?.[1] || '');
  const f = {};
  for (const m of xml.matchAll(/<Data\s+Name\s*=\s*["']([\w. ]+)["']\s*>([\s\S]*?)<\/Data>/g)) f[m[1].replace(/ /g, '')] = clean(m[2]); // Defender writes "Threat Name"
  const extra = xml.match(/<UserData>([\s\S]*?)<\/UserData>/)?.[1] || '';
  for (const m of extra.matchAll(/<(\w+)>([^<]+)<\/\1>/g)) f[m[1]] ??= clean(m[2]);
  // In group changes Windows calls the group "TargetUserName" and the person "MemberName".
  if (/^47(28|32|56)$/.test(id)) { f.GroupName = f.TargetUserName; f.TargetUserName = (f.MemberName && f.MemberName !== '-' ? f.MemberName.match(/^CN=([^,]+)/i)?.[1] || f.MemberName : f.MemberSid) || 'unknown'; }
  const time = when.replace(/(\.\d{3})\d+/, '$1').replace(/(\d)$/, '$1Z');
  return `${time} ${/^[A-Za-z]/.test(host) ? host : 'pc-' + host} EventID=${id}${channel ? ` Channel="${channel}"` : ''}` + [...(/\/Operational$/.test(channel) && /-Sysmon\//.test(channel) ? KEEP_SYSMON : channel === DEFENDER_LOG ? KEEP_DEFENDER : KEEP), 'GroupName'].filter(k => f[k] && f[k] !== '-').map(k => ` ${k}="${f[k]}"`).join('');
}

/**
 * A whole-file JSON export, one record per line, or null when it isn't one. AWS saves CloudTrail as
 * {"Records":[...]}, Microsoft Graph as {"value":[...]}, Google Workspace as {"items":[...]}; other tools save a plain list. Read as it is, the file would count as one event.
 */
function jsonRecords(text) {
  if (!/^\s*(?:\{\s*(?:"@odata\.\w+"\s*:\s*(?:"(?:[^"\\]|\\.)*"|\d+)\s*,\s*)*"(?:Records|value)"\s*:\s*\[|\{\s*(?:"(?:kind|etag|nextPageToken)"\s*:\s*"(?:[^"\\]|\\.)*"\s*,\s*)*"items"\s*:\s*\[|\[\s*\{)/.test(text)) return null;
  // A pasted export may retain a byte-order mark that JSON.parse rejects.
  // Trim only for this attempt; unrecognized inputs keep their original text.
  let data; try { data = JSON.parse(text.trim()); } catch { return null; }
  const list = Array.isArray(data) ? data : data.Records ?? data.value ?? data.items;
  if (!Array.isArray(list) || !list.length || !list.every(r => r && typeof r === 'object' && !Array.isArray(r))) return null;
  return list.flatMap(splitActivity).map(r => JSON.stringify(r));
}
/** Google Workspace can put several events in one record. Each gets its own line. */
const splitActivity = r => r.id?.applicationName && Array.isArray(r.events) && r.events.length > 1 ? r.events.map(e => ({ ...r, events: [e] })) : [r];

// A Reports API activity can also be pasted by itself or as JSON lines.
// Only expand complete activity objects, never JSON fragments or nested
// message text. Reuse the same per-event representation as a list export.
function googleActivityLines(text) {
  let count = 0;
  const looksLikeActivity = raw => raw.includes('"applicationName"') && raw.includes('"events"');
  if (!looksLikeActivity(text)) return { text, count };
  const expand = raw => {
    if (!looksLikeActivity(raw)) return null;
    let record;
    try { record = JSON.parse(raw.trim()); } catch { return null; }
    if (!record || typeof record.id?.applicationName !== 'string' || !record.id.applicationName ||
        typeof record.id.time !== 'string' || !record.id.time || !Array.isArray(record.events) || !record.events.length) return null;
    // A single already-compact event stays byte-for-byte intact.
    if (record.events.length === 1 && !/[\r\n]/.test(raw)) return null;
    const rows = splitActivity(record).map(r => JSON.stringify(r));
    count += rows.length;
    return rows.join('\n');
  };
  const whole = text.trim();
  if (whole.startsWith('{') && whole.endsWith('}')) {
    const expanded = expand(whole);
    if (expanded !== null) return { text: expanded, count };
  }
  // Mixed inputs and NDJSON keep every other line and input boundary.
  const result = text.replace(/^[ \t]*\uFEFF?\{[^\r\n]*\}[ \t]*(?=\r?$)/gm, line => expand(line) ?? line);
  return { text: result, count };
}

// Read a CSV record without treating commas or doubled quotes inside a cell as separators.
function csvFields(row) {
  const fields = [];
  let at = 0;
  while (true) {
    if (row[at] === '"') {
      const start = ++at;
      while (true) {
        at = row.indexOf('"', at);
        if (at < 0) return null;
        if (row[at + 1] !== '"') break;
        at += 2;
      }
      fields.push(row.slice(start, at++).replaceAll('""', '"'));
    } else {
      const start = at;
      while (at < row.length && row[at] !== ',') {
        if (row[at] === '"') return null;
        at++;
      }
      fields.push(row.slice(start, at));
    }
    if (at === row.length) return fields;
    if (row[at++] !== ',') return null;
  }
}

// Split a well-formed CSV body at record boundaries, not at newlines inside
// quoted cells. If quoting is malformed, keep complete records before the
// damage and mark the remaining physical lines unread rather than guessing.
function csvRows(text) {
  const rows = [];
  let start = 0, quoted = false, atStart = true, closed = false;
  const damaged = () => ({ rows, tail: text.slice(start) });
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') i++;
        else { quoted = false; closed = true; }
      }
      continue;
    }
    if (c === '\n' || (c === '\r' && text[i + 1] === '\n')) {
      rows.push(text.slice(start, i));
      if (c === '\r') i++;
      start = i + 1; atStart = true; closed = false;
    } else if (c === ',') {
      atStart = true; closed = false;
    } else if (c === '"') {
      if (!atStart || closed) return damaged();
      quoted = true; atStart = false;
    } else {
      if (closed) return damaged();
      atStart = false;
    }
  }
  if (quoted) return damaged();
  rows.push(text.slice(start));
  return { rows, tail: '' };
}

// A CSV field can contain text that looks like a standalone log. Preserve
// unread records losslessly on a single line so they never become findings.
const unreadAudit = row => UNREAD_AUDIT + JSON.stringify(row).replaceAll('<', '\\u003c');
/** A Microsoft 365 audit CSV keeps each record as JSON in its AuditData column. */
function auditCsv(text) {
  // Copy/paste can add blank lines before the CSV header. Skip only those
  // empty lines for this format check, never a nonblank log or input boundary.
  // Otherwise quoted metadata might be parsed as an unrelated physical log.
  text = text.replace(/^(?:\uFEFF)?(?:[ \t]*\r?\n)+/, '');
  const newline = text.indexOf('\n');
  const head = newline < 0 ? text : text.slice(0, newline).replace(/\r$/, '');
  const columns = csvFields(head.replace(/^\uFEFF/, ''));
  const index = columns?.indexOf('AuditData') ?? -1;
  if (index < 0) return null;
  const body = newline < 0 ? '' : text.slice(newline + 1);
  const { rows, tail } = csvRows(body);
  const ambiguous = columns.lastIndexOf('AuditData') !== index;
  const records = rows.filter(r => r.trim()).map(r => {
    if (ambiguous) return unreadAudit(r);
    const fields = csvFields(r);
    if (!fields || fields.length !== columns.length) return unreadAudit(r);
    const value = fields[index];
    try {
      const record = JSON.parse(value);
      // Valid JSON cannot contain a literal newline inside a string. Keep
      // its original tokens, replacing only record-formatting line breaks.
      return record && typeof record === 'object' && !Array.isArray(record) ? value.trim().replace(/\r?\n/g, ' ') : unreadAudit(r);
    } catch { return unreadAudit(r); }
  });
  return records.concat(tail.split(/\r?\n/).filter(r => r.trim()).map(unreadAudit));
}

const EVENT_VIEWER = /^\uFEFF?"?(?:Level|Keywords)"?[,\t]"?Date and Time"?[,\t]"?Source"?[,\t]"?Event ID/im;
/** What to do about lines Signal can't read, when they look like something people often add by mistake. '' for anything else. */
export function whyUnread(lines) {
  const text = lines.slice(0, 20).join('\n');
  if (EVENT_VIEWER.test(text)) return 'This looks like a list from Event Viewer. Save it again and choose XML as the type, because this one leaves out details Signal needs.';
  if (/^\s*(?:<!doctype html|<html\b)/i.test(text)) return 'This is a web page, not a log. Download the log file itself.';
  return '';
}

/** Replace Windows event XML with one line per event, and split JSON exports. Everything else is left exactly as it was. */
export function prepare(text) {
  let converted = 0, note = '';
  const records = jsonRecords(text) ?? auditCsv(text);
  if (records) return { text: records.join('\n'), converted: records.length, note: `Split the file into ${records.length.toLocaleString('en-US')} record${records.length === 1 ? '' : 's'}, one per line.` };
  const google = googleActivityLines(text);
  text = google.text;
  if (/<Event\b/.test(text)) {
    // Only read standalone XML blocks: a JSON field or message can contain
    // Event-shaped text. Recognizing it as an event would replace the actual
    // record with unrelated evidence. Adjacent events and export wrappers
    // are allowed, but wrappers elsewhere must remain part of their logs.
    text = text.replace(/^[ \t]*\uFEFF?(?:(?:<\?xml[^>]*\?>|<Events\b[^>]*>)[ \t\r\n]*)*((?:<Event\b[^>]*>[\s\S]*?<\/Event>[ \t\r\n]*)+)(?:<\/Events>)?/gm, (block, events) => {
      const before = converted;
      const result = events.replace(/<Event\b[^>]*>[\s\S]*?<\/Event>/g, m => {
        const l = eventLine(m); if (!l) return m;
        converted++; return `\n${l}\n`;
      });
      return converted === before ? block : `\n${result}\n`;
    });
  }
  // Headings that journalctl and the Mac log tool add. They aren't events.
  text = text.replace(/^-- (?:Logs begin|Journal begins|Boot |Reboot|No entries).*$/gm, '').replace(/^Timestamp\s+\(process\)\[PID\]\s*$/gm, '');
  if (converted) { text = text.split(/\r?\n/).filter(l => l.trim()).join('\n'); note = `Turned ${converted.toLocaleString('en-US')} Windows event${converted === 1 ? '' : 's'} into one line each.`; }
  else if (EVENT_VIEWER.test(text)) note = whyUnread([text]);
  if (google.count) {
    const summary = `Read ${google.count.toLocaleString('en-US')} Google Workspace event${google.count === 1 ? '' : 's'}, one per line.`;
    note = note ? `${summary} ${note}` : summary;
  }
  return { text, converted: converted + google.count, note };
}

/** Apply the same per-input limit to pasted and imported logs before analysis.
 * Preparation converts exported records to the lines the parser will count;
 * the drafts themselves stay untouched if either input is too large. */
export function prepareAnalysisInputs(current, baseline) {
  const ready = prepare(current);
  if (countLogLines(ready.text, 100000) > 100000) return { problem: 'current' };
  const baseRaw = prepare(baseline).text.trim();
  if (countLogLines(baseRaw, 100000) > 100000) return { problem: 'baseline' };
  return { ready, baseRaw };
}

// Keep file selections in order. Clearing or replacing the intake starts a
// new queue immediately: an older read may finish, but it cannot publish.
export function createImportQueue(onPending = () => {}) {
  let generation = 0, waiting = 0, tail = Promise.resolve();
  const pending = () => waiting;
  const cancel = () => {
    const count = waiting;
    generation++; waiting = 0; tail = Promise.resolve();
    if (count) onPending(0);
    return count;
  };
  const enqueue = task => {
    const started = generation, current = () => started === generation;
    waiting++; onPending(waiting);
    const result = tail.then(async () => {
      if (!current()) return false;
      try { return await task(current); }
      finally { if (current()) onPending(--waiting); }
    });
    tail = result.catch(() => false);
    return result;
  };
  return { pending, cancel, enqueue };
}

// Both replacement and append must fit the investigation limit. A rejected
// selection leaves the exact draft intact, including a pasted export.
export function planImportedLogs(current, parts, replace = false) {
  const incoming = joinLogInputs(parts);
  if (!incoming.trim()) return { text: current, accepted: false };
  const count = countLogLines(incoming, 100000);
  if (!count) return { text: current, accepted: false, problem: 'No log lines to investigate. Your current logs were kept.' };
  const tooLarge = () => ({ text: current, accepted: false, problem: 'Signal handles up to 100,000 lines per case. Your current logs were kept.' });
  if (count > 100000) return tooLarge();
  if (replace) return { text: incoming, accepted: true };
  // Convert a pasted whole-file export before appending a separate input.
  // Once joined, the JSON/CSV wrapper is no longer a standalone export.
  const prepared = prepare(current);
  const text = joinLogInputs([prepared.converted ? prepared.text : current, incoming]);
  if (countLogLines(prepared.text, 100000) + count > 100000) return tooLarge();
  return { text, accepted: true };
}

// A separate baseline import never replaces current evidence. Its own limit
// prevents an oversized comparison from stalling the browser.
export function planBaselineLogs(current, parts) {
  const incoming = joinLogInputs(parts);
  if (!incoming.trim()) return { text: current, accepted: false };
  if (!countLogLines(incoming, 100000)) return { text: current, accepted: false, problem: 'No log lines to compare. Your current baseline was kept.' };
  // A pasted whole-file export must be prepared before adding the separator,
  // otherwise its JSON/XML wrapper can obscure records during the comparison.
  const text = joinLogInputs([prepare(current).text, incoming]);
  if (countLogLines(text, 100000) > 100000) return { text: current, accepted: false, problem: 'Signal handles up to 100,000 baseline lines. Your current baseline was kept.' };
  return { text, accepted: true };
}

/** Read a file's bytes as text. PowerShell often writes UTF-16. Windows .evtx files aren't text, so their events come back `ready`, as lines. */
export function decodeFile(buffer) {
  const b = new Uint8Array(buffer);
  if (isEvtx(b)) {
    const { events, damaged } = readEvtx(b, eventLine), many = n => `${n.toLocaleString('en-US')} Windows event${n === 1 ? '' : 's'}`;
    if (!events.length) return { text: '', problem: damaged ? "Signal couldn't read that .evtx file. In Event Viewer, open it, choose Save All Events As, and pick XML." : 'That .evtx file has no events in it.' };
    return { text: events.join('\n'), ready: true, note: `Read ${many(events.length)}.${damaged ? ` At least ${damaged.toLocaleString('en-US')} more ${damaged === 1 ? 'was' : 'were'} damaged and left out.` : ''}` };
  }
  const kind = b[0] === 0xff && b[1] === 0xfe ? 'utf-16le' : b[0] === 0xfe && b[1] === 0xff ? 'utf-16be' : 'utf-8';
  return { text: new TextDecoder(kind).decode(b).replace(/^\uFEFF/, '') };
}

export const SYSTEMS = [
  { id: 'windows', name: 'Windows', steps: [
    ['Open PowerShell as an administrator', 'Right-click the Start button and pick Terminal (Admin) or PowerShell (Admin).'],
    ['Paste this and press Enter', 'It copies the last 7 days of logins, account changes, new services and antivirus alerts into a file. It only reads. It doesn\'t change anything.'],
    ['Add the file here', 'Look for signal-logs.xml in your Downloads folder.']],
    command: `& { Get-WinEvent -FilterHashtable @{LogName='Security','System'; Id=4624,4625,4672,4688,4697,4720,4728,4732,4740,1102,7045; StartTime=(Get-Date).AddDays(-7)} -MaxEvents 5000; Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117,1118,1119,5001,5007,5010,5012; StartTime=(Get-Date).AddDays(-7)} -MaxEvents 1000 -ErrorAction SilentlyContinue } | ForEach-Object { $_.ToXml() } | Set-Content "$HOME\\Downloads\\signal-logs.xml" -Encoding UTF8`,
    note: 'You can also use Event Viewer: open Windows Logs, then Security, choose Save All Events As, then add that file. Some Windows computers don\'t record failed logins, so finding none doesn\'t prove there weren\'t any. If you use Sysmon, save its log the same way: Applications and Services Logs, Microsoft, Windows, Sysmon, Operational.' },
  { id: 'mac', name: 'Mac', steps: [
    ['Open Terminal', 'Press Command and Space, type Terminal and press Return.'],
    ['Paste this and press Return', 'It copies the last 3 days of admin commands and remote logins into a file. It can take a few minutes. It only reads.'],
    ['Add the file here', 'Look for signal-logs.txt in your Downloads folder.']],
    command: `/usr/bin/log show --last 3d --style syslog --predicate 'process == "sudo" OR process BEGINSWITH "sshd"' > ~/Downloads/signal-logs.txt`,
    note: 'Macs don\'t keep much of this. If the file is almost empty, it means nobody used admin commands or logged in remotely in that time, or it wasn\'t recorded.' },
  { id: 'linux', name: 'Linux', steps: [
    ['Open a terminal', 'On a server, that\'s the window you already log in with.'],
    ['Paste this and press Enter', 'It copies the last 7 days of logins, admin commands and account changes into a file. It asks for your password because these logs are protected. It only reads.'],
    ['Add the file here', 'Look for signal-logs.txt in your home folder.']],
    command: `sudo journalctl --since "7 days ago" -o short-iso -t sshd -t sshd-session -t sudo -t useradd -t usermod -t passwd -t CRON -t crontab > ~/signal-logs.txt`,
    note: 'If your system doesn\'t have journalctl, use /var/log/auth.log or /var/log/secure instead.' }
];
export const guessSystem = agent => /windows/i.test(agent) ? 'windows' : /mac|iphone|ipad/i.test(agent) ? 'mac' : /linux|cros/i.test(agent) ? 'linux' : 'windows';
