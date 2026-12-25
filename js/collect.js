// Signal: getting logs off a real computer. Instructions for each system, and
// turning what people actually end up with (Event Viewer XML, UTF-16 files,
// compressed logs, .evtx files, AWS exports) into the one-event-per-line text the parsers read.
import { isEvtx, readEvtx } from './evtx.js';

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
 * {"Records":[...]}, Microsoft Graph as {"value":[...]}; other tools save a plain list. Read as it is, the file would count as one event.
 */
function jsonRecords(text) {
  if (!/^\s*(?:\{\s*(?:"@odata\.\w+"\s*:\s*(?:"[^"]*"|\d+)\s*,\s*)*"(?:Records|value)"\s*:\s*\[|\[\s*\{)/.test(text)) return null;
  let data; try { data = JSON.parse(text); } catch { return null; }
  const list = Array.isArray(data) ? data : data.Records ?? data.value;
  if (!Array.isArray(list) || !list.length || !list.every(r => r && typeof r === 'object' && !Array.isArray(r))) return null;
  return list.map(r => JSON.stringify(r));
}

/** A Microsoft 365 audit CSV keeps each record as JSON in its AuditData column. A row without one is left as it was. */
function auditCsv(text) {
  const [head, ...rows] = text.split(/\r?\n/);
  if (!/(^|,)"?AuditData"?(,|$)/.test(head)) return null;
  return rows.filter(r => r.trim()).map(r => r.match(/(?:^|,)"(\{"".*\})"(?=,|$)/)?.[1].replaceAll('""', '"') ?? r);
}

const EVENT_VIEWER = /^\uFEFF?"?(?:Level|Keywords)"?[,\t]"?Date and Time"?[,\t]"?Source"?[,\t]"?Event ID/im;
/** What to do about lines Signal can't read, when they look like something people often add by mistake. '' for anything else. */
export function whyUnread(lines) {
  const text = lines.slice(0, 20).join('\n');
  if (EVENT_VIEWER.test(text)) return 'This looks like a list from Event Viewer. Save it again and choose XML as the type, because this one leaves out details Signal needs.';
  if (/^\s*(?:<!doctype html|<html\b)/i.test(text)) return 'This is a web page, not a log. Download the log file itself.';
  if (/^\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d \[\w+\] \d+#\d+:/m.test(text) || /^\[\w{3} \w{3} +\d+ [\d:.]+ \d{4}\] \[[\w:]+\] \[pid /m.test(text)) return 'This looks like a web server\'s error log. Add its access log instead, usually access.log in the same folder.';
  return '';
}

/** Replace Windows event XML with one line per event, and split JSON exports. Everything else is left exactly as it was. */
export function prepare(text) {
  let converted = 0, note = '';
  const records = jsonRecords(text) ?? auditCsv(text);
  if (records) return { text: records.join('\n'), converted: records.length, note: `Split the file into ${records.length.toLocaleString('en-US')} record${records.length === 1 ? '' : 's'}, one per line.` };
  if (/<Event\b/.test(text)) {
    text = text.replace(/<Event\b[^>]*>[\s\S]*?<\/Event>/g, m => { const l = eventLine(m); if (!l) return m; converted++; return `\n${l}\n`; });
    if (converted) text = text.replace(/<\?xml[^>]*\?>|<\/?Events\b[^>]*>/g, '\n');
  }
  // Headings that journalctl and the Mac log tool add. They aren't events.
  text = text.replace(/^-- (?:Logs begin|Journal begins|Boot |Reboot|No entries).*$/gm, '').replace(/^Timestamp\s+\(process\)\[PID\]\s*$/gm, '');
  if (converted) { text = text.split(/\r?\n/).filter(l => l.trim()).join('\n'); note = `Turned ${converted.toLocaleString('en-US')} Windows event${converted === 1 ? '' : 's'} into one line each.`; }
  else if (EVENT_VIEWER.test(text)) note = whyUnread([text]);
  return { text, converted, note };
}

export const MAX_BYTES = 40_000_000;
/**
 * Unpack a gzip file, such as auth.log.2.gz. Goes by the first bytes, not the name, and stops at
 * `limit`, because a tiny file can unpack to something enormous.
 */
export async function unpack(buffer, name = 'That file', limit = MAX_BYTES) {
  const b = new Uint8Array(buffer);
  if (b[0] === 0x50 && b[1] === 0x4b && b[2] === 3 && b[3] === 4) return { problem: `${name} is a .zip file. Unzip it first, then add the files inside.` };
  if (b[0] !== 0x1f || b[1] !== 0x8b) return { buffer };
  if (typeof DecompressionStream === 'undefined') return { problem: `This browser can't open compressed files. Unpack ${name} first, then add it.` };
  const parts = []; let size = 0;
  const reader = new Blob([b]).stream().pipeThrough(new DecompressionStream('gzip')).getReader();
  try {
    for (;;) {
      const { done, value } = await reader.read(); if (done) break;
      size += value.length;
      if (size > limit) { reader.cancel().catch(() => {}); return { problem: `${name} is larger than ${Math.round(limit / 1e6)} MB once unpacked, so Signal skipped it. Try fewer days.` }; }
      parts.push(value);
    }
  } catch { return { problem: `${name} is damaged or incomplete, so Signal couldn't unpack it. None of it was added.` }; }
  const out = new Uint8Array(size); let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  // A .tar.gz holds several files, which would run together with their headers.
  if (size > 262 && new TextDecoder().decode(out.subarray(257, 262)) === 'ustar') return { problem: `${name} holds several files. Unpack it first, then add the logs inside.` };
  return { buffer: out.buffer };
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
