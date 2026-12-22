// Signal: getting logs off a real computer. Instructions for each system, and
// turning what people actually end up with (Event Viewer XML, UTF-16 files)
// into the one-event-per-line text the parsers read.

const entity = s => s.replace(/&(lt|gt|quot|apos|amp|#\d+|#x[0-9a-f]+);/gi, (m, e) => {
  const named = { lt: '<', gt: '>', quot: '"', apos: "'", amp: '&' }[e.toLowerCase()]; if (named) return named;
  const n = /^#x/i.test(e) ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10); return n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : ' ';
});
// Log text can be written by an attacker, so a value can never close its own quotes and add a field.
const clean = s => entity(s).replace(/"/g, "'").replace(/\s+/g, ' ').trim();
const KEEP = ['TargetUserName', 'SubjectUserName', 'IpAddress', 'LogonType', 'NewProcessName', 'CommandLine', 'WorkstationName', 'Status', 'SubStatus'];

/** One Windows <Event> block as one line, or null when it has no ID or time. */
function eventLine(xml) {
  const id = xml.match(/<EventID\b[^>]*>\s*(\d+)\s*</)?.[1], when = xml.match(/\bSystemTime\s*=\s*["']([^"']+)["']/)?.[1];
  if (!id || !when) return null;
  const host = clean(xml.match(/<Computer>([^<]*)</)?.[1] || 'windows').replace(/[^\w.-]/g, '-'), channel = clean(xml.match(/<Channel>([^<]*)</)?.[1] || '');
  const f = {};
  for (const m of xml.matchAll(/<Data\s+Name\s*=\s*["']([\w.]+)["']\s*>([\s\S]*?)<\/Data>/g)) f[m[1]] = clean(m[2]);
  const extra = xml.match(/<UserData>([\s\S]*?)<\/UserData>/)?.[1] || '';
  for (const m of extra.matchAll(/<(\w+)>([^<]+)<\/\1>/g)) f[m[1]] ??= clean(m[2]);
  // In group changes Windows calls the group "TargetUserName" and the person "MemberName".
  if (/^47(28|32|56)$/.test(id)) { f.GroupName = f.TargetUserName; f.TargetUserName = (f.MemberName && f.MemberName !== '-' ? f.MemberName.match(/^CN=([^,]+)/i)?.[1] || f.MemberName : f.MemberSid) || 'unknown'; }
  const time = when.replace(/(\.\d{3})\d+/, '$1').replace(/(\d)$/, '$1Z');
  return `${time} ${/^[A-Za-z]/.test(host) ? host : 'pc-' + host} EventID=${id}${channel ? ` Channel="${channel}"` : ''}` + [...KEEP, 'GroupName'].filter(k => f[k] && f[k] !== '-').map(k => ` ${k}="${f[k]}"`).join('');
}

/** Replace Windows event XML with one line per event. Everything else is left exactly as it was. */
export function prepare(text) {
  let converted = 0, note = '';
  if (/<Event\b/.test(text)) {
    text = text.replace(/<Event\b[^>]*>[\s\S]*?<\/Event>/g, m => { const l = eventLine(m); if (!l) return m; converted++; return `\n${l}\n`; });
    if (converted) text = text.replace(/<\?xml[^>]*\?>|<\/?Events\b[^>]*>/g, '\n');
  }
  // Headings that journalctl and the Mac log tool add. They aren't events.
  text = text.replace(/^-- (?:Logs begin|Journal begins|Boot |Reboot|No entries).*$/gm, '').replace(/^Timestamp\s+\(process\)\[PID\]\s*$/gm, '');
  if (converted) { text = text.split(/\r?\n/).filter(l => l.trim()).join('\n'); note = `Turned ${converted.toLocaleString('en-US')} Windows event${converted === 1 ? '' : 's'} into one line each.`; }
  else if (/^\uFEFF?"?(?:Level|Keywords)"?,"?Date and Time"?,"?Source"?,"?Event ID/im.test(text)) note = 'This looks like a CSV from Event Viewer. Save it again and choose XML as the type, because the CSV leaves out details Signal needs.';
  return { text, converted, note };
}

/** Read a file's bytes as text. PowerShell often writes UTF-16, and .evtx files aren't text at all. */
export function decodeFile(buffer) {
  const b = new Uint8Array(buffer);
  if (String.fromCharCode(...b.slice(0, 7)) === 'ElfFile') return { text: '', problem: "That's a Windows .evtx file, which Signal can't open. In Event Viewer, open it, choose Save All Events As, and pick XML." };
  const kind = b[0] === 0xff && b[1] === 0xfe ? 'utf-16le' : b[0] === 0xfe && b[1] === 0xff ? 'utf-16be' : 'utf-8';
  return { text: new TextDecoder(kind).decode(b).replace(/^\uFEFF/, '') };
}

export const SYSTEMS = [
  { id: 'windows', name: 'Windows', steps: [
    ['Open PowerShell as an administrator', 'Right-click the Start button and pick Terminal (Admin) or PowerShell (Admin).'],
    ['Paste this and press Enter', 'It copies the last 7 days of logins and account changes into a file. It only reads. It doesn\'t change anything.'],
    ['Add the file here', 'Look for signal-logs.xml in your Downloads folder.']],
    command: `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4672,4688,4720,4728,4732,4740,1102; StartTime=(Get-Date).AddDays(-7)} -MaxEvents 5000 | ForEach-Object { $_.ToXml() } | Set-Content "$HOME\\Downloads\\signal-logs.xml" -Encoding UTF8`,
    note: 'You can also use Event Viewer: open Windows Logs, then Security, choose Save All Events As and pick XML. Some Windows computers don\'t record failed logins, so finding none doesn\'t prove there weren\'t any.' },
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
    command: `sudo journalctl --since "7 days ago" -o short-iso -t sshd -t sshd-session -t sudo -t useradd -t usermod -t passwd -t CRON > ~/signal-logs.txt`,
    note: 'If your system doesn\'t have journalctl, use /var/log/auth.log or /var/log/secure instead.' }
];
export const guessSystem = agent => /windows/i.test(agent) ? 'windows' : /mac|iphone|ipad/i.test(agent) ? 'mac' : /linux|cros/i.test(agent) ? 'linux' : 'windows';
