import { ipContext, isAddress } from './parse.js';
import { compile, clockGroup } from './query.js';
import { compileSigma } from './sigma.js';
import { onBadList } from './badlist.js';
// Signal — detection rules. Rules are plain data + a small function, so the UI
// can show exactly what each one checks, which thresholds it used, which
// ATT&CK technique it maps to, and what could make it a false positive.

export const SEVERITY = ['info', 'low', 'medium', 'high', 'critical'];
export const TACTIC_ORDER = ['Reconnaissance', 'Discovery', 'Credential Access', 'Initial Access', 'Execution', 'Privilege Escalation', 'Persistence', 'Defense Evasion', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact'];

export const DEFAULTS = { suspiciousPorts: '4444,1337,31337,5555,6666,9001,3333,14444', failThreshold: 3, windowMin: 5, sprayUsers: 3, distributedSources: 3, webBurst: 20, scan404: 8, portSweep: 5, lateralHosts: 3, exfilMB: 100, chainHours: 24, workStart: 7, workEnd: 19, utcOffset: 0 };

const SENSITIVE_PATHS = /(\/\.env\b|\/\.git\/|wp-login\.php|xmlrpc\.php|phpmyadmin|\/admin\b|\/\.aws\/|\/server-status|\/actuator|\/cgi-bin\/|\/etc\/passwd|\/\.ssh\/|\/config\.(?:php|json|yml)|\/backup|\.sql\b|\/shell|\/vendor\/phpunit)/i;
const ATTACK_PATTERNS = /(\.execute\(\)|\/scriptText\b|[?&](?:cmd|exec|command)=|\/etc\/passwd|\.\.\/|\.\.%2f|%2e%2e|union(?:\s|%20|\+)+select|<script|%3cscript|\bor\s*1=1|'\s*or\s*'|\$\{jndi:|;\s*(?:cat|wget|curl)\b|\bexec\(|base64_decode)/i;
const UPLOAD = /\b(?:scp|rsync)\b.*\s(?:\S+@)?[\w.-]+:\S*\s*$|\brclone\s+(?:copy|copyto|sync|move)\b|\bcurl\b.*(?:\s-\w*T\s|--upload-file|\s-F\s*\S*=@|--data-binary\s+@)|\baws\s+s3\s+(?:cp|sync|mv)\s+(?!s3:)\S+\s+s3:\/\/|\bgsutil\s+(?:-m\s+)?cp\b.*\sgs:\/\/|\bazcopy\s+(?:copy|sync)\b/;
const RISKY_COMMANDS = [
  [/\buseradd\b|\badduser\b|\busermod\b.*-aG?\s*(?:sudo|wheel|root)/, 'creates or elevates an account'],
  [/(?<![\w./-])(?:ba|z|da)?sh(?:\s+-i)?\s*$|\/bin\/(?:ba)?sh\b|\bsu\s*(?:-|root)?\s*$/, 'opens a root shell'],
  [UPLOAD, 'uploads data to a remote server'],
  [/\b(?:wget|curl)\b.*\|\s*(?:ba)?sh|\b(?:wget|curl)\b.*https?:/, 'downloads remote content'],
  [/\b(?:nc|ncat|netcat|socat)\b/, 'starts a network listener or relay'],
  [/\/etc\/(?:shadow|sudoers)|\bvisudo\b|\bpasswd\b/, 'touches credential or sudo configuration'],
  [/\bchmod\b.*(?:777|\+s|u\+s)/, 'sets world-writable or setuid permissions'],
  [/\bbase64\b.*-d|\bpython\d?\s+-c|\bperl\s+-e/, 'runs encoded or inline code'],
  [/\bhistory\s+-c|\/var\/log\/.*(?:rm|>)|\brm\b.*\/var\/log|\bshred\b|unset\s+HISTFILE/, 'erases logs or history'],
  [/\bcrontab\b(?!\s+-l)|\/etc\/cron|systemctl\s+enable/, 'creates persistence'],
  [/(?:^|[;&|(]\s*|\b(?:ba|z|da)?sh\s+|\bexec\s+|\bsudo\s+)\/(?:tmp|dev\/shm|var\/tmp)\/\S+/, 'runs a file from a temporary directory'],
  [/\bpkill\b.*\b(xmrig|kdevtmpfsi|kinsing|minerd)\b/i, 'kills a competing miner'],
  [/\bchattr\s+\+i\b/, 'makes a file immutable'],
  [/\bhistory\s+-c\b|HISTFILE=\/dev\/null|unset\s+HISTFILE/, 'erases shell history'],
  [/\bauditctl\s+(-D|-e\s*0)|\b(systemctl|service)\s+stop\s+auditd/, 'turns off the audit system']
];

// Windows commands. A hidden PowerShell script is decoded first, so its contents are checked too.
const ENCODED = /\b(?:powershell|pwsh)(?:\.exe)?\b.*?\s[-\/]e(?:c|nc|nco[a-z]*)?\s+["']?([A-Za-z0-9+\/]{16,}={0,2})/i;
const CRADLE = /\b(?:powershell|pwsh)(?:\.exe)?\b(?=.*(?:\bIEX\b|Invoke-Expression))(?=.*(?:DownloadString|DownloadData|Invoke-WebRequest|Invoke-RestMethod|\bi[wr][rm]\b))/i;
const RECOVERY = /\bvssadmin(?:\.exe)?\s+delete\s+shadows|\bwmic(?:\.exe)?\s+shadowcopy\s.*\bdelete|\bwbadmin(?:\.exe)?\s+delete\s|\bbcdedit(?:\.exe)?\s.*\brecoveryenabled\s+(?:no|off|0)\b|Win32_ShadowCopy\b.*(?:\.Delete\(|Remove-)/i;
const DEFENDER = /\b(?:Set|Add)-MpPreference\s.*-(?:Disable\w+\s+(?:\$?true|1)\b|Exclusion\w+\s)|\b(?:sc|net)(?:\.exe)?\s+(?:stop|delete)\s+"?WinDefend\b|\bsc(?:\.exe)?\s+config\s+"?WinDefend\b.*\bdisabled|\bDisableAntiSpyware\b.*\s1\b/i;
/** The folder, file type or program Defender was told to skip, or undefined. Written as "...\\Exclusions\\Paths\\C:\\Temp = 0x0". */
export const skipped = e => e.type === 'Antivirus settings changed' ? e.fields.value?.match(/\\Exclusions\\(?:Paths|Extensions|Processes)\\(.+?)(?:\s*=\s*0x[\da-f]+)?$/i)?.[1] : undefined;
const antivirusOff = e => e.type === 'Antivirus switched off' || Boolean(skipped(e)) || (e.type === 'Antivirus settings changed' && /\\Disable(?:RealtimeMonitoring|AntiSpyware|AntiVirus|BehaviorMonitoring|IOAVProtection|ScriptScanning)\s*=\s*0x0*1$/i.test(e.fields.value || ''));
/** What Defender found, each once: { threat, path, host, left } where `left` means nothing says it was dealt with. */
export function malware(evs) {
  const out = new Map();
  for (const e of evs) if (/^Malware /.test(e.type)) {
    const k = [e.host, e.fields.threat, e.fields.path].join('|').toLowerCase();
    out.set(k, { threat: e.fields.threat, path: e.fields.path, host: e.host, left: e.type !== 'Malware stopped' });
  }
  return [...out.values()];
}
const NEW_TASK = /\bschtasks(?:\.exe)?\s.*\/create\b|\b(?:Register|New)-ScheduledTask\s/i;
// Programs that Windows starts by itself. Installers add these too, so a service only counts when its program is in an odd place or is really a script.
const BAD_SERVICE = [
  [/\bPSEXE(?:SVC|C)\b/i, 'is what PsExec leaves when someone runs commands from another computer'],
  [/%COMSPEC%|\bcmd(?:\.exe)?["']?\s+\/[ckq]\b|\b(?:powershell|pwsh|mshta|wscript|cscript)(?:\.exe)?\b/i, 'runs a command or script instead of a program'],
  [/^["']?\\\\[\w.-]+\\/, 'runs from a shared folder'],
  [/^["']?(?:[a-z]:|%SystemDrive%)\\(?:Users|Temp|Windows\\Temp|PerfLogs)\\|^["']?(?:%(?:TEMP|TMP|APPDATA|LOCALAPPDATA|PUBLIC)%)\\|^["']?(?:[a-z]:\\ProgramData|%ProgramData%)\\[^\\]+$/i, 'runs from a folder programs aren\'t normally installed in']
];
const NEW_SERVICE = /\bsc(?:\.exe)?["']?\s+(?:\\\\\S+\s+)?create\s+["']?([\w.-]+).*?\bbinpath=\s*(.+)/i;
/** { name, path } of a service this event installs, or null. */
export function newService(e) {
  if (e.type === 'Service installed') return { name: e.fields.service, path: e.fields.command || '' };
  const c = winCommand(e), m = c.match(NEW_SERVICE); if (m) return { name: m[1], path: m[2] };
  return /\bNew-Service\s/i.test(c) ? { name: c.match(/-Name\s+["']?([\w.-]+)/i)?.[1], path: c.match(/-BinaryPathName\s+(.+)/i)?.[1] || '' } : null;
}
const badService = e => { const s = newService(e); return s && BAD_SERVICE.find(([re]) => re.test(s.path) || re.test(s.name || '')); };
const STARTUP = /(?:\breg(?:\.exe)?["']?\s+add\b|\b(?:Set|New)-ItemProperty\s).*\\CurrentVersion\\Run(?:Once)?(?![\w\\])|\b(?:copy|xcopy|move|Copy-Item|Move-Item)\s.*\\Start Menu\\Programs\\Startup\b/i;
// Copies of Windows' stored passwords: memory of the sign-in process, the local SAM, or the whole company's (ntds.dit).
const DUMP = /\bprocdump(?:64)?(?:\.exe)?\b.*\blsass\b|\bcomsvcs(?:\.dll)?\b.*(?:\bMiniDump\b|#\+?0*24\b)|\breg(?:\.exe)?["']?\s+(?:save|export)\s+["']?(?:HKLM|HKEY_LOCAL_MACHINE)\\(?:SAM|SECURITY)\b|\bntdsutil(?:\.exe)?\b.*\bifm\b|HarddiskVolumeShadowCopy\d+\\.*(?:\bntds\.dit\b|\\config\\(?:SAM|SECURITY)\b)|\b(?:sekurlsa|lsadump)::/i;
/** True when a command copies the password database of the whole company, not one computer. */
export const dumpsDomain = e => /\bntdsutil(?:\.exe)?\b.*\bifm\b|\bntds\.dit\b|\blsadump::dcsync\b/i.test(winCommand(e));
// A ticket in the old RC4 format for an account a person set up. Computers' own accounts end in $ and have long random passwords.
const weakTicket = e => e.type === 'Service ticket requested' && /^0x1[78]$/i.test(e.fields.encryption || '') && /^(?:0x0)?$/i.test(e.fields.status || '') && e.fields.service && !/\$$|^krbtgt$/i.test(e.fields.service) && !/\$$/.test(e.user || '');
// Commands that put a key on an account's list of SSH keys. Reading the list, or copying it elsewhere, doesn't count.
const KEY_ADDED = />>?\s*["']?[^\s"'|;&]*authorized_keys2?\b|\btee\b[^|;&]*\bauthorized_keys2?\b|\b(?:cp|mv|install|rsync)\b[^|;&]*\s["']?[^\s"'|;&]*authorized_keys2?["']?\s*(?:$|[|;&])|\b(?:curl|wget)\b[^|;&]*\s(?:-[a-zA-Z]*[oO]|--output(?:-document)?)[\s=]*["']?[^\s"'|;&]*authorized_keys/;
// Linux timed jobs (cron) that ordinary software doesn't make. A plain download, such as a health check, doesn't count.
const START = String.raw`(?:^|[;&|({]\s*|\b(?:(?:ba|z|da)?sh|exec|sudo|nohup|nice|python[\d.]*|perl)\s+)["']?`;
const BAD_JOB = [
  [/\/dev\/(?:tcp|udp)\/|\b(?:nc|ncat|netcat)\b[^|;&]*\s-\w*[ec]\b/, 'opens a remote shell', 1],
  [/\b(?:curl|wget)\b[^;&]*\|\s*(?:sudo\s+)?(?:\S*\/)?(?:(?:ba|z|da)?sh|python[\d.]*|perl)\b|\b(?:(?:ba|z|da)?sh|eval|source)\b[^;|]*(?:\$\(|<\(|`)\s*(?:curl|wget)\b/, 'downloads a script and runs it'],
  [/\bbase64\s+(?:-\w*d\w*|--decode)\b[^;&]*\|\s*(?:\S*\/)?(?:ba|z|da)?sh\b/, 'runs a disguised script'],
  [new RegExp(START + String.raw`/(?:tmp|var/tmp|dev/shm)/\S`), 'runs a file from a temporary folder'],
  [new RegExp(START + String.raw`/(?:[^\s/"']+/)*\.[^\s/."'][^\s/"']*(?=["']?(?:[\s;&|)]|$))`), 'runs a hidden file']
];
// Wiping Linux logs. Old rotated copies (auth.log.3.gz), an app's own logs and trimming to the last few weeks are housekeeping, so they don't count.
const LOG = String.raw`["']?(?:/var/log(?:/(?:(?:auth\.log|secure|syslog|messages|wtmp|btmp|lastlog|audit/audit\.log)(?![\w.-])|(?:audit|journal)/?(?![\w/.-])|journal/\S+|\*(?:\.log)?(?![\w.])))?/?\*?(?=["'\s;&|)]|$))`;
const HISTORY = String.raw`[^\s|;&]*\.(?:bash|zsh|ash|sh)_history\b`;
const wipes = target => new RegExp(String.raw`(?<![\w-])(?:rm|shred|unlink|truncate|sed\s+(?:-\w+\s+)*(?:-\w*i|--in-place))\b[^|;&]*\s${target}|(?<![>\d&])>\s*${target}|(?<![\w-])(?:cp|ln)\b[^|;&]*\s/dev/null\s+${target}|(?<![\w-])tee\s+(?!-\w*a|--append)${target}`);
const ERASED = [
  ['system logs', wipes(LOG), /\bfind\s+\/var\/log\/?\s(?!.*-(?:i?name|\w?time|\w?min)\b)[^|;&]*-delete\b/, /\bjournalctl\b.*--vacuum-(?:time=\d+(?:s|sec|m|min|h)?(?![\w])|size=\d{1,6}K?(?!\w)|files=[01]\b)/],
  ['command history', wipes(HISTORY), /\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bHISTFILE=\/dev\/null|\bHIST(?:FILE)?SIZE=0\b/]
];
const LOGGER = String.raw`(?:rsyslog|syslog-ng|syslog|systemd-journald)(?:\.service|\.socket)?\b`;
const LOGGER_OFF = new RegExp(String.raw`\bsystemctl\b[^|;&]*\s(?:stop|disable|mask|kill)\s[^|;&]*${LOGGER}|\bservice\s+${LOGGER}\s+stop\b|\b(?:pkill|killall)\b[^|;&]*\s(?:rsyslogd|syslog-ng|syslogd)\b`);
const AUDIT_OFF = /\bauditctl\s+(-D|-e\s*0)|\b(systemctl|service)\s+stop\s+auditd/;
// Linux services that protect a computer or record what happens on it: name, how to say it, and how older logs describe it.
const GUARDS = [
  ['ufw', 'the firewall', /^(?:ufw|firewalld|nftables|iptables|ip6tables|netfilter-persistent)$/, /^(?:Uncomplicated firewall|firewalld - dynamic firewall daemon|netfilter persistent configuration)$/i],
  ['rsyslog', 'the log service', /^(?:rsyslog|syslog-ng)$/, /^System Logg(?:ing Service|er Daemon)$/i],
  ['auditd', 'activity recording', /^auditd$/, /^Security Auditing Service$/i],
  ['fail2ban', 'the password-guessing blocker', /^(?:fail2ban|crowdsec|sshguard)$/, /^Fail2Ban Service$/i],
  ['clamav-daemon', 'the antivirus', /^clamav-daemon$/, /^Clam AntiVirus userspace daemon$/i],
  ['wazuh-agent', 'security monitoring', /^(?:wazuh-agent|falcon-sensor|osqueryd)$/, /^Wazuh agent$/i]
];
/** { unit, name } of the protection a service line is about, or undefined. */
export function guardOf(e) {
  const s = e.parser === 'system' && e.fields.service, g = s && GUARDS.find(([, , unit, said]) => unit.test(s) || said.test(s));
  return g ? { unit: g[2].test(s) ? s : g[0], name: g[1] } : undefined;
}
const SHUTDOWN = /^System is (?:rebooting|powering off|halting)\b|^(?:Reached|Stopped) target (?:(?:shutdown|reboot|poweroff|halt)\.target\b|(?:System )?(?:Shutdown|Reboot|Power[- ]?Off|Halt)\b)/i;
const BACK_SOON = 5 * 60000;
// Attribute a service stop only to a direct command that requests a stop of that exact unit.
// A status query, shell comment, user-level service, disable without --now, or script mentioning a unit is not proof.
function stoppedUnits(e) {
  const c = e.fields?.command;
  if (e.outcome === 'failure' || typeof c !== 'string' || c.length > 4000) return [];
  const [exe, ...args] = c.trim().split(/\s+/), unit = s => /^[\w@.:\\-]+$/.test(s) && !s.startsWith('-') ? s.replace(/\.service$/, '') : null;
  if (/^(?:\/(?:usr\/)?(?:s?bin)\/)?service$/.test(exe))
    return args.length === 2 && args[1] === 'stop' && unit(args[0]) ? [unit(args[0])] : [];
  if (!/^(?:\/(?:usr\/)?(?:s?bin)\/)?systemctl$/.test(exe)) return [];
  const options = new Set(['--now', '--no-block', '--system', '--quiet']);
  const [verb, ...units] = args.filter(x => !options.has(x));
  return (verb === 'stop' || (['disable','mask'].includes(verb) && args.includes('--now'))) && units.length && units.every(unit) ? units.map(unit) : [];
}
/** Protections that stopped and stayed off. An update starts them again within minutes, and a computer shutting down stops everything. */
function guardsOff(evs) {
  const seen = new Map(), at = (what, e) => JSON.stringify([what, e.host, clockGroup(e.time)]);
  const stops = [], note = (k, e) => seen.has(k) ? seen.get(k).push(e.time.time) : seen.set(k, [e.time.time]);
  for (const e of evs) if (e.parser === 'system' && e.time) {
    const g = guardOf(e);
    if (g && e.type === 'Service stopped') stops.push([e, g]);
    else if (g && /^Service (?:started|finished)$/.test(e.type)) note(at(g.unit, e), e);
    else if (['systemd','systemd-logind'].includes(e.fields.program) && e.fields.scope !== 'user instance' && SHUTDOWN.test(e.fields.message)) note(at('shutdown', e), e);
  }
  for (const times of seen.values()) times.sort((a, b) => a - b);
  const between = (k, from, to) => {
    const times = seen.get(k); if (!times) return false;
    let lo = 0, hi = times.length; while (lo < hi) { const mid = (lo + hi) >> 1; if (times[mid] < from) lo = mid + 1; else hi = mid; }
    return times[lo] <= to;
  };
  return stops.filter(([e, g]) => !between(at(g.unit, e), e.time.time, e.time.time + BACK_SOON) && !between(at('shutdown', e), e.time.time - 3 * 60000, e.time.time + 60000));
}
/** What a command wiped: { wiped: ['system logs', 'command history'], stopped }, or null. */
export function erases(e) {
  const c = e.outcome !== 'failure' && e.fields?.command?.slice(0, 4000); if (!c) return null; // a crafted, very long line must not slow the page
  const wiped = ERASED.filter(([, ...res]) => res.some(re => re.test(c))).map(([what]) => what), stopped = LOGGER_OFF.test(c);
  return wiped.length || stopped ? { wiped, stopped } : null;
}
// Cisco commands that take away a protection. Quieter console messages and other tidying don't count.
const ROUTER_GUARDS = [[/^no logging(?: (?:on|enable|host|buffered|trap|\d)\b.*)?$|^clear configure logging\b/, 'logging'], [/^(?:no (?:ip )?|clear configure )access-(?:list|group|class)\b/, 'an access list'], [/^no (?:aaa new-model|login block-for)\b/, 'sign-in protection']];
const typedOnCisco = e => e.type === 'Router command' || e.type === 'Firewall command';
// Candidate configuration edits are leads, not proof that active logging was disabled.
const paloQuiet = e => e.parser === 'paloalto' && e.type === 'Firewall setting change saved' && /^delete (?:.* )?log-settings?(?: |$)/.test(e.fields.paloConfigCommand);
// FortiGate writes what changed, such as status[enable->disable].
const fortiQuiet = e => e.type === 'Firewall setting changed' && (/^log\.[\w.-]+$/.test(e.fields.path) ? /\bstatus\[enable->disable\]/ : /\blogtraffic\[\w+->disable\]/).test(e.fields.change || '');
/** Which protection a router or firewall command removed, or undefined. */
export const routerWeakened = e => typedOnCisco(e) ? ROUTER_GUARDS.find(([re]) => re.test(e.fields.command))?.[1] : fortiQuiet(e) ? 'logging' : undefined;
/** Written by a firewall, not a router. */
export const byFirewall = e => ['asa', 'fortigate', 'paloalto'].includes(e.parser);
// Risky when typed by a person, normal for a timed job: every Debian computer runs /etc/cron.hourly.
const EVERYDAY_JOB = /^(?:creates persistence|downloads remote content)$/;
const badJob = e => e.type === 'Scheduled task ran' ? BAD_JOB.find(([re]) => re.test(e.fields.command)) : undefined;
const ADMIN_PORTS = { ssh: '22', telnet: '23' };
/** { port, to } when an access list line lets any address reach a port used to control computers. Website ports don't count. */
export function letsAnyoneIn(e) {
  const m = typedOnCisco(e) && e.fields.command.match(/^(?:access-list \S+ )?(?:line \d+ )?(?:\d+ )?(?:extended )?permit (?:tcp|udp|object-group \S+) any[46]? (any[46]?|(?:host|object|object-group) \S+|[\d.]+ [\d.]+) eq (22|ssh|23|telnet|445|3389|5900|5985|5986)\b/);
  return m ? { port: ADMIN_PORTS[m[2]] || m[2], to: /^any/.test(m[1]) ? 'every computer behind it' : m[1].replace(/^\S+ (?=\S+$)/, w => /^\d/.test(w) ? w : '') } : null;
}
/** How often a job ran, from the middle gap between runs. Null when there are too few to tell. */
export function jobEvery(runs) {
  const t = runs.filter(e => e.time).map(e => e.time.time).sort((a, b) => a - b), gaps = t.slice(1).map((x, i) => x - t[i]).sort((a, b) => a - b);
  if (gaps.length < 2 || new Set(runs.map(e => e.time?.clock)).size > 1) return null;
  const min = Math.round(gaps[gaps.length >> 1] / 60000);
  return min < 1 ? null : min === 1 ? 'every minute' : min === 60 ? 'every hour' : min === 1440 ? 'every day' : min % 60 ? `every ${min} min` : `every ${min / 60} hours`;
}
const addsKey = e => e.outcome !== 'failure' && KEY_ADDED.test(e.fields?.command || '');
/** Whose keys they are: /home/deploy/.ssh is deploy's. "~" is whoever ran the command. */
function keyOwner(e) {
  const name = e.fields.command.match(/~?([^\s\/"'=>]+)\/\.ssh\/authorized_keys/)?.[1];
  return !name || name === '~' || name.startsWith('$') ? e.fields.runAs || e.user || e.host || 'unknown' : name;
}

/** What an encoded PowerShell command really says, or null. The result is attacker-written text. */
export function decodePowerShell(command) {
  const m = String(command || '').match(ENCODED); if (!m) return null;
  try {
    const bytes = Uint8Array.from(atob(m[1].slice(0, 40000)), c => c.charCodeAt(0));
    const text = new TextDecoder('utf-16le', { fatal: true }).decode(bytes).replace(/\s+/g, ' ').trim();
    return /^[\x20-\x7e]+$/.test(text) ? text : null;
  } catch { return null; }
}
const winCommand = e => { const c = e.fields?.command; if (!c) return ''; const hidden = decodePowerShell(c); return hidden ? `${c}\n${hidden}` : c; };
const programName = path => String(path || '').split(/[\\/]/).pop();
/** A request that runs commands through a script on the website. The upload before one doesn't count. */
export const runsCommands = e => { const p = decodeSafe(e.fields?.path || ''); return /\.(php\d?|phtml|jsp|aspx?|cgi)(\?|$)/i.test(p) && (/[?&](cmd|exec|command|c|run|shell|q)=[^&]*(?:\b(id|whoami|uname|cat|ls|wget|curl|bash|sh|nc|python|perl|powershell|ipconfig|systeminfo|tasklist|certutil)\b|\/etc\/)/i.test(p) || /\/(uploads?|files|images|tmp|cache)\/[^?]*\.(php\d?|phtml|jsp|aspx?)(\?|$)/i.test(p) && /\?./.test(p)); };
// A load balancer can answer without a response from its target. A response is not proof the exploit worked.
export const webResponseOK = e => e.fields?.status >= 200 && e.fields.status < 400 && (e.parser !== 'aws' || e.fields.dst && e.fields.targetStatus >= 200 && e.fields.targetStatus < 400);
export const onDatabase = e => e.parser === 'postgres' || e.parser === 'mysql';
export const onWordPress = e => e.category === 'web' && e.fields?.wpLogin === true;
/** One log can hold several sites. The folder WordPress sits in tells two on one server apart. */
const wordpressSite = e => JSON.stringify([e.host, e.fields.site, e.fields.dst, e.fields.path.split('?')[0].replace(/\/(?:wp-login\.php|wp-admin\/.*)$/i, ''), e.host || e.fields.site || e.fields.dst ? null : e.inputPart ?? 0]);
const ADDS_CODE = /^[^?]*\/wp-admin\/(?:network\/)?(?:update\.php\?(?:.*&)?action=(?:upload|install)-(?:plugin|theme)\b|(?:plugin|theme)-editor\.php|plugins\.php\?(?:.*&)?action=activate&)/i;
/** The plugins a finding names. An upload never names its own, but switching one on does. */
export const pluginNames = f => [...new Set(f.evidence.map(e => decodeSafe(e.fields.path).match(/[?&]plugin=([\w.-]{1,80})/)?.[1]).filter(Boolean))];
/** A connection a computer on this network opened: seen by a firewall, or by Sysmon. */
export const goesOut = e => (e.type === 'Firewall allow' && !e.fields.inbound) || e.type === 'Program connected out';
/** Bytes a computer on this network sent outside, by VPC Flow Logs. Answering website visitors is what a web server is for. */
const sentOut = e => e.parser === 'aws' && e.outcome === 'success' && e.fields.bytes > 0 && isPrivate(e.src) && !isPrivate(e.fields.dst) && (e.type === 'Firewall allow' || e.type === 'Network answer' && ![80, 443].includes(e.fields.sport));
// Office and PDF programs open files. They have no everyday reason to start a command window or a script.
const DOCUMENT_APP = /^(?:winword|excel|powerpnt|outlook|onenote|msaccess|mspub|eqnedt32|acrord32|acrobat)\.exe$/i;
const COMMAND_APP = /^(?:cmd|powershell|pwsh|wscript|cscript|mshta|certutil|bitsadmin|regsvr32)\.exe$/i;
const programOf = e => programName(e.fields.process || String(e.fields.command || '').match(/^["']?([^"'\s]+)/)?.[1]);
const fromDocument = e => e.type === 'Process created' && DOCUMENT_APP.test(programName(e.fields.parent)) && COMMAND_APP.test(programOf(e));
/** Outside addresses that script programs contacted. Picked out once, because a big file can have many suspicious starts. */
const scriptCalls = evs => evs.filter(e => e.type === 'Program connected out' && e.time && COMMAND_APP.test(programName(e.fields.process)) && !['private', 'loopback', 'link-local', 'unknown'].includes(ipContext(e.fields.dst)));
/** The ones started by the same person on the same computer, in the 30 minutes after `start`. */
const calledOut = (calls, start) => calls.filter(e => e.host === start.host && e.user === start.user
  && start.time && e.time.clock === start.time.clock && e.time.time >= start.time.time && e.time.time - start.time.time <= 1800000);
// Reading the sign-in process's memory (access bit 0x10). Windows itself and antivirus do it all day.
const readsPasswords = e => e.type === 'Program opened another' && /\\lsass\.exe$/i.test(e.fields.target || '') && (Number(e.fields.access) & 0x10) !== 0
  && !/^[a-z]:\\(?:Program Files(?: \(x86\))?\\|ProgramData\\Microsoft\\Windows Defender\\|Windows\\System32\\(?:(?:csrss|wininit|winlogon|services|lsass|lsm|smss|svchost|MRT|wbem\\WmiPrvSE)\.exe$))/i.test(e.fields.process || '');
// Something set to open at sign-in, as Sysmon records it. Normal programs do this too, so only scripts and odd folders count.
const ODD_START = /\\(?:Users\\Public|Windows\\Temp|AppData\\Local\\Temp|PerfLogs)\\|\b(?:powershell|pwsh|mshta|wscript|cscript)(?:\.exe)?\b|\.(?:vbs|vbe|js|jse|hta|ps1|bat|cmd)\b/i;
const startsLater = e => e.type === 'Registry changed' ? /\\CurrentVersion\\Run(?:Once)?\\[^\\]+$/i.test(e.fields.path || '') && ODD_START.test(e.fields.value || '')
  : e.type === 'File created' && /\\Start Menu\\Programs\\Startup\\[^\\]+\.(?:exe|scr|vbs|vbe|js|jse|hta|ps1|bat|cmd)$/i.test(e.fields.path || '');
// Only these companies can run name servers under these domains, so nobody else can collect data through them. Their own services use long names.
const OWN_LOOKUPS = /^(?:googlesyndication|gstatic|googlevideo|amazonaws|akamaiedge|cloudfront|windows|office|azure|sophosxl|mcafee|e5|in-addr|ip6|trendmicro|spamhaus)\.(?:com|net|sk|arpa|org)$/;
const LONG_NAME = 30, MANY_NAMES = 12;
/** Recorded queued recipient deliveries by an account in an hour, not unique people or confirmed deliveries. */
const BLAST = 200;
/** { domain, hidden }: the domain someone had to register, and what was written in front of it. Null for an ordinary name. */
export function longLookup(e) {
  if (e.type !== 'Name looked up') return null;
  const parts = String(e.fields.name || '').toLowerCase().replace(/\.$/, '').split('.'), own = /^(?:co|com|org|net|gov|ac|edu)$/.test(parts.at(-2)) && parts.at(-1).length === 2 ? 3 : 2;
  const domain = parts.slice(-own).join('.'), hidden = parts.slice(0, -own);
  return hidden.join('').length >= LONG_NAME && !OWN_LOOKUPS.test(domain) ? { domain, hidden } : null;
}
/** The domains a finding's long lookups went to. */
export const lookupDomains = f => uniq(f.evidence.map(e => longLookup(e)?.domain));
/** Readable text written as hex or base32 in a long lookup, or '' when there is none. */
export function decodeLookup(e) {
  const code = longLookup(e)?.hidden.filter(p => p.length >= 8).join('') || '';
  let bytes = [];
  if (/^(?:[\da-f]{2})+$/.test(code)) bytes = code.match(/../g).map(h => parseInt(h, 16));
  else if (/^[a-z2-7]+$/.test(code)) { let held = 0, bits = 0; for (const c of code) { held = (held << 5 | 'abcdefghijklmnopqrstuvwxyz234567'.indexOf(c)) & 0xfff; bits += 5; if (bits >= 8) { bits -= 8; bytes.push(held >> bits & 255); } } }
  const text = new TextDecoder().decode(Uint8Array.from(bytes)).replace(/[\r\n\t]+/g, ' ');
  return /^[^\p{C}\uFFFD]{8,}$/u.test(text) ? text : '';
}
/** The text a finding's lookups carried, put back together in order. */
export const lookupText = f => f.rule.id === 'dns-tunnel' ? [...new Map(f.evidence.map(e => [e.fields.name.toLowerCase(), decodeLookup(e)])).values()].join('').slice(0, 1000) : '';

// What Suricata and Snort call alerts about a computer that already runs malware, and about an attack on one.
const SICK = /network trojan|command and control|\bC2\b|crypto ?currency mining/i, HIT = /privilege gain|web application attack|executable code|network trojan|exploit kit|targeted malicious/i;
/** The computer on your network that an alert says is infected: it called out, or answered to a control server. Being blocked doesn't make it clean. */
export function calledHome(e) {
  if (e.type !== 'Network alert' || !SICK.test(e.fields.kind || '')) return undefined;
  if (isPrivate(e.src)) return isPrivate(e.fields.dst) ? undefined : e.src;
  return isPrivate(e.fields.dst) && /command and control|\bC2\b/i.test(e.fields.kind) ? e.fields.dst : undefined;
}
/** The outside addresses an infected computer was in touch with. */
export const homes = f => uniq(f.evidence.map(e => e.src === f.key ? e.fields.dst : e.src));
export const alertNames = f => uniq(f.evidence.map(e => e.fields.alert));
export const targets = f => uniq(f.evidence.map(e => e.fields.dst));
const quoteCmds = items => uniq(items.map(e => `"${(decodePowerShell(e.fields.command) || e.fields.command || e.fields.value || e.fields.path).slice(0, 120)}"`)).slice(0, 3).join('; ') + '.';
const byWho = (evs, re, also = () => false) => Object.entries(group(evs.filter(e => re.test(winCommand(e)) || also(e)), e => e.user || e.host || 'unknown'));

// Microsoft 365 mail rules. Mail kept inside the company, and rules that sort newsletters, are left alone.
const domainOf = address => String(address || '').split('@')[1]?.toLowerCase();
export const outsideMail = e => e.outcome !== 'failure' && domainOf(e.user) ? (e.fields?.forwardTo || []).filter(to => domainOf(to) !== domainOf(e.user)) : [];
const UNREAD_FOLDER = /^(rss (feeds|subscriptions)|conversation history|sync issues)$/i, TIDY_FOLDER = /^(archive|deleted items|junk e-?mail)$/i;
const TELLTALE = /invoice|payment|payroll|\bwire\b|\bbank|remittance|passw|phish|hack|suspicious|security|fraud|scam|\bmfa\b/i;
const hidesMail = e => e.type === 'Inbox rule set' && e.outcome !== 'failure' && Boolean(UNREAD_FOLDER.test(e.fields.moveTo || '') || ((e.fields.deletes || TIDY_FOLDER.test(e.fields.moveTo || '')) && TELLTALE.test(e.fields.words || '')));

// What an app may do once someone gives it access. Names, sign-in and calendars are left alone: most apps ask for those.
const google = s => new RegExp(`^https://www\\.googleapis\\.com/auth/${s}$`, 'i'), GMAIL = /^https:\/\/mail\.google\.com\/?$/i;
const APP_POWERS = [[/^Mail\.Send/i, 'send email'], [/^(Mail\.Read|IMAP\.|POP\.|EWS\.|full_access_as_user)/i, 'read email'], [/^MailboxSettings\.ReadWrite/i, 'change mailbox rules'],
  [/^(Files|Sites)\.(Read|ReadWrite|Manage|FullControl)(\.All)?$/i, 'open files'], [/^(Directory|User|Group|Application|RoleManagement)\.ReadWrite\S*\.(All|Directory)$/i, 'change company accounts'],
  // Google. The drive.file permission only covers files the app made itself.
  [GMAIL, 'read email'], [GMAIL, 'send email'], [google('gmail\\.(readonly|modify)'), 'read email'], [google('gmail\\.(send|compose|modify)'), 'send email'], [google('gmail\\.settings\\.\\w+'), 'change mailbox rules'],
  [google('drive(\\.readonly)?'), 'open files'], [google('admin\\.directory\\.(user|group|rolemanagement)'), 'change company accounts']];
export const appPowers = e => e.type === 'App given access' ? [...new Set(APP_POWERS.filter(([re]) => e.fields.scopes.some(s => re.test(s))).map(([, words]) => words))] : [];

// Cloud files and ports opened to everyone. Ports 80 and 443 are how websites work, so they're left alone.
const REMOTE_PORTS = [21, 22, 23, 445, 1433, 2375, 3306, 3389, 5432, 5900, 5985, 6379, 9200, 11211, 27017];
const portRange = p => p.split('-').map(Number);
export const openedPorts = e => e.type === 'Cloud firewall opened' ? e.fields.ports.filter(p => !['80', '443'].includes(p)) : [];
const riskyPort = p => { const [a, b = a] = portRange(p); return REMOTE_PORTS.some(x => x >= a && x <= b); };
export const portWords = ports => ports.includes('0-65535') ? 'every port' : `port${ports.length > 1 || /-/.test(ports[0]) ? 's' : ''} ${ports.join(', ')}`;
// A bucket name is not a cloud identity. Keep provider, resource kind,
// recorded account/project and region, and comparable clocks separate.
// Where account/project context is absent, don't join separate imported files.
const storageKind = e => {
  const f=e.fields||{};
  if (e.parser!=='json') return null;
  if (f.cloud==='Google Cloud') return f.service==='storage'?'gcs-bucket':['compute','bigquery'].includes(f.service)?`gcp-${f.service}`:null;
  if (f.action==='ModifySnapshotAttribute') return 'ec2-snapshot';
  if (f.action==='ModifyDBSnapshotAttribute') return 'rds-snapshot';
  return f.service==='s3' && ['PutBucketPolicy','PutBucketAcl','PutBucketPublicAccessBlock','DeleteBucketPublicAccessBlock','GetObject'].includes(f.action) ? 's3-bucket':null;
};
const storageName = e => e.type==='File accessed' && ['s3-bucket','gcs-bucket'].includes(storageKind(e)) ? e.fields.storageTarget : e.fields?.target;
const storageScope = e => {
  const kind=storageKind(e), name=storageName(e), clock=clockGroup(e.time);
  if (!kind || !name || !clock) return null;
  const tenant=e.fields?.storageAccount || e.fields?.storageProject || null;
  return JSON.stringify([kind,name,e.fields?.region||null,tenant,tenant?null:(e.inputPart??0),clock]);
};
const isStorageGrant = e => e.type==='Cloud files made public' && e.outcome==='success';
const storageRestriction = e => ['Public access blocked','Public access block removed','Public access grant removed'].includes(e.type) && e.outcome==='success';
const anonymousStorageRead = e => e.type==='File accessed' && e.outcome==='success' && !e.fields?.error && e.fields?.storageAnonymous === true && e.user==='anonymous' &&
  (storageKind(e)==='s3-bucket'&&e.fields.action==='GetObject' || storageKind(e)==='gcs-bucket'&&e.fields.action==='storage.objects.get');
const anonymousGrant = e => ['anonymous','both'].includes(e.fields?.storageAudience);
const newStorageDetail = opening => ({
  name:storageName(opening)||'',kind:storageKind(opening),opening,from:opening.time?.time,lastGrant:opening.time?.time,
  block:null,blockChanged:false,reads:[],otherReads:[],before:[],proof:[],removals:[],anonymous:false,authenticated:false
});
// Analyse each exact resource timeline once. Each read can belong to at
// most one recorded grant sequence; later grants by someone else end that
// association, rather than multiplying every read across every account.
function storageTimeline(rows) {
  const owners=new Map(); let owner=null, active=false, lastAnonymous=false, priorWeakening=null;
  for(let i=0;i<rows.length;){
    const t=rows[i].time.time;let j=i+1;while(j<rows.length&&rows[j].time.time===t)j++;
    const batch=rows.slice(i,j);i=j;
    const grants=batch.filter(isStorageGrant), restrictions=batch.filter(storageRestriction), observed=batch.filter(anonymousStorageRead);
    // Only strict prior grants can support later object records. Equal-time
    // reads and policy changes are contextual, not ordered exposure proof.
    if(owner&&lastAnonymous&&t>owner.lastGrant) {
      if(active&&!grants.length&&!restrictions.length)owner.reads.push(...observed);
      else owner.otherReads.push(...observed);
      if(owner.block&&observed.length&&t>=owner.block.time.time)owner.blockChanged=true;
    }
    if(grants.length){
      const byUser=group(grants,e=>e.user), users=Object.keys(byUser), ambiguous=users.length>1;
      const first=grants[0], other=ambiguous?grants.find(e=>e.user!==first.user):null;
      if(owner&&(!byUser[owner.opening.user]||ambiguous)){
        // One exact new boundary is enough to show the earlier grant's
        // current state is no longer established; don't copy the rest of
        // the resource's history into every account finding.
        owner.proof.push(grants[0]);if(owner.block)owner.blockChanged=true;
      }
      for(const [user,items] of Object.entries(byUser)){
        let out=owners.get(user);if(!out)owners.set(user,out=newStorageDetail(items[0]));
        if(priorWeakening&&t-priorWeakening.time.time<=86400000)out.before.push(priorWeakening);
        out.lastGrant=t;out.block=null;out.blockChanged=false;
        out.anonymous ||= items.some(anonymousGrant);
        out.authenticated ||= items.some(e=>['authenticated','both'].includes(e.fields?.storageAudience));
        // A simultaneous grant/block records neither order nor closure.
        if(restrictions.length)out.proof.push(...restrictions);
        // Keep a second actor's simultaneous grant as exact ambiguity
        // context, so re-rendered reports cannot reconstruct one owner.
        if(ambiguous)out.proof.push(user===first.user?other:first);
      }
      owner=users.length===1?owners.get(users[0]):null;
      lastAnonymous=Boolean(owner&&grants.some(anonymousGrant));
      active=lastAnonymous&&!restrictions.length;
    } else if(restrictions.length&&owner&&t>owner.lastGrant){
      owner.proof.push(...restrictions);owner.removals.push(...restrictions.filter(e=>e.type==='Public access grant removed'));
      const full=restrictions.find(e=>e.type==='Public access blocked');
      if(full){owner.block=full;owner.blockChanged=restrictions.some(e=>e.type!=='Public access blocked')||observed.length>0;}
      else if(owner.block)owner.blockChanged=true;
      active=false;
    }
    const weakening=restrictions.find(e=>e.type==='Public access block removed');
    if(weakening)priorWeakening=weakening;
  }
  return owners;
}
const storageIndexes=new WeakMap();
function storageIndex(evs) {
  let index=storageIndexes.get(evs);if(index)return index;
  const groups=new Map();
  for(const e of evs)if(isStorageGrant(e)||storageRestriction(e)||anonymousStorageRead(e)){
    const key=storageScope(e);if(!key)continue;
    let rows=groups.get(key);if(!rows)groups.set(key,rows=[]);
    rows.push(e);
  }
  index=new Map();
  for(const [key,rows] of groups){
    rows.sort((a,b)=>a.time.time-b.time.time||a.n-b.n);
    index.set(key,storageTimeline(rows));
  }
  storageIndexes.set(evs,index);return index;
}
/** Exact recorded grants, successful object reads, and later restriction
 * records. Policy changes do not establish effective/current access. */
export function openedFiles(evs,items) {
  const index=storageIndex(evs);
  return Object.entries(group(items,e=>storageScope(e)||`unknown:${e.n}`)).map(([key,mine])=>{
    const opening=mine[0], detail=index.get(key)?.get(opening.user);
    if(detail)return detail;
    // Preserve an unscoped opening as a review lead, never infer another
    // resource's read, grant removal or full block from it.
    const out=newStorageDetail(opening);
    out.anonymous=mine.some(anonymousGrant);
    out.authenticated=mine.some(e=>['authenticated','both'].includes(e.fields?.storageAudience));
    return out;
  });
}

export function storageOpenings(f) {
  const triggers=f.triggerLines?new Set(f.triggerLines):null;
  return f.evidence.filter(e=>isStorageGrant(e)&&(!triggers||triggers.has(e.n)));
}
export const storageDetails = f => openedFiles(f.evidence,storageOpenings(f));
export const storageLabel = o => `${({'s3-bucket':'S3 bucket','gcs-bucket':'Google Cloud bucket','ec2-snapshot':'AWS disk snapshot','rds-snapshot':'AWS database snapshot','gcp-compute':'Google Cloud compute resource','gcp-bigquery':'Google Cloud BigQuery resource'})[o.kind]||'Cloud resource'}${o.name?' '+o.name:''}`;
export const storageReads = details => [...new Map(details.flatMap(o=>[...o.reads,...o.otherReads]).map(e=>[e.n,e])).values()];

// Only provider-specific sign-in records can support this rule. A matching
// username/address in an SSH, mail or another identity-service log isn't proof.
const promptProvider = e => e.parser !== 'json' ? null : e.fields?.service === 'okta' ? 'Okta' :
  e.fields?.service === 'microsoft365' && e.fields?.action === 'Sign-in' ? 'Microsoft Entra' : null;
const promptSource = e => isAddress(e.src) && !(e.src.includes(':') ?
  new URL(`http://[${e.src}]/`).hostname==='[::]' : e.src.split('.').every(n=>Number(n)===0)) ? e.src : null;
const isPrompt = e => ['Sign-in prompt refused', 'Sign-in prompt sent', 'Sign-in prompt approved', 'Successful login'].includes(e.type);
const promptScope = e => JSON.stringify([e.user, promptProvider(e), e.fields?.app || null, clockGroup(e.time), e.inputPart ?? 0]);
const promptChoice = e => ['Sign-in prompt approved','Successful login'].includes(e.type) && e.outcome==='success';
/** A source's earlier refusals, then either a recorded approval or an actual
 * successful provider login. Sliding indices avoid rescanning large bursts. */
function promptResult(rows, ms, threshold) {
  const refs = rows.filter(e => e.type === 'Sign-in prompt refused').sort((a,b) => a.time.time-b.time.time || a.n-b.n);
  if (refs.length < threshold) return {};
  const outcomes = rows.filter(promptChoice).sort((a,b) => a.time.time-b.time.time || a.n-b.n);
  let lo = 0, hi = 0, approved = null, approval = null, success = null;
  for (const e of outcomes) {
    const t = e.time.time;
    while (hi < refs.length && refs[hi].time.time < t) hi++;
    while (lo < hi && refs[lo].time.time < t - ms) lo++;
    if (hi - lo < threshold) continue;
    if (e.type === 'Sign-in prompt approved') {
      approved = e;
      if (!approval) approval = { win: e, before: refs.slice(lo,hi) };
      continue;
    }
    // An equal-time approval doesn't establish which came first. A later
    // refusal also prevents attributing an earlier approval to this login.
    const priorApproval = approved && approved.time.time > refs[hi-1].time.time && approved.time.time < t ? approved : null;
    success = { win: e, before: refs.slice(lo,hi), approval: priorApproval };
    break;
  }
  return { approval, success };
}
function promptStorms(evs, c) {
  const ms = c.windowMin * 2 * 60000, threshold = c.failThreshold, byUser = new Map();
  if (!(ms >= 0) || !(threshold >= 1)) return [];
  // App names must match exactly when present. Separate imported inputs
  // remain separate: the parser has no verified tenant/session identity.
  const groups = group(evs.filter(e => e.user && e.time && promptProvider(e) && clockGroup(e.time) && isPrompt(e)), promptScope);
  const remember = h => {
    const old = byUser.get(h.user), rank = x => x.success ? 3 : x.approval ? 2 : x.srcs.length ? 1 : 0;
    // One strongest well-scoped sequence per account. Never combine separate
    // providers, apps or sources to reach the success threshold.
    if (!old || rank(h) > rank(old) || rank(h) === rank(old) && h.refused.length > old.refused.length) byUser.set(h.user,h);
  };
  for (const items of Object.values(groups)) {
    const user = items[0].user, provider = promptProvider(items[0]);
    for (const rows of Object.values(group(items,e=>JSON.stringify(promptSource(e))))) {
      const src = promptSource(rows[0]), burst = slide(rows.filter(e=>e.type==='Sign-in prompt refused'),ms,threshold);
      if (!burst) continue;
      const { approval, success } = src ? promptResult(rows,ms,threshold) : {};
      const refused = success?.before || approval?.before || burst, from = refused[0].time.time, last = refused.at(-1).time.time;
      const sent = rows.filter(e=>e.type==='Sign-in prompt sent' && e.time.time >= from-60000 && e.time.time <= last);
      remember({user,provider,refused,sent,srcs:src?[src]:[],approval,success});
    }
    // A person may refuse prompts from multiple sources. Keep the account
    // review even when none of those sources independently proves a sequence.
    const mixed = slide(items.filter(e=>e.type==='Sign-in prompt refused'),ms,threshold);
    if (mixed && uniq(mixed.map(e=>promptSource(e) || '(unknown)')).length>1) remember({user,provider,refused:mixed,sent:[],srcs:[]});
  }
  return [...byUser.values()];
}

/** Kilometres between two [latitude, longitude] points, along the ground. */
export function kmApart([a, b], [c, d]) {
  const r = Math.PI / 180, h = Math.sin((c - a) * r / 2) ** 2 + Math.cos(a * r) * Math.cos(c * r) * Math.sin((d - b) * r / 2) ** 2;
  return 12742 * Math.asin(Math.min(1, Math.sqrt(h)));
}
/** One account's sign-ins in a row that are too far apart for the time between them: [{ from, to, km }]. */
const FAR_KM = 500, FASTEST_KMH = 1000; // address locations can be a few hundred km out, and an airliner flies at about 900 km/h
export function fastTrips(signIns) {
  const out = [];
  // A location is not a clock zone. Unzoned local times cannot establish
  // elapsed travel time across places, even when their printed dates match.
  for (const items of Object.values(group(signIns.filter(e => e.type === 'Successful login' && e.src && clockGroup(e.time) === 'abs' && e.fields?.at), e => clockGroup(e.time)))) {
    items.sort((a, b) => a.time.time - b.time.time || (a.src < b.src ? -1 : a.src > b.src ? 1 : a.n - b.n));
    items.slice(1).forEach((to, i) => {
      const from = items[i], km = kmApart(from.fields.at, to.fields.at);
      if (from.src !== to.src && km >= FAR_KM && km / FASTEST_KMH > (to.time.time - from.time.time) / 3600000) out.push({ from, to, km });
    });
  }
  return out;
}
export const placeOf = e => e.fields?.place || e.src;
export const kmWords = km => `${(Math.round(km / 100) * 100).toLocaleString('en-US')} km`;

/** Sliding window over time-sorted events; returns the first cluster that satisfies test(). */
/**
 * Largest window of at most `ms` (per clock) holding ≥ min events, or ≥ min distinct keys when key is given.
 * Two pointers with running counts: O(n log n) for the sort, O(n) for the scan.
 */
function slide(events, ms, min, key = null) {
  const byClock = {};
  // Yearless syslog uses a placeholder year; even if the number matches an
  // actual unzoned date, it cannot prove the two events happened together.
  for (const e of events) {
    const clock = clockGroup(e.time);
    if (clock) (byClock[clock] ??= []).push(e);
  }
  let best = null, bestLen = 0;
  for (const list of Object.values(byClock)) {
    list.sort((a, b) => a.time.time - b.time.time);
    const counts = new Map(); let distinct = 0, j = -1;
    const add = e => { if (!key) return; const k = key(e); const n = counts.get(k) || 0; if (!n) distinct++; counts.set(k, n + 1); };
    const drop = e => { if (!key) return; const k = key(e); const n = counts.get(k); if (n === 1) { counts.delete(k); distinct--; } else counts.set(k, n - 1); };
    for (let i = 0; i < list.length; i++) {
      if (j < i - 1) j = i - 1;
      while (j + 1 < list.length && list[j + 1].time.time - list[i].time.time <= ms) add(list[++j]);
      const len = j - i + 1, score = key ? distinct : len;
      if (score >= min && len > bestLen) { bestLen = len; best = [i, j, list]; }
      if (j >= i) drop(list[i]);
    }
  }
  return best ? best[2].slice(best[0], best[1] + 1) : null;
}
const group = (arr, key) => arr.reduce((m, e) => { const k = key(e); if (k) (m[k] ??= []).push(e); return m; }, Object.create(null));
const uniq = arr => [...new Set(arr.filter(Boolean))];
// A source can knock on many doors. A success only proves access to its
// own home app, not a password accepted by some other service or device.
// A web server's error log only has wrong passwords, so no login elsewhere shows that one of them worked.
const sameLoginScope = (a, b) => a.parser === 'weberror' || b.parser === 'weberror' ? false : onDatabase(a) || onDatabase(b) ? a.parser === b.parser && (a.inputPart ?? 0) === (b.inputPart ?? 0) : a.parser !== 'home' && b.parser !== 'home' ||
  a.parser === 'home' && b.parser === 'home' && Boolean(a.fields?.app) &&
  a.fields.app === b.fields?.app && (!a.host || !b.host || a.host === b.host);
// An SSH login must not inherit failures from a different authentication
// service or named machine. Two unnamed records are comparable only within
// the same imported input; a missing host cannot stand in for a named one.
const sameGuessScope = (failure, win) => failure.parser === 'sshd' || win.parser === 'sshd' ?
  failure.parser === 'sshd' && win.parser === 'sshd' &&
  (failure.host || win.host ? Boolean(failure.host) && failure.host === win.host : (failure.inputPart ?? 0) === (win.inputPart ?? 0)) :
  sameLoginScope(failure, win);
/** Logins and failed logins for each source, oldest failure first. Several rules ask for them, so they are sorted out once per set of events. */
const authCache = new WeakMap();
function authBySource(evs) {
  const kept = authCache.get(evs);
  if (kept?.size === evs.length) return kept.sources;
  const sources = Object.entries(group(evs.filter(e => e.category === 'auth' && e.time), e => e.src)).map(([src, items]) =>
    [src, items.filter(e => e.outcome === 'failure').sort((a, b) => a.time.time - b.time.time), items.filter(e => e.outcome === 'success' && e.type === 'Successful login')]);
  authCache.set(evs, { size: evs.length, sources });
  return sources;
}
// A successful SSH key or keyboard-interactive login does not establish
// that a guessed password worked. Even an accepted password needs enough
// explicitly failed passwords, not just failures of other methods.
const sshPassword = e => e.parser === 'sshd' && e.fields?.method === 'password';
export const sshOtherMethods = rows => rows.length > 0 && rows.every(e => e.parser === 'sshd') && rows.some(e => !sshPassword(e));
const sshMethod = e => e.fields?.method === 'publickey' ? 'key' : e.fields?.method === 'password' ? 'password' : 'keyboard-interactive';
// The failures are already sorted by authBySource. Reuse scoped time
// indexes so many successful logins cannot cause repeated full-file scans.
// Named hosts match across inputs; anonymous ones match only within a part.
const sshFailureIndexes = new WeakMap();
const sshScope = (e, clock) => JSON.stringify([clock, e.host || null, e.host ? null : (e.inputPart ?? 0)]);
function sshFailureIndex(fails) {
  let index = sshFailureIndexes.get(fails);
  if (index) return index;
  index = new Map();
  for (const f of fails) {
    if (f.parser !== 'sshd') continue;
    const clock = clockGroup(f.time);
    if (!clock) continue;
    const scope = sshScope(f, clock);
    let rows = index.get(scope);
    if (!rows) index.set(scope, rows = { all: [], passwords: [] });
    rows.all.push(f);
    if (sshPassword(f)) rows.passwords.push(f);
  }
  sshFailureIndexes.set(fails, index);
  return index;
}
function firstAtOrAfter(rows, at) {
  let lo = 0, hi = rows.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (rows[mid].time.time < at) lo = mid + 1; else hi = mid;
  }
  return lo;
}
function sshPrior(fails, win, clock, ms, threshold, review) {
  const scope = sshFailureIndex(fails).get(sshScope(win, clock));
  if (!scope) return null;
  const t = win.time.time, start = t - ms, rows = review ? scope.all : scope.passwords;
  const lo = firstAtOrAfter(rows, start), hi = firstAtOrAfter(rows, t);
  if (hi - lo < threshold) return null;
  if (review && sshPassword(win) &&
      firstAtOrAfter(scope.passwords, t) - firstAtOrAfter(scope.passwords, start) >= threshold) return null;
  return rows.slice(lo, hi);
}
/** Logins that worked soon after enough wrong passwords from the same address, with the failures before each.
 *  For SSH, a separate review pass retains other-method sequences, without promoting them to an access step.
 *  Only the first for each `keyOf(login)` counts. A login with no key is skipped. */
function guessedLogins(evs, c, keyOf, reviewSSH = false) {
  const out = [], ms = c.windowMin * 60000;
  // A damaged saved setting must not turn an invalid comparison into
  // an open-ended binary-search window or a zero-failure finding.
  if (!(ms >= 0) || !(c.failThreshold >= 1)) return out;
  for (const [src, fails, wins] of authBySource(evs)) {
    const done = new Set();
    if (fails.length < c.failThreshold) continue;
    // Avoid another pass over every password-success window when all recorded
    // failures for the source already use passwords.
    const otherSSH = reviewSSH && fails.some(f => f.parser === 'sshd' && !sshPassword(f));
    for (const win of wins) {
      const ssh = win.parser === 'sshd';
      if (reviewSSH ? !ssh || sshPassword(win) && !otherSSH : ssh && !sshPassword(win)) continue;
      const clock = clockGroup(win.time), key = keyOf(win);
      if (!clock || !key || done.has(key)) continue;
      const prior = ssh ? sshPrior(fails, win, clock, ms, c.failThreshold, reviewSSH) :
        fails.filter(f => clockGroup(f.time) === clock && f.time.time < win.time.time &&
          win.time.time - f.time.time <= ms && sameGuessScope(f, win));
      if (!prior || prior.length < c.failThreshold) continue;
      done.add(key); out.push({ src, win, prior });
    }
  }
  return out;
}
// Access logs can flag a suspicious sequence of requests, not prove a login
// or code installation. Keep scope and clock exact, including anonymous files.
const wpCodeRequest = e => e.category === 'web' && e.time && e.src && webResponseOK(e) && ADDS_CODE.test(e.fields.path) &&
  (e.fields.method === 'POST' || /[?&]action=(?:install|activate)/.test(e.fields.path));
const wpScope = e => JSON.stringify([e.src, clockGroup(e.time), wordpressSite(e)]);
function wordpressBursts(evs, c) {
  const ms = c.windowMin * 60000, grouped = group(evs.filter(e => onWordPress(e) && e.src && clockGroup(e.time)), wpScope);
  return Object.values(grouped).map(items => slide(items, ms, c.failThreshold)).filter(Boolean);
}
function codeAfterGuess(evs, c) {
  const changes = evs.filter(wpCodeRequest);
  if (!changes.length) return [];
  const ms = c.windowMin * 60000, groups = group([...evs.filter(e => onWordPress(e) && e.src && clockGroup(e.time)), ...changes.filter(e => clockGroup(e.time))], wpScope);
  const results = [];
  for (const items of Object.values(groups)) {
    const before = [], proof = new Set(), requested = [];
    let start = 0, redirect = null, support = [];
    items.sort((a,b) => a.time.time-b.time.time || a.n-b.n);
    for (let i = 0; i < items.length;) {
      const at = items[i].time.time;
      let j = i; while (j < items.length && items[j].time.time === at) j++;
      while (start < before.length && at-before[start].time.time > ms) start++;
      // Only strictly earlier records can establish this sequence.
      for (let k = i; k < j; k++) {
        const e = items[k];
        if (wpCodeRequest(e) && redirect && at-redirect.time.time <= ms) {
          support.forEach(row => proof.add(row)); proof.add(redirect); proof.add(e); requested.push(e);
        }
      }
      for (let k = i; k < j; k++) {
        const e = items[k];
        if (onWordPress(e) && e.fields.status === 302 && before.length-start >= c.failThreshold) {
          redirect = e; support = before.slice(Math.max(start, before.length-c.failThreshold));
        }
      }
      for (let k = i; k < j; k++) if (onWordPress(items[k]) && items[k].fields.status !== 302) before.push(items[k]);
      i = j;
    }
    if (requested.length) results.push({ src: requested[0].src, changes: requested, evidence: [...proof] });
  }
  return results;
}
/** Exact successful authentication record: evidence is displayed in physical file order, not chronological order. */
export const recordedLogin = f => f?.evidence.find(e => e.type === 'Successful login');

/** What was done with a guessed login: same address, account and clock, after it worked. */
function afterGuess(evs, c, wanted) {
  const files = evs.filter(e => wanted(e) && e.time && e.user && e.src);
  if (!files.length) return [];
  const pair = e => JSON.stringify([e.src, e.user]), readers = new Set(files.map(pair));
  const wins = group(guessedLogins(evs, c, w => w.user && w.src && readers.has(pair(w)) && JSON.stringify([w.user, clockGroup(w.time), w.fields?.app, w.host])).map(g => g.win), pair);
  return files.filter(e => wins[pair(e)]?.some(w => clockGroup(w.time) === clockGroup(e.time) &&
    (e.time.time > w.time.time || e.time.time === w.time.time && e.n > w.n) && sameLoginScope(w, e) &&
    // A database command can only be joined to the authorization that
    // opened its recorded session, not to some other login from the same IP.
    (!onDatabase(e) || Number.isSafeInteger(w.fields.dbSession) && e.fields.dbSession === w.fields.dbSession)));
}
const openedAfterGuess = (evs, c) => afterGuess(evs, c, e => e.type === 'File accessed');
/** The tables a finding is about. */
export const tablesOf = f => uniq(f.evidence.flatMap(e => e.fields?.tables || []));
const someTables = f => { const all = tablesOf(f); return all.slice(0, 4).join(', ') + (all.length > 4 ? ` and ${all.length - 4} more` : ''); };
export const isPrivate = ip => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|f[cd][0-9a-f]{2}:|fe80:)/i.test(String(ip || ''));
export const minOf = a => { let m = Infinity; for (const x of a) if (x < m) m = x; return m; };
export const maxOf = a => { let m = -Infinity; for (const x of a) if (x > m) m = x; return m; };
const span = evs => { const t = evs.filter(e => e.time).map(e => e.time.time); return t.length ? maxOf(t) - minOf(t) : 0; };
export const fmtSpan = ms => ms < 60000 ? `${Math.round(ms / 1000)}s` : ms < 3600000 ? `${Math.round(ms / 60000)} min` : `${(ms / 3600000).toFixed(1)} h`;

/** Failed tries from one address that fail2ban should have blocked by then. It blocks after 5 unless it was set up differently. */
const NEVER_BLOCKED = 10;

export const RULES = [
  {
    id: 'brute-force', name: 'Password guessing', severity: 2, entity: 'src',
    attack: { id: 'T1110.001', name: 'Brute Force: Password Guessing', tactic: 'Credential Access' },
    logic: c => `≥ ${c.failThreshold} failed logins from one source within ${c.windowMin} min`,
    benign: ['A user or script with an outdated saved password', 'A monitoring check with expired credentials', 'Shared NAT address combining several users'],
    next: ['Check whether any login from this source later succeeded', 'Look up the source address owner and reputation', 'Consider rate limiting, fail2ban, or key-only SSH'],
    run(evs, c) {
      const out = [];
      for (const [src, items] of Object.entries(group(evs.filter(e => e.category === 'auth' && e.outcome === 'failure'), e => e.src))) {
        const cl = slide(items, c.windowMin * 60000, c.failThreshold);
        if (cl) {
          const other = sshOtherMethods(cl);
          out.push({ key: src, title: `${other ? 'Repeated SSH sign-in failures' : 'Password guessing'} from ${src}`, evidence: cl,
            ...(other ? { ruleName: 'Repeated SSH sign-in failures', attack: { id: 'T1110', name: 'Brute Force (possible)', tactic: 'Credential Access' } } : {}),
            summary: `${cl.length} failed logins in ${fmtSpan(span(cl))}${cl.some(e => e.user) ? ` against ${uniq(cl.map(e => e.user)).length} account(s): ${uniq(cl.map(e => e.user)).slice(0, 5).join(', ')}` : '. The log doesn\'t name the account'}.`,
            confidence: cl.length >= c.failThreshold * 3 ? 'high' : 'medium', severityBoost: cl.length >= 20 ? 1 : 0 });
        }
      }
      return out;
    }
  },
  {
    id: 'spray', name: 'Password spraying', severity: 3, entity: 'src',
    attack: { id: 'T1110.003', name: 'Brute Force: Password Spraying', tactic: 'Credential Access' },
    logic: c => `one source fails against ≥ ${c.sprayUsers} different accounts within ${c.windowMin} min`,
    benign: ['A jump host or VPN concentrator shared by many people', 'An admin testing several accounts'],
    next: ['List every account the source tried; check for any that exist and succeeded', 'Block or rate-limit the source'],
    run(evs, c) {
      const out = [];
      for (const [src, items] of Object.entries(group(evs.filter(e => e.category === 'auth' && e.outcome === 'failure' && e.user), e => e.src))) {
        const cl = slide(items, c.windowMin * 60000, c.sprayUsers, e => e.user);
        if (cl) {
          const other = sshOtherMethods(cl);
          out.push({ key: src, title: `${other ? 'SSH failures across accounts' : 'Password spraying'} from ${src}`, evidence: cl,
            ...(other ? { ruleName: 'SSH failures across accounts', attack: { id: 'T1110', name: 'Brute Force (possible)', tactic: 'Credential Access' } } : {}),
            summary: `${uniq(cl.map(e => e.user)).length} distinct accounts tried in ${fmtSpan(span(cl))}; ${cl.filter(e => e.fields?.invalidUser).length} attempts used accounts that do not exist.`,
            confidence: uniq(cl.map(e => e.user)).length >= c.sprayUsers * 2 ? 'high' : 'medium' });
        }
      }
      return out;
    }
  },
  {
    id: 'distributed', name: 'Distributed attack on one account', severity: 3, entity: 'user',
    attack: { id: 'T1110', name: 'Brute Force', tactic: 'Credential Access' },
    logic: c => `≥ ${c.distributedSources} different sources fail against one account within ${c.windowMin} min`,
    benign: ['A user roaming between networks (mobile, VPN, office)', 'A service account used from several servers with a stale password'],
    next: ['Check the account for successful logins near this window', 'Force a password reset and enable MFA'],
    run(evs, c) {
      const out = [];
      for (const [user, items] of Object.entries(group(evs.filter(e => e.category === 'auth' && e.outcome === 'failure' && e.src), e => e.user))) {
        const cl = slide(items, c.windowMin * 60000, c.distributedSources, e => e.src);
        if (cl) out.push({ key: user, users: [user], srcs: uniq(cl.map(e => e.src)).sort(), evidence: cl });
      }
      // one campaign hitting many accounts from the same sources becomes one finding
      const merged = {};
      for (const h of out) { const k = h.srcs.join(','); if (merged[k]) { merged[k].users.push(...h.users); merged[k].evidence.push(...h.evidence); } else merged[k] = h; }
      return Object.values(merged).map(h => ({ key: h.users.length > 1 ? h.srcs.join(',') : h.key, evidence: h.evidence, confidence: h.users.length > 1 ? 'high' : 'medium',
        title: h.users.length > 1 ? `Coordinated attack: ${h.srcs.length} sources × ${h.users.length} accounts` : `Account "${h.key}" targeted from ${h.srcs.length} sources`,
        summary: `${h.evidence.length} failures from ${h.srcs.join(', ')} against ${h.users.slice(0, 6).join(', ')}${h.users.length > 6 ? ` and ${h.users.length - 6} more` : ''}.` }));
    }
  },
  {
    id: 'success-after-fail', name: 'Login succeeded after guessing', severity: 4, entity: 'src',
    attack: { id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access' },
    logic: c => `a successful login from a source within ${c.windowMin} min after it reached ${c.failThreshold} failures on the same clock (SSH password failures and password success on the same host or unnamed input; home servers and databases in the same app)`,
    benign: ['The real user finally typed the right password', 'A script retried with corrected credentials'],
    next: ['Treat the account as possibly compromised until verified with its owner', 'Review everything this account and source did afterward', 'Rotate the credential and check for added keys in ~/.ssh/authorized_keys'],
    run(evs, c) {
      const out = [];
      for (const { src, win: w, prior } of guessedLogins(evs, c, () => 'first')) {
        const sameUser = Boolean(w.user) && prior.some(f => f.user === w.user);
        const app = w.parser === 'home' ? ` in ${w.fields.app}` : onDatabase(w) ? ` to ${w.fields.app}` : '', how = onDatabase(w) ? w.fields.app : w.fields?.method;
        out.push({ key: src, title: `Login${w.user ? ' as "' + w.user + '"' : ''}${app} succeeded after ${prior.length} failures from ${src}`, evidence: [...prior, w],
          summary: `${prior.length} failures then ${/^[aeiou]/i.test(how || '') ? 'an' : 'a'} ${how ? how + ' ' : ''}success ${fmtSpan(w.time.time - prior[prior.length - 1].time.time)} later${w.parser === 'home' ? app : ''}${sameUser ? ' for an account that had also failed' : w.user && prior.every(f => f.user) ? ' for a different account than those that failed' : ' with incomplete account details'}.`,
          confidence: sameUser ? 'high' : 'medium' });
      }
      return out;
    }
  },
  {
    id: 'ssh-login-review', name: 'SSH login to review', severity: 2, entity: 'src',
    attack: { id: 'T1110', name: 'Brute Force (possible)', tactic: 'Credential Access' },
    logic: c => `an SSH login within ${c.windowMin} min after ${c.failThreshold} failed logins on the same host or unnamed input and clock, without enough failed passwords followed by an accepted password`,
    benign: ['A client tried several keys or switched sign-in methods', 'Different people or programs share this address'],
    next: ['Ask the account owner whether they recognize the recorded login', 'Check which sign-in method and account were used before deciding whether to take action'],
    run(evs, c) {
      return guessedLogins(evs, c, () => 'first', true).map(({ src, win, prior }) => ({
        key: src, title: `SSH ${sshMethod(win)} login as "${win.user}" after ${prior.length} failures`,
        evidence: [...prior, win], focus: [win], confidence: 'high',
        summary: `${prior.length} failed logins (${prior.filter(sshPassword).length} recorded password failures), then a ${sshMethod(win)} login from ${src}. ${sshPassword(win) ? 'Too few recorded password failures to link it to password guessing.' : 'This sign-in method does not establish that a guessed password worked.'} A shared address does not identify the person.`
      }));
    }
  },
  {
    id: 'blocked-by-fail2ban', name: 'Seen by fail2ban', severity: 1, entity: 'src',
    attack: { id: 'T1110', name: 'Brute Force', tactic: 'Credential Access' },
    logic: () => `fail2ban blocked a source, or noticed ≥ ${NEVER_BLOCKED} failed tries and never blocked it`,
    benign: ['Someone you know who kept mistyping a password', 'A program with an old saved password'],
    next: ['Check the login log for this source, because fail2ban doesn\'t record logins that worked', 'If it was never blocked, lower maxretry or raise findtime in fail2ban\'s jail.local'],
    run(evs) {
      const out = [];
      for (const [src, items] of Object.entries(group(evs.filter(e => e.parser === 'fail2ban'), e => e.src))) {
        const tries = items.filter(e => e.type === 'Failed try noticed').length, blocks = items.filter(e => e.type === 'Address blocked').length, jails = uniq(items.map(e => e.fields.jail)).join(', ');
        if (!blocks && tries < NEVER_BLOCKED) continue;
        out.push({ key: src, title: blocks ? `fail2ban blocked ${src}` : `fail2ban saw ${src} fail ${tries} times but never blocked it`, evidence: items, severityBoost: blocks ? 0 : 1,
          summary: `${tries} failed ${tries === 1 ? 'try' : 'tries'} noticed and ${blocks} ${blocks === 1 ? 'block' : 'blocks'} (${jails}).`, confidence: 'high' });
      }
      return out;
    }
  },
  {
    id: 'login-after-block', name: 'Login from a blocked address', severity: 3, entity: 'src',
    attack: { id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access' },
    logic: c => `an SSH login within ${c.chainHours} h after fail2ban blocked the same address in the sshd jail on the same host and clock`,
    benign: ['Someone who mistyped a password, was blocked, then got it right later', 'Several people sharing one internet address'],
    next: ['Ask the account\'s owner if it was them', 'If not, reset the password and check what the account did next'],
    run(evs, c) {
      // An IP may be blocked independently by several hosts and jails. Only a named host's sshd jail
      // can be linked to an SSH login on that host. Unknown or custom jails remain visible as separate events.
      const scope = e => JSON.stringify([e.src, e.host, clockGroup(e.time)]);
      const blocks = group(evs.filter(e => e.parser === 'fail2ban' && e.type === 'Address blocked' && e.fields?.jail === 'sshd' && e.host && e.time && clockGroup(e.time)), scope), out = [];
      if (!Object.keys(blocks).length) return out;
      // Only the successful login already included in the guessing finding is a duplicate.
      const guessed = new Set(guessedLogins(evs, c, () => 'first').map(g => g.win.n)), ms = c.chainHours * 3600000;
      for (const [src, wins] of Object.entries(group(evs.filter(e => e.parser === 'sshd' && e.type === 'Successful login' && e.host && e.time && blocks[scope(e)] && !guessed.has(e.n)), e => e.src))) {
        for (const w of wins) {
          // Equal timestamps do not establish order. Sort matching blocks by time, not input line number.
          const before = blocks[scope(w)].filter(b => b.time.time < w.time.time && w.time.time - b.time.time <= ms).sort((a, b) => a.time.time - b.time.time);
          if (!before.length) continue;
          out.push({ key: src, title: `${src} was blocked, then logged in${w.user ? ` as "${w.user}"` : ''}`, evidence: [...before, w], confidence: 'medium',
            summary: `fail2ban blocked it ${before.length === 1 ? 'once' : `${before.length} times`} on ${w.host}. The SSH login came ${fmtSpan(w.time.time - before.at(-1).time.time)} after the last block. The block may have expired.` });
          break;
        }
      }
      return out;
    }
  },
  {
    id: 'mfa-prompts', name: 'Repeated sign-in prompts', severity: 3, entity: 'user',
    attack: { id: 'T1621', name: 'Multi-Factor Authentication Request Generation', tactic: 'Credential Access' },
    logic: c => `one account refuses ≥ ${c.failThreshold} prompts within ${c.windowMin * 2} min in one Okta or Microsoft Entra app/input/clock scope`,
    benign: ['A device or app that keeps trying to sign in by itself', 'The account owner retried or tapped the wrong button'],
    next: ['Ask the account owner whether the prompts were expected', 'Check the provider sign-in records before deciding what to do'],
    run(evs, c) {
      return promptStorms(evs, c).map(({ user, provider, refused, sent, srcs, approval, success }) => ({ key: user, srcs, title: `${user} refused ${refused.length} sign-in prompts`,
        evidence: [...sent, ...refused, ...(!success && approval ? [approval.win] : [])],
        summary: `${refused.length} ${provider} prompts refused in ${fmtSpan(span(refused))}${srcs.length ? ` from recorded address ${srcs[0]}` : '; no single source established'}.${!success && approval ? ' A later prompt approval was recorded, but no matching successful login was found in this window.' : ''}`,
        confidence: refused.length > c.failThreshold && srcs.length ? 'high' : 'medium' }));
    }
  },
  {
    id: 'mfa-worn-down', name: 'Successful sign-in after refused prompts', severity: 3, entity: 'user',
    attack: { id: 'T1078.004', name: 'Valid Accounts: Cloud Accounts (possible)', tactic: 'Initial Access' },
    logic: c => `a recorded successful provider login within ${c.windowMin * 2} min of ≥ ${c.failThreshold} strictly earlier refusals on the same account, provider, recorded app, input, source and clock`,
    benign: ['The account owner retried their own sign-in', 'Different people or devices share the recorded address'],
    next: ['Ask the account owner whether they recognize the recorded sign-in', 'If it was not theirs, end the sessions and secure the account', 'Review the provider log for what the account did afterward'],
    run(evs, c) {
      return promptStorms(evs,c).filter(s=>s.success).map(({user,provider,srcs,success:{win,before,approval}})=>({
        key:user,srcs,focus:[win],title:`${provider} login as ${user} followed ${before.length} refused prompts`,
        evidence:[...before,...(approval?[approval]:[]),win],confidence:'medium',
        summary:`A successful sign-in from ${win.src} was recorded ${fmtSpan(win.time.time-before.at(-1).time.time)} after the last refusal.${approval?' A prompt approval was also recorded.':' No specific prompt approval was established.'} The records do not identify the person or prove one session.`
      }));
    }
  },
  {
    id: 'impossible-travel', name: 'Signed in from two far-apart places', severity: 3, entity: 'user',
    attack: { id: 'T1078.004', name: 'Valid Accounts: Cloud Accounts', tactic: 'Initial Access' },
    logic: () => `one account signs in from places ≥ ${FAR_KM} km apart, faster than a plane could fly (needs UTC-comparable times and map positions)`,
    benign: ['A VPN or phone network that shows up in another city', 'Two people sharing one account'],
    next: ['Ask the owner, by phone, where they were', 'Check whether other people sign in from the same address: that points to a VPN'],
    run(evs) {
      const wins = evs.filter(e => e.type === 'Successful login' && e.user && e.src), out = [], usersOf = {};
      for (const e of wins) (usersOf[e.src] ??= new Set()).add(e.user);
      for (const [user, items] of Object.entries(group(wins, e => e.user))) {
        const trips = fastTrips(items); if (!trips.length) continue;
        // Equal recorded times cannot identify the earlier or later source.
        // Keep the review lead but do not turn a file-order tie into an attacker path.
        const evidence = trips.flatMap(t => [t.from, t.to]), ambiguous = trips.some(t => t.from.time.time === t.to.time.time);
        const uses = {}; for (const e of items.filter(e => clockGroup(e.time) === 'abs')) uses[e.src] = (uses[e.src] || 0) + 1;
        const odd = ambiguous ? [] : uniq(trips.map(({ from, to }) => uses[from.src] < uses[to.src] ? from.src : to.src));
        const { from, to, km } = trips[0], others = odd.length ? Math.max(...odd.map(src => usersOf[src].size)) - 1 : 0;
        out.push({ key: user, srcs: odd, focus: ambiguous ? evidence : evidence.filter(e => odd.includes(e.src)), title: `${user} signed in from ${placeOf(from)} and ${placeOf(to)}`, evidence,
          summary: `${kmWords(km)} apart, ${to.time.time === from.time.time ? 'the same recorded time' : fmtSpan(to.time.time - from.time.time) + ' between them'}.${ambiguous ? ' The records do not identify which address to suspect.' : ''}${others > 1 ? ` ${others} other accounts use that address too, so it may be a VPN.` : ''}`, confidence: ambiguous || others > 1 ? 'low' : 'medium' });
      }
      return out;
    }
  },
  {
    id: 'web-scan', name: 'Web vulnerability scanning', severity: 2, entity: 'src',
    attack: { id: 'T1595.003', name: 'Active Scanning: Wordlist Scanning', tactic: 'Reconnaissance' },
    logic: c => `a source requests ≥ ${c.scan404} distinct missing paths or any known-sensitive path`,
    benign: ['A broken link crawler or SEO tool', 'Your own vulnerability scanner'],
    next: ['Check whether any probed path returned 200', 'Block the source at the WAF or CDN'],
    run(evs, c) {
      const out = [];
      for (const [src, items] of Object.entries(group(evs.filter(e => e.category === 'web'), e => e.src))) {
        const misses = items.filter(e => e.fields?.status === 404);
        // Opening a login page that exists is what its owner does. On its own it isn't a scan.
        const probes = items.filter(e => SENSITIVE_PATHS.test(e.fields?.path || '')), sensitive = probes.every(e => /\/wp-login\.php(?:\?|$)/i.test(e.fields.path) && (e.fields.status < 400 || onWordPress(e))) ? [] : probes;
        const distinct = uniq(misses.map(e => e.fields.path));
        if (distinct.length >= c.scan404 || sensitive.length) {
          const hits = sensitive.filter(e => e.fields.status < 400);
          out.push({ key: src, title: `Web scanning from ${src}`, evidence: uniq([...sensitive, ...misses]).sort((a, b) => a.n - b.n),
            summary: `${distinct.length} distinct missing paths, ${sensitive.length} requests for sensitive paths${hits.length ? `; ${hits.length} sensitive path(s) answered with success: ${uniq(hits.map(e => e.fields.path)).slice(0, 3).join(', ')}` : ''}.`,
            confidence: sensitive.length >= 3 || distinct.length >= c.scan404 * 2 ? 'high' : 'medium', severityBoost: hits.length ? 1 : 0 });
        }
      }
      return out;
    }
  },
  {
    id: 'web-exploit', name: 'Exploit attempt in web request', severity: 3, entity: 'src',
    attack: { id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access' },
    logic: () => 'request path contains traversal, SQL injection, XSS, Log4Shell, or command-injection patterns',
    benign: ['Security testing you authorized', 'Unusual but legitimate query strings (rare)'],
    next: ['Check response codes and sizes: a 200 with a large body deserves a closer look', 'Review application logs for errors at the same time'],
    run(evs) {
      const out = [];
      for (const [src, items] of Object.entries(group(evs.filter(e => e.category === 'web' && ATTACK_PATTERNS.test(decodeSafe(e.fields?.path || ''))), e => e.src))) {
        const ok = items.filter(webResponseOK);
        out.push({ key: src, title: `Exploit attempts from ${src}`, evidence: items,
          summary: `${items.length} request(s) with attack patterns; ${ok.length} had a recorded non-error response. This does not confirm exploitation.`, confidence: 'high', severityBoost: ok.length ? 1 : 0 });
      }
      return out;
    }
  },
  {
    id: 'web-shell', name: 'Web shell requests', severity: 4, entity: 'src',
    attack: { id: 'T1505.003', name: 'Server Software Component: Web Shell', tactic: 'Persistence' },
    logic: () => 'a script under an uploads or writable web directory is requested with command-style parameters, or a possible uploaded script is requested after an upload',
    benign: ['A legitimate plugin that takes a "cmd" parameter (rare; check the file)', 'An authorized penetration test'],
    next: ['Check the file on disk; if unauthorized, preserve a copy before removing it', 'Compare requested commands with server execution and data access logs', 'Look for cron jobs, new users, or outbound connections created afterward'],
    run(evs, c) {
      const web = evs.filter(e => e.category === 'web' && e.fields?.path), changes = new Set(codeAfterGuess(evs, c).flatMap(hit => hit.changes)); // these have a finding of their own
      const shellish = web.filter(runsCommands);
      return Object.entries(group(shellish, e => e.src)).map(([src, items]) => {
        const uploads = web.filter(e => e.src === src && e.fields.method === 'POST' && e.n < items[0].n && !onWordPress(e) && !changes.has(e));
        const cmds = items.map(e => decodeSafe(e.fields.path).match(/[?&](?:cmd|exec|command|c|run|shell|q)=([^&]*)/i)?.[1]).filter(Boolean);
        return { key: src, title: `Possible web shell requests from ${src}`, evidence: [...uploads, ...items], confidence: cmds.length ? 'high' : 'medium',
          summary: `${items.length} request(s) to ${uniq(items.map(e => e.fields.path.split('?')[0])).join(', ')}${uploads.length ? ` after ${uploads.length} upload POST(s)` : ''}. Requested commands: ${cmds.slice(0, 5).map(c => `"${c}"`).join(', ')}${cmds.length > 5 ? '…' : ''}.` };
      });
    }
  },
  {
    id: 'c2-port', name: 'Outbound connection on a suspicious port', severity: 3, entity: 'src',
    attack: { id: 'T1571', name: 'Non-Standard Port', tactic: 'Command and Control' },
    logic: c => `the firewall or Sysmon recorded a connection to a port commonly used by reverse shells and C2 (${c.suspiciousPorts})`,
    benign: ['A developer tool or game server that uses one of these ports', 'Internal test listeners'],
    next: ['Identify the process on the source host that opened the connection', 'Block the destination and check for other hosts talking to it'],
    run(evs, c) {
      const ports = new Set(String(c.suspiciousPorts).split(/[\s,]+/).map(Number).filter(Boolean));
      return Object.entries(group(evs.filter(e => goesOut(e) && ports.has(e.fields?.dport)), e => e.src)).map(([src, items]) => ({
        key: src, title: `${src} connected out on port ${uniq(items.map(e => e.fields.dport)).join(', ')}`, evidence: items, srcs: [src],
        summary: `${items.length} allowed connection(s) to ${uniq(items.map(e => e.fields.dst)).join(', ')} on port ${uniq(items.map(e => e.fields.dport)).join(', ')}.`, confidence: items.length > 2 ? 'high' : 'medium' }));
    }
  },
  {
    id: 'dns-tunnel', name: 'Data hidden in name lookups', severity: 3, entity: 'src', inside: true,
    attack: { id: 'T1071.004', name: 'Application Layer Protocol: DNS', tactic: 'Command and Control' },
    logic: () => `one computer looks up ${MANY_NAMES} or more different names under one domain, each with ${LONG_NAME} or more characters in front of it`,
    benign: ['Antivirus or spam filters that check files and addresses by looking up a name', 'An ad or video service that gives every visitor a long name'],
    next: ['Find the program that made the lookups', 'Look up who owns the domain and when it was registered'],
    run(evs) {
      return Object.entries(group(evs.filter(longLookup), e => e.src || e.host || 'A computer')).flatMap(([from, all]) => {
        const many = Object.entries(group(all, e => longLookup(e).domain)).filter(([, items]) => uniq(items.map(e => e.fields.name.toLowerCase())).length >= MANY_NAMES);
        if (!many.length) return [];
        const items = many.flatMap(([, x]) => x), domains = many.map(([d]) => d).join(', '), readable = items.filter(decodeLookup).length;
        return { key: from, srcs: uniq(items.map(e => e.src)), title: `${from} may be hiding data in lookups for ${domains}`, evidence: items, confidence: readable ? 'high' : 'medium',
          summary: `${uniq(items.map(e => e.fields.name.toLowerCase())).length} different long names under ${domains}${span(items) ? ` in ${fmtSpan(span(items))}` : ''}.${readable ? ` ${readable} of them hide readable text.` : ''}` };
      });
    }
  },
  {
    id: 'ids-attack', name: 'Attack seen on the network', severity: 3, entity: 'src', inside: true,
    attack: { id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access' },
    logic: () => 'Suricata or Snort raised a top-priority alert about an attack from one address, or a FortiGate or Palo Alto firewall rated one critical',
    benign: ['A rule that matches harmless traffic, which is common', 'A security scan you ordered'],
    next: ['Check whether the target even runs the software the alert names', 'See what the target did next: a new connection out is a bad sign'],
    run(evs) {
      return Object.entries(group(evs.filter(e => e.type === 'Network alert' && (e.fields.severity === 'critical' || e.fields.priority === 1 && HIT.test(e.fields.kind || '')) && !calledHome(e)), e => e.src)).map(([src, items]) => {
        const through = items.filter(e => !e.fields.blocked).length;
        return { key: src, title: `${src} attacked ${uniq(items.map(e => e.fields.dst)).slice(0, 3).join(', ')}`, evidence: items, confidence: 'medium', severityBoost: through ? 0 : -1,
          summary: `${items.length} alert(s): ${uniq(items.map(e => e.fields.alert)).slice(0, 3).join('; ')}. ${through ? `${through} not blocked. That doesn't prove the attack worked.` : 'All were blocked.'}` };
      });
    }
  },
  {
    id: 'ids-infected', name: 'Infected computer calling out', severity: 3, entity: 'src', inside: true,
    attack: { id: 'T1071', name: 'Application Layer Protocol', tactic: 'Command and Control' },
    logic: () => 'Suricata, Snort or a Palo Alto firewall recognized malware traffic between a computer on your network and the internet, blocked or not',
    benign: ['A security tool that downloads malware samples', 'A rule that matches harmless traffic'],
    next: ['Find the computer or device with this address', 'Look for the same outside address in the traffic of other computers'],
    run(evs) {
      return Object.entries(group(evs, calledHome)).map(([key, items]) => ({ key, srcs: [key], title: `${key} may be infected`, evidence: items, confidence: items.length > 2 ? 'high' : 'medium', severityBoost: items.length > 2 ? 1 : 0,
        summary: `${items.length} alert(s) about traffic with ${homes({ key, evidence: items }).join(', ')}: ${uniq(items.map(e => e.fields.alert)).slice(0, 3).join('; ')}.` }));
    }
  },
  {
    id: 'mfa-registered', name: 'New MFA device registered', severity: 3, entity: 'user',
    attack: { id: 'T1098.005', name: 'Account Manipulation: Device Registration', tactic: 'Persistence' },
    logic: () => 'an account registered a new MFA or authenticator device',
    benign: ['The user got a new phone', 'IT re-enrolled the account'],
    next: ['Confirm with the user out of band (not by email)', 'If unexpected, remove the device and reset the password'],
    run(evs) {
      return Object.entries(group(evs.filter(e => e.type === 'MFA device registered'), e => e.user)).map(([user, items]) => ({ key: user, title: `MFA device registered for ${user}`, evidence: items, srcs: uniq(items.map(e => e.src)),
        summary: `${items.length} registration(s) from ${uniq(items.map(e => e.src)).join(', ') || 'an unknown source'}.`, confidence: 'medium' }));
    }
  },
  {
    id: 'mfa-off', name: 'Two-step sign-in turned off', severity: 3, entity: 'user',
    attack: { id: 'T1556.006', name: 'Modify Authentication Process: Multi-Factor Authentication', tactic: 'Defense Evasion' },
    logic: () => 'an account, or its administrator, turned off the second sign-in step (Google Workspace)',
    benign: ['Someone switching to a new phone', 'IT helping a person who was locked out'],
    next: ['Ask the owner, by phone, if they turned it off', 'If not, reset the password and turn it back on'],
    run(evs) {
      return Object.entries(group(evs.filter(e => e.type === 'Two-step sign-in turned off'), e => e.user)).map(([user, items]) => { const by = uniq(items.map(e => e.fields.by)); return { key: user, title: `Two-step sign-in turned off for ${user}`, evidence: items, srcs: uniq(items.map(e => e.src)),
        summary: `${by.length ? `By ${by.join(', ')}. ` : ''}A password alone may now be enough to sign in.`, confidence: 'medium' }; });
    }
  },
  {
    id: 'files-after-guess', name: 'Files opened after a guessed login', severity: 3, entity: 'user',
    attack: { id: 'T1213', name: 'Data from Information Repositories', tactic: 'Collection' },
    logic: () => 'files opened by an account from the address that had just guessed its password',
    benign: ['The real owner mistyped the password, then opened their own files'],
    next: ['Ask the owner if they opened these files', 'If not, treat every file listed as copied'],
    run(evs, c) {
      return Object.entries(group(openedAfterGuess(evs, c), e => e.user)).map(([user, items]) => {
        const paths = uniq(items.map(e => e.fields?.path)), many = paths.length || items.length;
        return { key: user, title: `${user} opened ${many} file${many === 1 ? '' : 's'} after the guessed login`, evidence: items, srcs: uniq(items.map(e => e.src)), confidence: 'medium',
          summary: paths.length ? `${paths.slice(0, 4).join(', ')}${paths.length > 4 ? ` and ${paths.length - 4} more` : ''}.` : 'The log doesn\'t name them.' };
      });
    }
  },
  {
    id: 'db-program', name: 'Database program requested', severity: 4, entity: 'user',
    attack: { id: 'T1059', name: 'Command and Scripting Interpreter', tactic: 'Execution' },
    logic: () => 'a PostgreSQL COPY statement requests a server program, with no matched refusal',
    benign: ['An import or export job that an administrator set up this way'],
    next: ['Ask whoever runs the database if they know this program', 'If not, check server logs for execution and investigate the whole server'],
    run(evs) {
      return Object.entries(group(evs.filter(e => onDatabase(e) && e.fields.does === 'program'), e => e.user || 'unknown')).map(([user, items]) => ({ key: user, title: `${user} requested ${items.length === 1 ? 'a program' : `${items.length} programs`} through the database`,
        evidence: items, srcs: uniq(items.map(e => e.src)), confidence: 'medium', summary: items.slice(0, 3).map(e => `"${String(e.fields.command).slice(0, 120)}"`).join('; ') + '. Execution is not confirmed.' }));
    }
  },
  {
    id: 'db-deleted', name: 'Database deletion requested after a guessed login', severity: 4, entity: 'user',
    attack: { id: 'T1485', name: 'Data Destruction', tactic: 'Impact' },
    logic: () => 'a PostgreSQL or MySQL statement requests deletion in the same recorded session after a guessed login',
    benign: ['The real owner mistyped the password, then requested a cleanup'],
    next: ['Check whether the data is actually missing; preserve the evidence', 'Find a known-good backup without overwriting the database'],
    run(evs, c) {
      return Object.entries(group(afterGuess(evs, c, e => onDatabase(e) && e.fields.does === 'delete'), e => e.user)).map(([user, items]) => ({ key: user, title: `${user} requested data deletion after the guessed login`,
        evidence: items, srcs: uniq(items.map(e => e.src)), confidence: 'medium', summary: `${someTables({ evidence: items })}. Lasting deletion is not confirmed.` }));
    }
  },
  {
    id: 'db-read', name: 'Database read requested after a guessed login', severity: 3, entity: 'user',
    attack: { id: 'T1213', name: 'Data from Information Repositories', tactic: 'Collection' },
    logic: () => 'a PostgreSQL or MySQL statement requests data in the same recorded session after a guessed login',
    benign: ['The real owner mistyped the password, then carried on working'],
    next: ['Ask the owner if this was them', 'Check whether any rows were returned or copied'],
    run(evs, c) {
      return Object.entries(group(afterGuess(evs, c, e => onDatabase(e) && e.fields.does === 'read'), e => e.user)).map(([user, items]) => ({ key: user, title: `${user} requested data from ${tablesOf({ evidence: items }).length === 1 ? 'a table' : `${tablesOf({ evidence: items }).length} tables`} after the guessed login`,
        evidence: items, srcs: uniq(items.map(e => e.src)), confidence: 'medium', summary: `${someTables({ evidence: items })}. Returned or copied rows are not confirmed.` }));
    }
  },
  {
    id: 'wp-login-review', name: 'Repeated WordPress login requests', severity: 2, entity: 'src',
    attack: { id: 'T1110', name: 'Brute Force (possible)', tactic: 'Credential Access' },
    logic: c => `at least ${c.failThreshold} login form POSTs to the same website within ${c.windowMin} min on one clock`,
    benign: ['A user retrying the login form', 'A plugin or proxy redirecting or limiting requests'],
    next: ['Compare these requests with WordPress authentication or audit logs', 'Check whether the site owner recognizes the activity'],
    run(evs, c) {
      return Object.entries(group(wordpressBursts(evs, c).flat(), e => e.src)).map(([src, evidence]) => ({
        key: src, title: `Repeated WordPress login requests from ${src}`, evidence, confidence: 'medium',
        summary: `${evidence.length} login form requests, including ${evidence.filter(e => e.fields.status === 302).length} redirect(s). HTTP status does not show whether anyone logged in.`
      }));
    }
  },
  {
    id: 'site-changed', name: 'WordPress code change requests', severity: 2, entity: 'src',
    attack: { id: 'T1505', name: 'Server Software Component (possible)', tactic: 'Persistence' },
    logic: c => `repeated login form POSTs, then a 302 redirect, then a non-error plugin or theme change request within ${c.windowMin} min on the same site and clock`,
    benign: ['An administrator doing routine login and updates', 'A proxy or login page that redirects without authenticating'],
    next: ['Compare WordPress authentication and change audit logs with these requests', 'Verify installed plugins and themes with the owner before changing anything'],
    run(evs, c) {
      return Object.entries(group(codeAfterGuess(evs, c), hit => hit.src)).map(([src, hits]) => {
        const changes = hits.flatMap(hit => hit.changes), names = pluginNames({ evidence: changes });
        return { key: src, title: `${src} requested WordPress code changes`, evidence: hits.flatMap(hit => hit.evidence), focus: changes, confidence: 'medium',
          summary: `${changes.length} plugin or theme change request(s)${names.length ? `: ${names.slice(0, 4).join(', ')}` : ''}. Login or installation is not confirmed.` };
      });
    }
  },
  {
    id: 'sensitive-data', name: 'Sensitive data accessed', severity: 2, entity: 'user',
    attack: { id: 'T1213', name: 'Data from Information Repositories', tactic: 'Collection' },
    logic: () => 'files with names suggesting payroll, finance, HR, credentials, customer data, or backups were downloaded or exported',
    benign: ['Normal work for people in finance or HR', 'Scheduled backups or reports'],
    next: ['Check whether this account normally touches these files', 'Combine with the login that preceded it: was it from a usual place?'],
    run(evs, c) {
      const guessed = new Set(openedAfterGuess(evs, c)); // these have a finding of their own
      const re = /payroll|salar|finance|invoice|vendor|\bhr\b|employee|passw|secret|credential|customer|\.kdbx|\.sql\b|backup|dump/i;
      return Object.entries(group(evs.filter(e => e.category === 'data' && e.parser !== 'home' && !guessed.has(e) && re.test(e.fields?.path || e.raw)), e => e.user)).map(([user, items]) => ({ key: user, title: `Sensitive files accessed by ${user}`, evidence: items, srcs: uniq(items.map(e => e.src)),
        summary: `${items.length} file(s): ${uniq(items.map(e => e.fields?.path)).slice(0, 4).join(', ')}.`, confidence: 'low', severityBoost: items.some(e => ipContext(e.src) === 'public' || ipContext(e.src) === 'documentation') ? 1 : 0 }));
    }
  },
  {
    id: 'web-burst', name: 'High request rate', severity: 1, entity: 'src',
    attack: { id: 'T1595', name: 'Active Scanning', tactic: 'Reconnaissance' },
    logic: c => `≥ ${c.webBurst} web requests from one source within ${c.windowMin} min`,
    benign: ['Busy legitimate client, API integration, or CDN edge', 'Search engine crawler'],
    next: ['Compare against normal traffic for this source', 'Review status codes and user agent'],
    run(evs, c) {
      const out = [];
      for (const [src, items] of Object.entries(group(evs.filter(e => e.category === 'web'), e => e.src))) {
        const cl = slide(items, c.windowMin * 60000, c.webBurst);
        if (cl) out.push({ key: src, title: `Request burst from ${src}`, evidence: cl, summary: `${cl.length} requests in ${fmtSpan(span(cl))}.`, confidence: 'low' });
      }
      return out;
    }
  },
  {
    id: 'port-sweep', name: 'Port sweep blocked by firewall', severity: 2, entity: 'src',
    attack: { id: 'T1046', name: 'Network Service Discovery', tactic: 'Discovery' },
    logic: c => `firewall denies one source on ≥ ${c.portSweep} distinct destination ports within ${c.windowMin * 6} min`,
    benign: ['Internet background noise (very common)', 'A misconfigured internal service'],
    next: ['Check whether the source later reached an allowed service', 'No action is usually needed for blocked internet noise'],
    run(evs, c) {
      const out = [];
      for (const [src, items] of Object.entries(group(evs.filter(e => e.type === 'Firewall deny'), e => e.src))) {
        const cl = slide(items, c.windowMin * 6 * 60000, c.portSweep, e => e.fields?.dport);
        if (cl) out.push({ key: src, title: `Port sweep from ${src}`, evidence: cl,
          summary: `${uniq(cl.map(e => e.fields?.dport)).length} ports probed (${uniq(cl.map(e => e.fields?.dport)).sort((a, b) => a - b).slice(0, 10).join(', ')}) in ${fmtSpan(span(cl))}.`, confidence: 'high' });
      }
      return out;
    }
  },
  {
    id: 'risky-sudo', name: 'High-risk privileged command', severity: 3, entity: 'user',
    attack: { id: 'T1548.003', name: 'Abuse Elevation Control: Sudo', tactic: 'Privilege Escalation' },
    logic: () => 'sudo or process command matches a high-risk pattern (root shell, download, listener, account or log tampering)',
    benign: ['Routine administration by an authorized admin', 'Configuration management (Ansible, Puppet) running as root'],
    next: ['Confirm with the user that they ran the command', 'Correlate with the login that started the session'],
    run(evs) {
      const out = [];
      for (const [user, items] of Object.entries(group(evs.filter(e => (e.category === 'priv' || e.category === 'process') && e.fields?.command && !badJob(e) && !erases(e)), e => e.user || e.host || 'unknown'))) {
        const risky = items.map(e => ({ e, why: RISKY_COMMANDS.find(([re]) => re.test(e.fields.command))?.[1] })).filter(x => x.why && !(x.e.type === 'Scheduled task ran' && EVERYDAY_JOB.test(x.why)))
          .map(x => ({ ...x, why: x.e.category === 'priv' ? x.why : x.why.replace('a root shell', 'a shell') }));
        if (risky.length) out.push({ key: user, title: `High-risk commands by ${user}`, evidence: risky.map(x => x.e),
          summary: risky.slice(0, 4).map(x => `"${x.e.fields.command.slice(0, 60)}" ${x.why}`).join('; ') + (risky.length > 4 ? ` (+${risky.length - 4} more)` : '') + '.',
          confidence: 'medium', severityBoost: risky.some(x => /erases|listener/.test(x.why)) ? 1 : 0 });
      }
      return out;
    }
  },
  {
    id: 'priv-denied', name: 'Privilege escalation denied', severity: 2, entity: 'user',
    attack: { id: 'T1548.003', name: 'Abuse Elevation Control: Sudo', tactic: 'Privilege Escalation' },
    logic: () => 'sudo refused a command (wrong password or not in sudoers)',
    benign: ['A typo in the sudo password', 'A new user who has not been granted sudo yet'],
    next: ['Confirm the attempt with the user', 'Check what account the session logged in as and from where'],
    run(evs) {
      return Object.entries(group(evs.filter(e => e.type === 'Privilege denied'), e => e.user)).map(([user, items]) => ({ key: user, title: `sudo denied for ${user}`, evidence: items, summary: `${items.length} denied sudo attempt(s).`, confidence: 'medium' }));
    }
  },
  {
    id: 'account-change', name: 'Account created or elevated', severity: 3, entity: 'user',
    attack: { id: 'T1136', name: 'Create Account', tactic: 'Persistence' },
    logic: () => 'a new account was created, added to a group, had its password changed, or (in the cloud) got an access key or policy',
    benign: ['Onboarding of a new employee or service', 'Planned administrative change'],
    next: ['Check for a matching change ticket', 'Disable the account if nobody can explain it'],
    run(evs) {
      return Object.entries(group(evs.filter(e => e.category === 'account' && !/^(MFA device registered|Two-step sign-in turned off)$/.test(e.type)), e => e.fields?.target || e.user)).map(([user, items]) => ({ key: user, title: `Account changes for "${user}"`, evidence: items,
        summary: uniq(items.map(e => e.type + (e.fields?.group ? ` (${e.fields.group})` : ''))).join(', ') + '.' + (items.some(e => e.fields?.target && e.user && e.fields.target !== e.user) ? ` Made by ${uniq(items.filter(e => e.fields?.target).map(e => e.user)).join(', ')}.` : ''), confidence: 'medium',
        severityBoost: items.some(e => /sudo|wheel|admin|root|roles\/(?:owner|editor)\b/i.test(e.fields?.group || '')) ? 1 : 0 }));
    }
  },
  {
    id: 'ssh-key-added', name: 'SSH key added', severity: 3, entity: 'user',
    attack: { id: 'T1098.004', name: 'Account Manipulation: SSH Authorized Keys', tactic: 'Persistence' },
    logic: () => 'a command writes to an authorized_keys file, the list of keys that can log in to an account (echo >>, tee, cp, mv, curl -o)',
    benign: ['Someone setting up a new computer or colleague', 'Setup software such as Ansible adding keys'],
    next: ['Ask who ran it and whose key it is', 'Look for later logins to this account with a key'],
    run(evs) {
      return Object.entries(group(evs.filter(addsKey), keyOwner)).map(([owner, items]) => ({ key: owner, title: `SSH key added to ${owner}`, evidence: items,
        summary: `Added by ${uniq(items.map(e => e.user)).join(', ') || 'an unknown account'}: ${quoteCmds(items)}`, confidence: 'medium' }));
    }
  },
  {
    id: 'ssh-key-used', name: 'Login with a newly added SSH key', severity: 4, entity: 'user',
    attack: { id: 'T1078.003', name: 'Valid Accounts: Local Accounts', tactic: 'Persistence' },
    logic: () => 'after an SSH key was added to an account, someone logs in to it with a key from an address that had never logged in to it before',
    benign: ['The new key belongs to someone who was meant to get access'],
    next: ['Ask who added the key and who logged in', 'Compare the keys on the account with the ones you know'],
    run(evs) {
      const out = [], byUser = group(evs.filter(e => e.type === 'Successful login' && e.src && e.time), e => e.user);
      for (const [owner, items] of Object.entries(group(evs.filter(e => e.time && addsKey(e)), keyOwner))) {
        const logins = byUser[owner] ?? [], hits = logins.filter(l => l.fields?.method === 'publickey' && items.some(k => {
          const later = (a, b) => a.time.clock === b.time.clock && a.time.time >= b.time.time, here = e => !e.host || !k.host || e.host === k.host;
          return here(l) && later(l, k) && !logins.some(o => o.src === l.src && here(o) && later(k, o));
        }));
        if (hits.length) out.push({ key: owner, title: `Login to ${owner} with a newly added key`, evidence: hits, srcs: uniq(hits.map(e => e.src)),
          summary: `Logged in from ${uniq(hits.map(e => e.src)).slice(0, 5).join(', ')} after a key was added.`, confidence: 'medium' });
      }
      return out;
    }
  },
  {
    id: 'cron-job', name: 'Suspicious timed job', severity: 3, entity: 'user',
    attack: { id: 'T1053.003', name: 'Scheduled Task/Job: Cron', tactic: 'Persistence' },
    logic: () => 'a cron job runs a script straight from the internet, a disguised script, a hidden file or a file in a temporary folder, or opens a remote shell',
    benign: ['An installer or updater that fetches its own script', 'A quick job someone set up and forgot'],
    next: ['Read the script it runs, without running it', 'Find who added the job and when'],
    run(evs) {
      return Object.entries(group(evs.filter(badJob), e => e.user)).map(([u, runs]) => {
        const before = e => runs.some(r => r.time && e.time && r.time.clock === e.time.clock && r.host === e.host && e.time.time <= r.time.time);
        const jobs = Object.values(group(runs, e => e.fields.command));
        return { key: u, title: `Suspicious timed job run by ${u}`, evidence: [...evs.filter(e => e.type === 'Timed jobs changed' && e.user === u && before(e)), ...runs],
          summary: jobs.slice(0, 3).map(j => `"${j[0].fields.command.slice(0, 120)}" ${badJob(j[0])[1]}. It ran ${j.length === 1 ? 'once' : `${j.length} times`}${jobEvery(j) ? `, ${jobEvery(j)}` : ''}.`).join(' ') + (jobs.length > 3 ? ` (+${jobs.length - 3} more)` : ''),
          confidence: 'high', severityBoost: runs.some(e => badJob(e)[2]) ? 1 : 0 };
      });
    }
  },
  {
    id: 'new-source', name: 'Login from a new source', severity: 2, entity: 'user',
    attack: { id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access' },
    logic: () => 'an account logs in from a source it has not used before on the same timestamp clock, after an earlier login from a different source',
    benign: ['A new laptop, phone, or home network', 'A VPN or cloud egress address that changed', 'The logs only cover a short period, so "new" may just mean "first seen here"'],
    next: ['Ask the account owner whether they recognize the source', 'Compare with longer-term login history if you have it'],
    run(evs) {
      const out = new Map(), groups = new Map();
      const vpnUsers = new Map(evs.filter(e => e.type === 'Successful login' && e.parser === 'openvpn').map(e => [e.n, e.user]));
      for (const e of evs) {
        const clock = clockGroup(e.time);
        if (e.type !== 'Successful login' || !e.user || !e.src || !clock) continue;
        if (e.fields?.vpnLease && vpnUsers.get(e.fields.vpnLease) === e.user) continue; // this exact lease belongs to the same account
        const users = groups.get(clock) || new Map(); groups.set(clock, users);
        const wins = users.get(e.user) || []; users.set(e.user, wins); wins.push(e);
      }
      // Prefer absolute proof when the same account/source has independent
      // evidence on several clocks. Do not rank times across those clocks.
      for (const clock of ['abs', 'dated-local', 'yearless']) for (const wins of groups.get(clock)?.values() || []) {
        wins.sort((a, b) => a.time.time - b.time.time || a.n - b.n);
        const prior = new Map();
        for (let i = 0; i < wins.length;) {
          let end = i + 1;
          while (end < wins.length && wins[end].time.time === wins[i].time.time) end++;
          // Equal recorded times do not establish which login happened first.
          for (let j = i; j < end; j++) {
            const e = wins[j], key = `${e.user}@${e.src}`;
            if (!prior.size || prior.has(e.src) || out.has(key)) continue;
            const shift = ![...prior.keys()].some(k => ipContext(k) === ipContext(e.src));
            out.set(key, { key, srcs: [e.src], focus: [e], title: `"${e.user}" logged in from new source ${e.src}`, evidence: [...prior.values(), e],
              summary: `Earlier logins on the same clock came from ${[...prior.keys()].map(ip => `${ip} (${ipContext(ip)})`).join(', ')}; this one came from a ${ipContext(e.src)} address${shift ? ', a different kind of network' : ''}.`, confidence: shift ? 'medium' : 'low' });
          }
          for (; i < end; i++) if (!prior.has(wins[i].src)) prior.set(wins[i].src, wins[i]);
        }
      }
      return [...out.values()];
    }
  },
  {
    id: 'off-hours', name: 'Privileged activity outside working hours', severity: 1, entity: 'user',
    attack: { id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access' },
    logic: c => `logins and sudo commands before ${c.workStart}:00, after ${c.workEnd}:00, or on weekends (UTC${c.utcOffset >= 0 ? '+' : ''}${c.utcOffset})`,
    benign: ['On-call or maintenance work', 'Scheduled jobs and automation', 'Staff in another time zone (adjust the offset in settings)'],
    next: ['Check the on-call schedule or change calendar', 'Look at what the session did'],
    run(evs, c) {
      // People use their apps at home in the evening, so a home server has no working hours.
      const off = evs.filter(e => e.time && e.user && e.parser !== 'home' && !onDatabase(e) && (e.type === 'Successful login' || e.category === 'priv') && (() => {
        const d = new Date(e.time.time + (e.time.clock === 'abs' ? c.utcOffset * 3600000 : 0)); const h = d.getUTCHours(), wd = d.getUTCDay();
        return h < c.workStart || h >= c.workEnd || (e.time.clock === 'abs' && (wd === 0 || wd === 6));
      })());
      return Object.entries(group(off, e => e.user)).map(([user, items]) => ({ key: user, title: `Off-hours activity by ${user}`, evidence: items,
        summary: `${items.length} login or sudo event(s) outside ${c.workStart}:00–${c.workEnd}:00${items.some(e => e.time.clock === 'local') ? ' (yearless syslog: weekends not checked)' : ''}.`, confidence: 'low' }));
    }
  },
  {
    id: 'on-list', name: 'On your list', severity: 3, entity: 'src', inside: true, needsList: true,
    attack: { id: 'T1071', name: 'Application Layer Protocol', tactic: 'Command and Control' },
    logic: () => 'an address, website or file from the list you added appears in a line, unless a firewall or failed login shows it got nowhere (then it counts for less)',
    benign: ['The list is old, and the address belongs to someone else now', 'The list names one page of a site that is otherwise fine'],
    next: ['Check why it is on the list, and how old the entry is', 'See what the same computer or account did next'],
    run(evs, c) {
      if (!c.badList?.size) return [];
      const seen = new Map();
      for (const e of evs) for (const x of onBadList(`${e.raw} ${decodePowerShell(e.fields?.command) || ''}`, c.badList)) seen.has(x) ? seen.get(x).push(e) : seen.set(x, [e]);
      return [...seen].map(([key, items]) => {
        const came = items.every(e => e.src && onBadList(e.src, c.badList).has(key)), file = c.badList.hashes.has(key);
        const stopped = items.every(e => e.outcome === 'failure' || e.fields?.blocked || e.type === 'Name lookup blocked');
        // Strangers on blocklists knock on every door, so one that never logged in counts for less.
        const mild = stopped || (came && !items.some(e => e.type === 'Successful login'));
        const attack = file ? { id: 'T1204.002', name: 'User Execution: Malicious File', tactic: 'Execution' } : came ? { id: 'T1595', name: 'Active Scanning', tactic: 'Reconnaissance' } : null;
        // No sources: being on a list is a reason to look, not a step of an attack.
        return { key, srcs: [], title: `${key} is on your list`, evidence: items, attack, confidence: 'medium', severityBoost: mild ? -1 : 0,
          summary: `In ${items.length} line(s).${stopped ? ' Every try was blocked or failed.' : ''}` };
      });
    }
  },
  {
    id: 'baseline-login', name: 'Login not seen in baseline', severity: 2, entity: 'user', needsBaseline: true, baselineKey: 'logins',
    attack: { id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access' },
    logic: () => 'a successful login whose account-and-source pair never appears in the baseline logs',
    benign: ['The baseline period was too short to include this normal login', 'A new employee or a changed office network'],
    next: ['Confirm the login with the account owner', 'Extend the baseline if this turns out to be normal'],
    run(evs, c) {
      if (!c.baseline?.logins?.size) return [];
      return Object.entries(group(evs.filter(e => e.type === 'Successful login' && e.user && e.src && !c.baseline.logins.has(`${e.user}|${e.src}`)), e => e.user)).map(([user, items]) => ({
        key: user, title: `${user} logged in from ${uniq(items.map(e => e.src)).join(', ')}, not seen in baseline`, evidence: items, srcs: uniq(items.map(e => e.src)),
        summary: c.baseline.users.has(user) ? `In the baseline, ${user} only logged in from ${[...c.baseline.logins].filter(k => k.startsWith(user + '|')).map(k => k.split('|')[1]).join(', ') || 'nowhere'}.` : `${user} does not appear in the baseline at all.`,
        confidence: c.baseline.users.has(user) ? 'medium' : 'high' }));
    }
  },
  {
    id: 'baseline-command', name: 'Privileged command not seen in baseline', severity: 2, entity: 'user', needsBaseline: true, baselineKey: 'cmds',
    attack: { id: 'T1059.004', name: 'Command and Scripting Interpreter: Unix Shell', tactic: 'Execution' },
    logic: () => 'an account runs a privileged program it never ran in the baseline logs',
    benign: ['One-off maintenance', 'A baseline that did not cover this kind of work'],
    next: ['Ask the account owner what the command was for', 'Check what the program changed'],
    run(evs, c) {
      if (!c.baseline?.cmds?.size) return [];
      const exe = e => (e.fields.command || '').trim().split(/\s+/)[0];
      return Object.entries(group(evs.filter(e => e.category === 'priv' && e.fields?.command && !c.baseline.cmds.has(`${e.user}|${exe(e)}`)), e => e.user)).map(([user, items]) => ({
        key: user, title: `New privileged programs for ${user}`, evidence: items,
        summary: `${uniq(items.map(exe)).length} program(s) never run in the baseline: ${uniq(items.map(exe)).slice(0, 6).join(', ')}.`, confidence: 'medium' }));
    }
  },
  {
    id: 'baseline-egress', name: 'Outbound destination not seen in baseline', severity: 2, entity: 'src', needsBaseline: true, baselineKey: 'egress',
    attack: { id: 'T1071', name: 'Application Layer Protocol', tactic: 'Command and Control' },
    logic: () => 'an allowed outbound connection to a destination and port never contacted in the baseline logs',
    benign: ['A new SaaS service or software update server'],
    next: ['Identify the process that made the connection', 'Look up who owns the destination'],
    run(evs, c) {
      if (!c.baseline?.egress?.size) return [];
      return Object.entries(group(evs.filter(e => goesOut(e) && e.fields?.dst && !c.baseline.egress.has(`${e.fields.dst}:${e.fields.dport}`)), e => e.src)).map(([src, items]) => ({
        key: src, title: `${src} reached new destinations`, evidence: items, srcs: [src],
        summary: `${uniq(items.map(e => `${e.fields.dst}:${e.fields.dport}`)).join(', ')} never appear in the baseline.`, confidence: 'medium' }));
    }
  },
  {
    id: 'cloud-logging-off', name: 'Cloud logging disabled', severity: 4, entity: 'user',
    attack: { id: 'T1562.008', name: 'Impair Defenses: Disable or Modify Cloud Logs', tactic: 'Defense Evasion' },
    logic: () => 'CloudTrail, flow logs, GuardDuty, Config, or Security Hub was stopped, deleted, or reconfigured. In Google Cloud, a log sink or bucket was removed, or logs were excluded',
    benign: ['A planned change to logging, done by the team that owns it'],
    next: ['Turn logging back on first', 'Treat everything this principal did before and after as suspect: logs from the gap are gone'],
    run(evs) { return Object.entries(group(evs.filter(e => e.type === 'Cloud logging disabled'), e => e.user)).map(([u, items]) => ({ key: u, title: `${u} disabled cloud logging`, evidence: items, srcs: uniq(items.map(e => e.src)),
      summary: `${uniq(items.map(e => e.fields.action)).join(', ')}${items[0].fields.target ? ` on ${uniq(items.map(e => e.fields.target)).join(', ')}` : ''}.`, confidence: 'high' })); }
  },
  {
    id: 'storage-public', name: 'Broad cloud access grant', severity: 3, entity: 'user',
    attack: { id: 'T1537', name: 'Transfer Data to Cloud Account (possible)', tactic: 'Exfiltration' },
    logic: () => 'a recorded broad cloud policy, ACL or snapshot-sharing grant; a grant is not proof of current/effective access',
    benign: ['Files meant for everyone, such as website images', 'A mistake while sharing files with one person'],
    next: ['Verify current resource permissions and ask whether sharing was intended before changing anything', 'Review successful object reads for the exact resource; these logs may omit reads'],
    run(evs) {
      return Object.entries(group(evs.filter(isStorageGrant),e=>e.user)).map(([user,items])=>{
        const all=openedFiles(evs,items), reads=storageReads(all), readers=uniq(reads.map(e=>e.src).filter(isAddress));
        const describe=o=>`${storageLabel(o)}: ${o.anonymous?'public grant recorded':o.authenticated?'broad signed-in grant recorded':'broad grant recorded'}.${o.block?` Full public-access block recorded ${fmtSpan(o.block.time.time-o.lastGrant)} after the latest grant.${o.blockChanged?' Later changes or reads were also recorded.':''}`:o.removals.length?' Grant removal recorded; full privacy is not established.':' No later full block linked to this grant sequence.'}`;
        const descriptions=all.slice(0,3).map(describe).join(' '), more=all.length>3?` Plus ${all.length-3} other recorded resource scopes.`:'', uncertain=all.reduce((n,o)=>n+o.otherReads.length,0);
        return {key:user,title:`${user} recorded broad access on ${all.length===1?storageLabel(all[0]):all.length+' cloud resource scopes'}`,
          evidence:[...items,...all.flatMap(o=>[...o.before,...o.proof,...o.reads,...o.otherReads])],srcs:uniq(items.map(e=>e.src)),focus:items,
          summary:`${descriptions}${more} ${reads.length?`${reads.length} successful anonymous object-read record(s)${readers.length?` from ${readers.join(', ')}`:''} after matching grants.${uncertain?` ${uncertain} around or after a later policy change.`:''}`:'No matching successful anonymous object reads were recorded.'} Current access is not established.`,
          confidence:'high',severityBoost:reads.length?1:0};
      });
    }
  },
  {
    id: 'repo-public', name: 'Private code made public', severity: 3, entity: 'user',
    attack: { id: 'T1567.001', name: 'Exfiltration to Code Repository', tactic: 'Exfiltration' },
    logic: () => 'a GitHub repository was changed from private to public',
    benign: ['A project the team meant to share', 'The wrong setting, picked by mistake'],
    next: ['Ask if it was meant to be public. If not, make it private again', 'Replace every password and key in it, including in old versions'],
    run(evs) {
      return Object.entries(group(evs.filter(e => e.type === 'Repository made public'), e => e.user || 'unknown')).map(([user, items]) => {
        const all = items.map(e => ({ name: e.fields.target || 'A repository', from: e, closed: evs.find(x => x.type === 'Repository made private' && x.fields.target === e.fields.target && x.time && e.time && x.time.clock === e.time.clock && x.time.time >= e.time.time) }));
        const names = uniq(all.map(r => r.name));
        return { key: user, title: `${user} made ${names.length > 1 ? `${names.length} repositories` : names[0]} public`, evidence: [...items, ...all.map(r => r.closed).filter(Boolean)], srcs: uniq(items.map(e => e.src)), focus: items,
          summary: `${all.map(r => `${r.name} ${r.closed ? `was public for ${fmtSpan(r.closed.time.time - r.from.time.time)}` : 'was not made private again in these logs'}`).join('; ')}. Copies made by strangers aren't recorded.`, confidence: 'high' };
      });
    }
  },
  {
    id: 'repo-copied', name: 'Many private repositories copied', severity: 3, entity: 'user',
    attack: { id: 'T1213.003', name: 'Data from Information Repositories: Code Repositories', tactic: 'Collection' },
    logic: c => `one GitHub account copies ≥ 5 different private repositories within ${c.windowMin * 3} min. Robot accounts and public repositories are left out`,
    benign: ['Someone setting up a new computer', 'A backup or build job that uses a person\'s account'],
    next: ['Ask the owner if it was them', 'If not, revoke their tokens and SSH keys, then replace every password and key kept in that code'],
    run(evs, c) {
      return Object.entries(group(evs.filter(e => e.type === 'Repository copied' && !e.fields.open && !e.fields.robot && e.fields.target), e => e.user || 'unknown')).flatMap(([user, items]) => {
        const hit = slide(items, c.windowMin * 3 * 60000, 5, e => e.fields.target); if (!hit) return [];
        const names = uniq(hit.map(e => e.fields.target)), access = uniq(hit.map(e => e.fields.access));
        return [{ key: user, title: `${user} copied ${names.length} private repositories`, evidence: hit, srcs: uniq(hit.map(e => e.src)), summary: `${names.join(', ')}.${access.length ? ` Signed in with: ${access.join(', ')}.` : ''}`, confidence: 'medium' }];
      });
    }
  },
  {
    id: 'repo-guard-off', name: 'GitHub protection removed', severity: 2, entity: 'user',
    attack: { id: 'T1562.001', name: 'Impair Defenses: Disable or Modify Tools', tactic: 'Defense Evasion' },
    logic: () => 'branch protection, the two-factor sign-in requirement or secret scanning was turned off on GitHub',
    benign: ['An owner tidying old branches', 'Moving from branch protection to rulesets'],
    next: ['Turn it back on', 'Read every change made to that code since then'],
    run(evs) {
      return Object.entries(group(evs.filter(e => e.type === 'GitHub protection removed'), e => e.user || 'unknown')).map(([user, items]) => ({ key: user, title: `${user} removed a protection on GitHub`, evidence: items, srcs: uniq(items.map(e => e.src)),
        summary: `Turned off ${uniq(items.map(e => `${e.fields.guard}${e.fields.target ? ` on ${e.fields.target}` : ''}`)).join(', ')}.`, confidence: 'medium' }));
    }
  },
  {
    id: 'repo-key', name: 'Key added to a repository', severity: 2, entity: 'user',
    attack: { id: 'T1098.004', name: 'Account Manipulation: SSH Authorized Keys', tactic: 'Persistence' },
    logic: () => 'a deploy key was added to a GitHub repository. It opens that repository without an account',
    benign: ['Setting up a server or build job that needs the code'],
    next: ['Ask what the key is for', 'Delete it if nobody can say'],
    run(evs) {
      return Object.entries(group(evs.filter(e => e.type === 'Repository key added'), e => e.user || 'unknown')).map(([user, items]) => ({ key: user, title: `${user} added a key to ${uniq(items.map(e => e.fields.target)).join(', ')}`, evidence: items, srcs: uniq(items.map(e => e.src)),
        summary: `${items.map(e => `${e.fields.key ? `"${e.fields.key}"` : 'The key'} can ${e.fields.readOnly ? 'read' : 'read and change'} the code`).join('; ')}. It keeps working after a password change.`, confidence: 'medium' }));
    }
  },
  {
    id: 'cloud-firewall', name: 'Cloud firewall opened to everyone', severity: 2, entity: 'user',
    attack: { id: 'T1562.007', name: 'Impair Defenses: Disable or Modify Cloud Firewall', tactic: 'Defense Evasion' },
    logic: () => 'an AWS security group or Google Cloud firewall rule was set to accept any address on a port other than 80 or 443, the normal website ports',
    benign: ['A service meant for the public on its own port', 'A quick test that was never closed'],
    next: ['Limit the port to the addresses that need it', 'Look for logins to servers behind it since then'],
    run(evs) {
      return Object.entries(group(evs.filter(e => openedPorts(e).length), e => e.user)).map(([user, items]) => {
        const ports = uniq(items.flatMap(openedPorts));
        return { key: user, title: `${user} opened ${portWords(ports)} to everyone`, evidence: items, srcs: uniq(items.map(e => e.src)),
          summary: `Any address can now reach ${portWords(ports)} on ${uniq(items.map(e => e.fields.target)).join(', ') || 'a server'}.`, confidence: 'high', severityBoost: ports.some(riskyPort) ? 1 : 0 };
      });
    }
  },
  {
    id: 'cloud-enum', name: 'API permission probing', severity: 3, entity: 'user',
    attack: { id: 'T1580', name: 'Cloud Infrastructure Discovery', tactic: 'Discovery' },
    logic: c => `one principal gets access denied on ≥ ${c.failThreshold + 1} different cloud or Kubernetes API calls within ${c.windowMin * 3} min`,
    benign: ['A misconfigured tool or a new role still being set up'],
    next: ['Find where this key or role came from and whether it should be used from this address', 'Review which calls succeeded around the denials'],
    run(evs, c) {
      const out = [];
      for (const [u, items] of Object.entries(group(evs.filter(e => e.type === 'Cloud API denied' || e.type === 'Kubernetes API denied'), e => e.user))) {
        const cl = slide(items, c.windowMin * 3 * 60000, c.failThreshold + 1, e => e.fields.action);
        if (cl) out.push({ key: u, title: `${u.replace(/^system:serviceaccount:/, 'sa:')} probed API permissions`, evidence: cl, srcs: uniq(cl.map(e => e.src)),
          summary: `${uniq(cl.map(e => e.fields.action)).length} different calls denied in ${fmtSpan(span(cl))}: ${uniq(cl.map(e => e.fields.action)).slice(0, 6).join(', ')}.`, confidence: 'medium' });
      }
      return out;
    }
  },
  {
    id: 'root-login', name: 'Root account console login', severity: 3, entity: 'user',
    attack: { id: 'T1078.004', name: 'Valid Accounts: Cloud Accounts', tactic: 'Initial Access' },
    logic: () => 'the AWS root user signed in to the console',
    benign: ['A rare billing or account-level task that needs root'],
    next: ['Confirm with the account owner', 'Check that root has MFA and no access keys'],
    run(evs) { return Object.entries(group(evs.filter(e => e.type === 'Successful login' && e.user === 'root' && e.fields?.service === 'signin'), e => e.src)).map(([src, items]) => ({ key: src, title: `Root console login from ${src}`, evidence: items, srcs: [src],
      summary: `${items.length} login(s); MFA: ${uniq(items.map(e => e.fields.mfa || 'unknown')).join(', ')}.`, confidence: 'medium', severityBoost: items.some(e => e.fields.mfa !== 'Yes') ? 1 : 0 })); }
  },
  {
    id: 'k8s-exec', name: 'Command run inside a container', severity: 2, entity: 'user',
    attack: { id: 'T1609', name: 'Container Administration Command', tactic: 'Execution' },
    logic: () => 'someone used kubectl exec or attach to run a command in a running pod',
    benign: ['An engineer debugging a pod', 'Runbooks that use exec for maintenance'],
    next: ['Check what the command read or changed', 'Ask whether this principal normally execs into production pods'],
    run(evs) { return Object.entries(group(evs.filter(e => e.type === 'Container exec'), e => e.user)).map(([u, items]) => ({ key: u, title: `${u.replace(/^system:serviceaccount:/, 'sa:')} ran commands in pods`, evidence: items, srcs: uniq(items.map(e => e.src)),
      summary: items.slice(0, 4).map(e => `"${e.fields.command}" in ${e.fields.pod}`).join('; ') + '.', confidence: 'medium',
      severityBoost: items.some(e => /serviceaccount\/token|\/etc\/shadow|\bsh\b|\bbash\b|curl|wget|nc\b/.test(e.fields.command)) ? 1 : 0 })); }
  },
  {
    id: 'k8s-priv-pod', name: 'Privileged pod created', severity: 3, entity: 'user',
    attack: { id: 'T1611', name: 'Escape to Host', tactic: 'Privilege Escalation' },
    logic: () => 'a pod was created with a privileged container, hostPID, hostNetwork, or a hostPath volume',
    benign: ['Node agents and CNI plugins (usually DaemonSets owned by the platform team)'],
    next: ['Check the image and who owns it', 'Delete the pod if unexpected and rotate credentials on that node'],
    run(evs) { return Object.entries(group(evs.filter(e => e.type === 'Privileged pod created'), e => e.user)).map(([u, items]) => ({ key: u, title: `${u.replace(/^system:serviceaccount:/, 'sa:')} created a privileged pod`, evidence: items, srcs: uniq(items.map(e => e.src)),
      summary: items.map(e => `${e.fields.path}: ${e.fields.risky.join(', ')} (image ${e.fields.image})`).join('; ') + '.', confidence: 'high',
      severityBoost: items.some(e => e.fields.risky.some(r => /hostPath \/(,|$)|hostPID/.test(r))) ? 1 : 0 })); }
  },
  {
    id: 'cryptominer', name: 'Cryptocurrency miner', severity: 4, entity: 'user',
    attack: { id: 'T1496', name: 'Resource Hijacking', tactic: 'Impact' },
    logic: () => 'a process command line names a miner (xmrig, minerd, cpuminer), a stratum pool URL, or miner-only flags such as --donate-level',
    benign: ['An approved mining or benchmarking workload (rare on servers)'],
    next: ['Kill the process and remove the binary and its persistence (cron, systemd)', 'Find how it got in: the miner is usually the second stage, not the first'],
    run(evs) {
      const re = /\b(xmrig|minerd|cpuminer|ccminer|nbminer)\b|stratum\+(tcp|ssl):\/\/|--donate-level|--coin[= ]|\bcryptonight\b|\brandomx\b/i;
      return Object.entries(group(evs.filter(e => re.test(e.fields?.command || '') && !/^\s*(\S*\/)?(pkill|kill|killall)\b/.test(e.fields.command)), e => e.user || e.host || 'unknown')).map(([u, items]) => ({ key: u, title: `Cryptominer run by ${u}`, evidence: items,
        summary: items.slice(0, 3).map(e => `"${e.fields.command.slice(0, 120)}"`).join('; ') + `${items[0].fields.command.match(/stratum\+\w+:\/\/([^\s/]+)/) ? `. Pool: ${items[0].fields.command.match(/stratum\+\w+:\/\/([^\s/]+)/)[1]}` : ''}.`, confidence: 'high' }));
    }
  },
  {
    id: 'audit-disabled', name: 'Linux audit rules removed', severity: 4, entity: 'user',
    attack: { id: 'T1562.012', name: 'Impair Defenses: Disable or Modify Linux Audit System', tactic: 'Defense Evasion' },
    logic: () => 'auditd rules were deleted or the audit daemon stopped (CONFIG_CHANGE remove_rule, DAEMON_END, or auditctl -D / -e 0)',
    benign: ['A planned change to audit rules by the team that owns them'],
    next: ['Restore the audit rules', 'Treat activity after this point as unrecorded: check other sources (network, cloud, EDR)'],
    run(evs) {
      const cmds = evs.filter(e => AUDIT_OFF.test(e.fields?.command || ''));
      // An audit CONFIG_CHANGE often carries no user; attribute it to the command that caused it on the same host, if one ran within 10 s.
      const hits = [...cmds, ...evs.filter(e => e.type === 'Audit rules removed').map(e => e.user ? e : { ...e, user: cmds.find(c => c.host === e.host && c.time && e.time && Math.abs(c.time.time - e.time.time) <= 10000)?.user })];
      return Object.entries(group(hits, e => e.user || e.host || 'unknown')).map(([u, items]) => ({ key: u, title: `Audit system tampered with by ${u}`, evidence: items,
        summary: `${uniq(items.map(e => e.fields?.op || e.fields?.command)).join(', ')}.`, confidence: 'high' }));
    }
  },
  {
    id: 'lateral', name: 'Account hopping between hosts', severity: 3, entity: 'user',
    attack: { id: 'T1021', name: 'Remote Services', tactic: 'Lateral Movement' },
    logic: c => `one account logs in successfully to ≥ ${c.lateralHosts} different hosts from internal addresses within ${c.windowMin * 12} min (console logins are ignored)`,
    benign: ['An administrator or jump host doing routine maintenance', 'Configuration-management or backup tools that log in everywhere (check whether this is their usual schedule)'],
    next: ['Check whether this account normally reaches these hosts (paste a baseline)', 'Look at what ran on each host after the login', 'If the account was compromised elsewhere, reset it and check every host it reached'],
    run(evs, c) {
      const out = [];
      const ok = evs.filter(e => e.category === 'auth' && e.outcome === 'success' && e.host && e.user && (!e.src || isPrivate(e.src)) && !['2', '5', '7', '11'].includes(String(e.fields?.logonType ?? '')));
      for (const [u, items] of Object.entries(group(ok, e => e.user.toLowerCase()))) {
        const cl = slide(items, c.windowMin * 12 * 60000, c.lateralHosts, e => e.host.toLowerCase());
        if (!cl) continue;
        const hosts = uniq(cl.map(e => e.host)), srcs = uniq(cl.map(e => e.src));
        out.push({ key: cl[0].user, title: `${cl[0].user} logged in to ${hosts.length} hosts`, evidence: cl, srcs: srcs.length ? srcs : undefined, hosts,
          summary: `${hosts.join(' → ')} in ${fmtSpan(span(cl))}${srcs.length ? `, from ${srcs.join(', ')}` : ''}.`, confidence: srcs.length === 1 ? 'high' : 'medium' });
      }
      return out;
    }
  },
  {
    id: 'exfil-web', name: 'Large data transfer to one client', severity: 3, entity: 'src',
    attack: { id: 'T1041', name: 'Exfiltration Over C2 Channel', tactic: 'Exfiltration' },
    logic: c => `the web server sends ≥ ${c.exfilMB} MB in successful responses to one client within ${c.windowMin * 12} min on the same clock`,
    benign: ['A legitimate large download (installer, backup, media)', 'A crawler or sync client'],
    next: ['Check which paths made up most of the bytes', 'If they are exports or data files, check whether this client should have them'],
    run(evs, c) {
      const out = [], limit = c.exfilMB * 1e6, ms = c.windowMin * 12 * 60000;
      const web = evs.filter(e => e.src && e.time && e.fields?.method && e.fields.bytes > 0 && e.fields.status >= 200 && e.fields.status < 300);
      for (const [src, items] of Object.entries(group(web, e => e.src))) {
        // There is no shared timeline between these clocks. Scan each one
        // independently so an intervening other-clock line cannot split a
        // real transfer or fill its byte total with unrelated evidence.
        let best = null, bestSum = 0;
        for (const same of Object.values(group(items, e => clockGroup(e.time)))) {
          same.sort((a, b) => a.time.time - b.time.time);
          let sum = 0, j = 0;
          for (let i = 0; i < same.length; i++) {
            sum += same[i].fields.bytes;
            while (same[i].time.time - same[j].time.time > ms) sum -= same[j++].fields.bytes;
            if (sum > bestSum) { bestSum = sum; best = [same, j, i]; }
          }
        }
        if (!best || bestSum < limit) continue;
        const cl = best[0].slice(best[1], best[2] + 1);
        const byPath = {}; for (const e of cl) { const p = String(e.fields.path || '').split('?')[0]; byPath[p] = (byPath[p] || 0) + e.fields.bytes; }
        const top = Object.entries(byPath).sort((a, b) => b[1] - a[1]).slice(0, 3).map(([p, b]) => `${p} (${(b / 1e6).toFixed(0)} MB)`);
        out.push({ key: src, title: `${(bestSum / 1e6).toFixed(0)} MB sent to ${src}`, evidence: cl,
          summary: `${cl.length} responses totalling ${(bestSum / 1e6).toFixed(1)} MB in ${fmtSpan(span(cl))}. Most bytes: ${top.join(', ')}.`, confidence: 'medium' });
      }
      return out;
    }
  },
  {
    id: 'data-out', name: 'Large data transfer to an outside address', severity: 3, entity: 'src', inside: true,
    attack: { id: 'T1048', name: 'Exfiltration Over Alternative Protocol', tactic: 'Exfiltration' },
    logic: c => `VPC Flow Logs show ≥ ${c.exfilMB} MB to one outside address within ${c.windowMin * 12} min, in one recorded account and interface or one large record, excluding duplicate records and website answers`,
    benign: ['A backup or upload to a cloud service', 'A software release being published'],
    next: ['Find out who owns the outside address', 'Find the program on the computer that sent it'],
    run(evs, c) {
      const limit = c.exfilMB * 1e6, ms = c.windowMin * 12 * 60000, seen = new Set(), found = {};
      const sent = evs.filter(e => {
        if (!sentOut(e) || !e.time) return false;
        const id = e.flowIdentity || e.raw;
        if (seen.has(id)) return false;
        seen.add(id); return true;
      }).sort((a, b) => a.time.time - b.time.time);
      // Without a complete recorded scope and identity, one record may show substantial volume,
      // but several cannot safely be added together.
      for (const items of Object.values(group(sent, e => JSON.stringify([e.flowScope || ['line', e.n], e.src, e.fields.dst, e.fields.sport ?? '', e.fields.sport ? '' : e.fields.dport, e.fields.proto])))) {
        let best = null, most = 0, sum = 0, j = 0;
        items.forEach((e, i) => {
          sum += e.fields.bytes;
          while (e.time.time - items[j].time.time > ms) sum -= items[j++].fields.bytes;
          if (sum > most) { most = sum; best = [j, i + 1]; }
        });
        if (most >= limit) (found[items[0].src] ??= []).push({ to: items[0].fields.dst, iface: items[0].fields.interface, mb: Math.round(most / 1e6), lines: items.slice(...best) });
      }
      return Object.entries(found).map(([key, all]) => {
        all.sort((a, b) => b.mb - a.mb);
        return { key, srcs: [key], title: `${all[0].mb} MB sent from ${key} to ${all[0].to}${all.length > 1 ? ` (+${all.length - 1} separate group(s))` : ''}`, evidence: all.flatMap(x => x.lines), confidence: 'medium',
          summary: `${all.slice(0, 3).map(x => `${x.mb} MB to ${x.to} in ${x.lines.length} record(s)${x.iface ? ` on ${x.iface}` : ''}`).join('; ')}.` };
      });
    }
  },
  {
    id: 'exfil-tool', name: 'Data uploaded with a transfer tool', severity: 3, entity: 'user',
    attack: { id: 'T1048', name: 'Exfiltration Over Alternative Protocol', tactic: 'Exfiltration' },
    logic: () => 'a command uploads files to a remote host or cloud storage: scp or rsync to host:path, rclone copy/sync/move, curl -T / --upload-file / -F @file, aws s3 cp to s3://, gsutil cp to gs://, azcopy',
    benign: ['A backup or deployment job pushing files to a known server or bucket'],
    next: ['Identify the destination and whether your organisation owns it', 'Find out what the uploaded file contained (look for the command that created it)'],
    run(evs) {
      const hits = evs.filter(e => UPLOAD.test(e.fields?.command || ''));
      return Object.entries(group(hits, e => e.user || e.host || 'unknown')).map(([u, items]) => {
        const dest = uniq(items.map(e => e.fields.command.match(/(?:https?|s3|gs|ftp):\/\/[^\s/'"]+|\b[\w-]+:(?!\/)\S*\s*$|(?:\S+@)?[\w.-]+\.[a-z]{2,}:\S*/i)?.[0]?.trim()));
        return { key: u, title: `Upload by ${u}${dest.length ? ` to ${dest[0]}` : ''}`, evidence: items,
          summary: items.slice(0, 3).map(e => `"${e.fields.command.slice(0, 120)}"`).join('; ') + '.', confidence: 'high' };
      });
    }
  },
  {
    id: 'archive-staging', name: 'Data packed into an archive', severity: 2, entity: 'user',
    attack: { id: 'T1560.001', name: 'Archive Collected Data: Archive via Utility', tactic: 'Collection' },
    logic: () => 'tar, zip, 7z or rar creates an archive in a temporary or hidden location, or packs home, web, database or /etc directories',
    benign: ['A scheduled backup (check its usual time and destination)'],
    next: ['Check whether the archive was sent anywhere afterwards', 'List what the archived paths contain'],
    run(evs) {
      const make = /\btar\s+-?\w*c|\bzip\s+-?\w*\s*\S+\.zip|\b7za?\s+a\b|\brar\s+a\b/;
      const where = /\s\/(?:tmp|dev\/shm|var\/tmp)\/|\/\.[\w-]+\.(?:tgz|tar|gz|zip|7z|rar)\b|\s\/(?:home|srv|root|etc|var\/www|var\/lib\/mysql)\b|\.sql\b/;
      const hits = evs.filter(e => make.test(e.fields?.command || '') && where.test(e.fields.command));
      return Object.entries(group(hits, e => e.user || e.host || 'unknown')).map(([u, items]) => ({ key: u, title: `Archive created by ${u}`, evidence: items,
        summary: items.slice(0, 3).map(e => `"${e.fields.command.slice(0, 120)}"`).join('; ') + '.', confidence: 'medium' }));
    }
  },
  {
    id: 'log-cleared', name: 'Audit log cleared', severity: 4, entity: 'user',
    attack: { id: 'T1070.001', name: 'Indicator Removal: Clear Windows Event Logs', tactic: 'Defense Evasion' },
    logic: () => 'Windows event 1102 (security log cleared)',
    benign: ['Rare, documented maintenance'], next: ['Recover logs from a central collector', 'Treat the host as suspicious'],
    run(evs) { return Object.entries(group(evs.filter(e => e.type === 'Audit log cleared'), e => e.user || e.host || 'unknown')).map(([k, items]) => ({ key: k, title: `Security log cleared (${k})`, evidence: items, summary: `${items.length} log-clear event(s).`, confidence: 'high' })); }
  },
  {
    id: 'palo-account-saved', name: 'Firewall account edit saved', severity: 2, entity: 'user',
    attack: { id: 'T1136', name: 'Create Account', tactic: 'Persistence' },
    logic: () => 'PAN-OS recorded a successful account edit in its candidate settings, not proof the edit was committed',
    benign: ['A planned account or permissions change', 'An edit that was never committed'],
    next: ['Compare candidate and running accounts', 'Check the commit history and approved changes'],
    run(evs) {
      return Object.entries(group(evs.filter(e => e.type === 'Firewall account change saved'), e => e.fields.target)).map(([key, items]) => ({
        key, title: `Saved firewall account edit: ${key}`, evidence: items,
        summary: `${items.length} saved account edit(s). Active permissions are not confirmed.`, confidence: 'medium'
      }));
    }
  },
  {
    id: 'palo-logging-saved', name: 'Firewall logging edit saved', severity: 2, entity: 'user',
    attack: { id: 'T1562', name: 'Impair Defenses', tactic: 'Defense Evasion' },
    logic: () => 'PAN-OS recorded a successful deletion in candidate logging settings, not proof that live logs stopped',
    benign: ['Moving to a new log server', 'An edit that was never committed'],
    next: ['Compare candidate and running logging settings', 'Check the commit history and whether logs still arrive'],
    run(evs) {
      return Object.entries(group(evs.filter(paloQuiet), e => e.user || e.host || 'unknown')).map(([key, items]) => ({
        key, title: `Saved logging deletion by ${key}`, evidence: items,
        summary: `${items.length} saved logging edit(s). Live logging is not confirmed.`, confidence: 'medium'
      }));
    }
  },
  {
    id: 'router-guard-off', name: 'Router or firewall protection removed', severity: 3, entity: 'user',
    attack: { id: 'T1562', name: 'Impair Defenses', tactic: 'Defense Evasion' },
    logic: () => 'a Cisco device or FortiGate firewall was told to stop sending or keeping logs, or an access list or sign-in protection was removed',
    benign: ['Moving to a new log server', 'Replacing an access list with a newer one'],
    next: ['Compare the settings with your last saved copy', 'Check the log server for gaps after this time'],
    run(evs) {
      const cmds = evs.filter(routerWeakened), who = e => cmds.find(c => c.host === e.host)?.user;
      const hits = [...cmds, ...evs.filter(e => e.type === 'Router logging stopped').map(e => ({ ...e, user: who(e) }))];
      return Object.entries(group(hits, e => e.user || e.host || 'unknown')).map(([u, items]) => ({ key: u, title: `${items.every(byFirewall) ? 'Firewall' : 'Router'} protection removed by ${u}`, evidence: items,
        summary: cmds.length ? quoteCmds(items.filter(routerWeakened)) || 'Logging stopped.' : 'It stopped sending logs to the log server.', confidence: 'medium' }));
    }
  },
  {
    id: 'remote-opened', name: 'Remote access opened to everyone', severity: 3, entity: 'user',
    attack: { id: 'T1562.004', name: 'Impair Defenses: Disable or Modify System Firewall', tactic: 'Defense Evasion' },
    logic: () => 'an access list on a Cisco router or firewall was told to let any address reach a remote control or file sharing port: 22, 23, 445, 3389, 5900, 5985 or 5986',
    benign: ['The list guards traffic from inside your own network', 'A jump server that is meant to be reached from anywhere'],
    next: ['Limit it to the addresses that need it', 'Look for logins to that computer since then'],
    run(evs) {
      return Object.entries(group(evs.filter(letsAnyoneIn), e => e.user || e.host || 'unknown')).map(([u, items]) => ({ key: u, title: `${u} opened ${portWords(uniq(items.map(e => letsAnyoneIn(e).port)))} to everyone`, evidence: items,
        summary: `Any address can now reach ${uniq(items.map(e => { const o = letsAnyoneIn(e); return `port ${o.port} on ${o.to}`; })).slice(0, 5).join(', ')}.`, confidence: 'medium' }));
    }
  },
  {
    id: 'traces-erased', name: 'Linux logs erased', severity: 3, entity: 'user',
    attack: { id: 'T1070.002', name: 'Indicator Removal: Clear Linux or Mac System Logs', tactic: 'Defense Evasion' },
    logic: () => 'a command deletes, empties or edits the main system logs or the list of typed commands (rm, truncate, sed -i, >, journalctl --vacuum), or stops the log service',
    benign: ['Clearing a test computer before making a copy of it', 'An administrator fixing a full disk'],
    next: ['Look for another copy of these logs: a log server, a backup, or the cloud', 'Treat this computer\'s own logs as incomplete'],
    run(evs) {
      return Object.entries(group(evs.filter(erases), e => e.user || e.host || 'unknown')).map(([u, items]) => {
        const wiped = items.some(e => erases(e).wiped.length);
        return { key: u, title: `Logs ${wiped ? 'erased' : 'stopped'} by ${u}`, evidence: items, summary: quoteCmds(items), confidence: 'high', severityBoost: wiped ? 1 : 0 };
      });
    }
  },
  {
    id: 'guard-off', name: 'Linux protection switched off', severity: 3, entity: 'user',
    attack: { id: 'T1562.001', name: 'Impair Defenses: Disable or Modify Tools', tactic: 'Defense Evasion' },
    logic: () => 'systemd says a firewall, log, audit, antivirus or login-guarding service stopped, and no restart is recorded within 5 minutes. A recorded shutdown does not count',
    benign: ['Moving to a different tool', 'An administrator testing a connection', 'The logs end before the service restarted'],
    next: ['Check whether the service is still stopped; restore approved protection if needed', 'Check what else happened on this computer'],
    run(evs) {
      // A direct stop request is related evidence, not proof of who ultimately caused systemd to stop.
      const cmds = evs.filter(e => e.time && e.host && clockGroup(e.time)).map(e => ({ e, units: stoppedUnits(e) })).filter(c => c.units.length), hits = [];
      for (const [e, g] of guardsOff(evs)) {
        const candidates = cmds.filter(c => c.e.host === e.host && clockGroup(c.e.time) === clockGroup(e.time) && e.time.time >= c.e.time.time && e.time.time - c.e.time.time <= 60000 && c.units.includes(g.unit)).map(c => c.e);
        const sameActor = candidates.length && candidates[0].user && candidates.every(c => c.user === candidates[0].user);
        const related = sameActor ? candidates : [];
        if (related.length && related.every(c => erases(c) || AUDIT_OFF.test(c.fields.command))) continue; // those exact requests have findings of their own
        hits.push({ ...e, user: sameActor ? candidates[0].user : undefined });
        for (const c of related) if (!hits.includes(c)) hits.push(c);
      }
      return Object.entries(group(hits, e => e.user || e.host || 'unknown')).map(([u, items]) => {
        const off = items.map(guardOf).filter(Boolean), actor = items.some(e => e.user);
        return { key: u, title: `${uniq(off.map(g => g.name)).join(' and ').replace(/^the /, '').replace(/^./, c => c.toUpperCase())} stopped ${actor ? 'after a command by' : 'on'} ${u}`, evidence: items,
          summary: `${uniq(off.map(g => g.unit)).join(', ')} stopped; no restart appears in the next 5 minutes of these logs.${actor ? ' The nearby request does not prove who caused the stop.' : ' The stop does not name an account.'}`, confidence: 'medium' };
      });
    }
  },
  {
    id: 'recovery-off', name: 'Backups or recovery deleted', severity: 4, entity: 'user',
    attack: { id: 'T1490', name: 'Inhibit System Recovery', tactic: 'Impact' },
    logic: () => 'a command deletes Windows restore copies or backups (vssadmin, wmic, wbadmin, PowerShell) or turns off recovery (bcdedit)',
    benign: ['Backup software making room for a new copy', 'An administrator freeing disk space'],
    next: ['Disconnect the computer from the network now: this often comes minutes before files are locked', 'Check that you have a backup kept somewhere else'],
    run(evs) { return byWho(evs, RECOVERY).map(([u, items]) => ({ key: u, title: `Backups or recovery deleted by ${u}`, evidence: items, summary: quoteCmds(items), confidence: 'high' })); }
  },
  {
    id: 'defender-off', name: 'Antivirus weakened', severity: 3, entity: 'user',
    attack: { id: 'T1562.001', name: 'Impair Defenses: Disable or Modify Tools', tactic: 'Defense Evasion' },
    logic: () => 'a command turns off part of Microsoft Defender, stops it, or tells it to skip a folder, file type or program, or Defender\'s own log says so (events 5001, 5007, 5010 and 5012)',
    benign: ['Moving to a different antivirus', 'A developer excluding a build folder'],
    next: ['Turn protection back on and run a full scan', 'Look inside any folder that was excluded'],
    run(evs) {
      // Defender doesn't say who did it. A command on the same computer in the minute before does.
      const cmds = evs.filter(e => DEFENDER.test(winCommand(e))), who = e => cmds.find(c => c.host === e.host && c.time && e.time && c.time.clock === e.time.clock && e.time.time >= c.time.time && e.time.time - c.time.time <= 60000)?.user;
      const hits = [...cmds, ...evs.filter(antivirusOff).map(e => ({ ...e, user: e.user || who(e) }))];
      return Object.entries(group(hits, e => e.user || e.host || 'unknown')).map(([u, items]) => {
        const typed = items.filter(e => e.fields.command), told = uniq(items.map(skipped));
        return { key: u, title: `Microsoft Defender weakened ${items.some(e => e.user) ? 'by' : 'on'} ${u}`, evidence: items, confidence: typed.length ? 'high' : 'medium',
          summary: typed.length ? quoteCmds(typed) : [told.length && `It was told to skip ${told.slice(0, 3).join(', ')}.`, told.length < items.length && 'Protection was switched off.'].filter(Boolean).join(' ') };
      });
    }
  },
  {
    id: 'malware-found', name: 'Malware found', severity: 2, entity: 'user',
    attack: { id: 'T1204.002', name: 'User Execution: Malicious File', tactic: 'Execution' },
    logic: () => 'Microsoft Defender found something harmful (events 1116 to 1119). It counts as more serious when no line says it was removed or blocked',
    benign: ['The harmless EICAR file, made for testing antivirus', 'A tool Defender dislikes but someone needs'],
    next: ['Find out where the file came from', 'Run a full scan'],
    run(evs) {
      // Windows itself often does the removing, so the line that says so can lack the person's name.
      const found = evs.filter(e => /^Malware /.test(e.type)), same = (a, b) => a.host === b.host && a.fields.threat === b.fields.threat;
      return Object.entries(group(found, e => e.user || found.find(o => o.user && same(o, e))?.user || e.host || 'unknown')).map(([u, items]) => {
        const all = malware(items), left = all.filter(m => m.left), worst = left.length ? left : all;
        return { key: u, title: left.length ? `Malware may still be on ${left[0].host || 'a computer'}` : `Malware stopped on ${all[0].host || 'a computer'}`, evidence: items, severityBoost: left.length ? 2 : 0, confidence: 'high',
          summary: `${worst.slice(0, 3).map(m => `${m.threat}${m.path ? ` in ${m.path}` : ''}`).join('; ')}. ${left.length ? 'No line says it was removed.' : 'Defender removed or blocked it.'}` };
      });
    }
  },
  {
    id: 'hidden-powershell', name: 'Hidden PowerShell command', severity: 3, entity: 'user',
    attack: { id: 'T1059.001', name: 'Command and Scripting Interpreter: PowerShell', tactic: 'Execution' },
    logic: () => 'PowerShell was started with an encoded command, or downloads code and runs it straight away',
    benign: ['Management software, which often encodes its commands', 'An installer script copied from a website'],
    next: ['Read the decoded command', 'Check the address it downloads from'],
    run(evs) {
      return Object.entries(group(evs.filter(e => { const c = e.fields?.command; return c && (ENCODED.test(c) || CRADLE.test(c)); }), e => e.user || e.host || 'unknown')).map(([u, items]) => {
        const hidden = items.some(e => ENCODED.test(e.fields.command));
        return { key: u, title: `${hidden ? 'Hidden PowerShell command' : 'PowerShell download'} run by ${u}`, evidence: items,
          summary: `${items.some(e => decodePowerShell(e.fields.command)) ? 'Decoded: ' : ''}${quoteCmds(items)}`, confidence: items.some(e => CRADLE.test(`powershell ${winCommand(e)}`)) ? 'high' : 'medium' };
      });
    }
  },
  {
    id: 'document-script', name: 'Document started a command', severity: 3, entity: 'user',
    attack: { id: 'T1204.002', name: 'User Execution: Malicious File', tactic: 'Execution' },
    logic: () => 'Word, Excel, Outlook, a PDF reader or a similar program started PowerShell, a command window or a script (Windows event 4688 or Sysmon event 1)',
    benign: ['A company macro or add-in that runs a script'],
    next: ['Ask the person which file they opened and who sent it', 'Find everyone else who got the same file'],
    run(evs) {
      const calls = scriptCalls(evs);
      return Object.entries(group(evs.filter(fromDocument), e => e.user || e.host || 'unknown')).map(([u, items]) => {
        const out = [...new Set(items.flatMap(e => calledOut(calls, e)))], to = uniq(out.map(e => e.fields.dst));
        return { key: u, title: `A file opened by ${u} started a command`, evidence: [...items, ...out], focus: items, srcs: to,
          summary: `${uniq(items.map(e => `${programName(e.fields.parent)} started ${programOf(e)}`)).join(', ')}${to.length ? `, which connected to ${to.slice(0, 3).join(', ')}` : ''}.`, confidence: out.length ? 'high' : 'medium' };
      });
    }
  },
  {
    id: 'new-task', name: 'Scheduled task created', severity: 2, entity: 'user',
    attack: { id: 'T1053.005', name: 'Scheduled Task/Job: Scheduled Task', tactic: 'Persistence' },
    logic: () => 'a command creates a Windows scheduled task (schtasks /create or Register-ScheduledTask)',
    benign: ['Installers and updaters add tasks all the time', 'A script an administrator scheduled'],
    next: ['Check which program the task starts and when'],
    run(evs) { return byWho(evs, NEW_TASK).map(([u, items]) => ({ key: u, title: `Scheduled task created by ${u}`, evidence: items, summary: quoteCmds(items), confidence: 'medium' })); }
  },
  {
    id: 'win-service', name: 'Suspicious Windows service', severity: 3, entity: 'user',
    attack: { id: 'T1543.003', name: 'Create or Modify System Process: Windows Service', tactic: 'Persistence' },
    logic: () => 'a new Windows service (event 4697 or 7045, or sc create) runs a script, or a program from a shared folder or one programs aren\'t normally installed in, or belongs to PsExec',
    benign: ['An administrator using PsExec', 'Hardware tools that load a driver from a temporary folder', 'Remote management software'],
    next: ['Find the file the service runs', 'Check if the same service is on other computers'],
    run(evs) {
      return Object.entries(group(evs.filter(badService), e => e.user || e.host || 'unknown')).map(([u, items]) => {
        const names = uniq(items.map(e => newService(e).name));
        return { key: u, title: `Suspicious service installed ${items[0].user ? 'by' : 'on'} ${u}`, evidence: items,
          summary: `${names.slice(0, 3).map(n => `"${n}"`).join(', ') || 'It'} ${uniq(items.map(e => badService(e)[1])).join(' and ')}.`, confidence: 'medium' };
      });
    }
  },
  {
    id: 'startup-entry', name: 'Program set to start at sign-in', severity: 2, entity: 'user',
    attack: { id: 'T1547.001', name: 'Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder', tactic: 'Persistence' },
    logic: () => 'a command adds a program to the registry\'s Run list or the Startup folder. When Sysmon saw the change, only scripts and programs in odd folders count',
    benign: ['Installers and chat programs that start with Windows', 'An administrator\'s setup script'],
    next: ['Check which program it starts and where the file came from'],
    run(evs) { return byWho(evs, STARTUP, startsLater).map(([u, items]) => ({ key: u, title: `Startup program added by ${u}`, evidence: items, summary: quoteCmds(items), confidence: 'medium' })); }
  },
  {
    id: 'credential-dump', name: 'Stored passwords copied', severity: 4, entity: 'user',
    attack: { id: 'T1003', name: 'OS Credential Dumping', tactic: 'Credential Access' },
    logic: () => 'a command copies the memory of the Windows sign-in process (LSASS), the SAM or SECURITY registry files, or the company password database (ntds.dit), or Sysmon saw an unexpected program read LSASS',
    benign: ['Antivirus or monitoring software that Signal doesn\'t know', 'An administrator building a new domain controller with ntdsutil', 'A security test someone agreed to'],
    next: ['Ask who ran it, by phone', 'Find the copied file and check if it left the computer'],
    run(evs) {
      return byWho(evs, DUMP, readsPasswords).map(([u, items]) => {
        const typed = items.filter(e => !readsPasswords(e)), read = items.filter(readsPasswords);
        return { key: u, title: `Stored passwords ${typed.length ? 'copied' : 'read'} by ${u}`, evidence: items, confidence: typed.length ? 'high' : 'medium',
          summary: [typed.length && quoteCmds(typed), read.length && `${uniq(read.map(e => programName(e.fields.process))).join(', ')} read the memory of the sign-in process.`].filter(Boolean).join(' ') };
      });
    }
  },
  {
    id: 'kerberoast', name: 'Service account tickets collected', severity: 3, entity: 'user',
    attack: { id: 'T1558.003', name: 'Steal or Forge Kerberos Tickets: Kerberoasting', tactic: 'Credential Access' },
    logic: c => `one account asks for old-style (RC4) tickets to ≥ 3 different service accounts within ${c.windowMin} min (Windows event 4769)`,
    benign: ['An older program that only supports RC4', 'A security scanner checking for weak service accounts'],
    next: ['Check if those service accounts signed in from somewhere new afterwards', 'Give them long random passwords and turn off RC4'],
    run(evs, c) {
      return Object.entries(group(evs.filter(weakTicket), e => e.user)).flatMap(([u, items]) => {
        const cl = slide(items, c.windowMin * 60000, 3, e => e.fields.service.toLowerCase()); if (!cl) return [];
        const names = uniq(cl.map(e => e.fields.service));
        return [{ key: u, title: `${names.length} service account tickets collected by ${u}`, evidence: cl, srcs: uniq(cl.map(e => e.src)),
          summary: `Tickets for ${names.slice(0, 5).join(', ')}${names.length > 5 ? ` and ${names.length - 5} more` : ''} in ${fmtSpan(span(cl))}.`, confidence: names.length >= 5 ? 'high' : 'medium' }];
      });
    }
  },
  {
    id: 'app-consent', name: 'App given access to email or files', severity: 3, entity: 'user',
    attack: { id: 'T1528', name: 'Steal Application Access Token', tactic: 'Credential Access' },
    logic: () => 'someone lets an app read or send email, open files, or change accounts (Microsoft Entra or Google Workspace). Apps that only ask for a name, sign-in or calendar are left alone',
    benign: ['A work app the person meant to connect', 'IT connected it for everyone', 'A phone or email program being set up'],
    next: ['Ask the person, by phone, whether they know this app', 'Look the app up in Microsoft Entra (Enterprise applications) or the Google Admin console (API controls): who made it, and who else uses it?'],
    run(evs) {
      return Object.entries(group(evs.filter(e => appPowers(e).length), e => e.user || 'unknown')).map(([user, items]) => { const apps = uniq(items.map(e => e.fields.app)); return { key: user, title: `${apps.length === 1 ? `App "${apps[0]}"` : `${items.length} apps`} given access by ${user}`, evidence: items, srcs: uniq(items.map(e => e.src)),
        summary: `It can ${uniq(items.flatMap(appPowers)).join(', ')}${items.some(e => e.fields.everyone) ? ', for everyone in the company' : ''}. Permissions: ${uniq(items.flatMap(e => e.fields.scopes)).join(', ')}.`, confidence: 'medium', severityBoost: items.some(e => e.fields.everyone) ? 1 : 0 }; });
    }
  },
  {
    id: 'mail-blast', name: 'Mailbox sending bulk email', severity: 3, entity: 'user',
    attack: { id: 'T1496', name: 'Resource Hijacking', tactic: 'Impact' },
    logic: () => `one account queues ${BLAST} or more recipient deliveries on one server within an hour (Postfix)`,
    benign: ['A newsletter or a mailing program', 'A printer, shop or app that sends notices'],
    next: ['Ask the owner, by phone, whether they sent it', 'Compare the address it was sent from with the ones the owner uses'],
    run(evs) {
      const mailEvents = evs.filter(e => e.parser === 'mail');
      if (!mailEvents.length) return [];
      const starts = new Map(mailEvents.filter(e => e.type === 'Successful login' && e.fields?.submission === e.n).map(e => [e.n, e]));
      const source = e => {
        const start = starts.get(e.fields?.submission);
        return start && clockGroup(e.time) && e.n > start.n && e.host === start.host && e.user === start.user &&
          e.src === start.src && e.fields.queue === start.fields.queue && clockGroup(e.time) === clockGroup(start.time) &&
          e.time.time >= start.time.time ? start : null;
      };
      return Object.entries(group(mailEvents.filter(e => e.category === 'mail' && e.time && source(e)), e => e.user)).flatMap(([user, items]) => {
        let most = null;
        for (const sent of Object.values(group(items.filter(e => e.type === 'Email sent' && Number.isSafeInteger(e.fields.recipients)), e => JSON.stringify([e.host, clockGroup(e.time)])))) {
          sent.sort((a, b) => a.time.time - b.time.time || a.n - b.n);
          for (let i = 0, j = 0, people = 0; j < sent.length; j++) {
            people += sent[j].fields.recipients;
            while (sent[j].time.time - sent[i].time.time > 3600000) people -= sent[i++].fields.recipients;
            if (people >= BLAST && people > (most?.people ?? 0)) most = { people, sent, first: i, last: j };
          }
        }
        if (!most) return [];
        most.emails = most.sent.slice(most.first, most.last + 1);
        const sentByOrigin = new Map(most.emails.map(e => [e.fields.submission, e]));
        const refusals = new Map();
        for (const e of items) {
          const sent = sentByOrigin.get(e.fields.submission);
          if (e.type !== 'Email refused' || !sent || e.n <= sent.n || e.time.time < sent.time.time) continue;
          const id = JSON.stringify([e.fields.submission, e.fields.to || '']);
          if (!refusals.has(id)) refusals.set(id, e);
        }
        const back = [...refusals.values()], srcs = uniq(most.emails.map(e => e.src));
        return { key: user, srcs, title: `${user} queued ${most.people.toLocaleString('en-US')} email deliveries`, evidence: [...most.emails.map(source), ...most.emails, ...back], focus: most.emails, confidence: back.length >= 5 ? 'high' : 'medium',
          summary: `${most.emails.length} queued message(s) in ${fmtSpan(span(most.emails))} from ${srcs.slice(0, 3).join(', ')}${srcs.length > 3 ? ` and ${srcs.length - 3} more` : ''}. Recipients may repeat; queueing does not prove delivery.${back.length ? ` ${back.length} recipient deliveries were refused, which is common when the list is bought or stolen.` : ''}` };
      });
    }
  },
  {
    id: 'mail-forward', name: 'Email sent on to an outside address', severity: 3, entity: 'user',
    attack: { id: 'T1114.003', name: 'Email Collection: Email Forwarding Rule', tactic: 'Collection' },
    logic: () => 'a Microsoft 365 or Gmail setting forwards or redirects mail to a different domain than the account\'s own',
    benign: ['Someone sends work email to a personal address', 'The company uses more than one domain'],
    next: ['Ask the owner if they set this up, by phone and not by email', 'Remove the rule or forwarding if they didn\'t'],
    run(evs) {
      return Object.entries(group(evs.filter(e => outsideMail(e).length), e => e.user)).map(([user, items]) => ({ key: user, title: `Email of ${user} sent outside`, evidence: items, srcs: uniq(items.map(e => e.src)),
        summary: `Mail goes to ${uniq(items.flatMap(outsideMail)).join(', ')}.`, confidence: 'medium' }));
    }
  },
  {
    id: 'mail-hide', name: 'Inbox rule hides email', severity: 3, entity: 'user',
    attack: { id: 'T1564.008', name: 'Hide Artifacts: Email Hiding Rules', tactic: 'Defense Evasion' },
    logic: () => 'a Microsoft 365 inbox rule moves mail to a folder few people open (RSS, Conversation History, Sync Issues), or deletes or files away mail that mentions payments, passwords or security',
    benign: ['Someone tidying their own inbox'],
    next: ['Read the rule and ask the owner if they made it', 'Look in that folder for replies the owner never saw'],
    run(evs) {
      return Object.entries(group(evs.filter(hidesMail), e => e.user)).map(([user, items]) => ({ key: user, title: `Inbox rule hides email from ${user}`, evidence: items, srcs: uniq(items.map(e => e.src)),
        summary: uniq(items.map(e => `Mail ${e.fields.words ? `mentioning ${e.fields.words} ` : ''}is ${e.fields.deletes ? 'deleted' : `moved to "${e.fields.moveTo}"`}.`)).join(' '), confidence: 'medium' }));
    }
  }
];

function decodeSafe(s) { try { return decodeURIComponent(s); } catch { return s; } }

/**
 * Correlation: tie findings into per-source "storylines" ordered by ATT&CK
 * tactic. A source that progresses through more stages is ranked higher.
 */
const sshReviewLines = findings => new Set(findings.filter(f => f.rule.id === 'ssh-login-review').flatMap(f => f.triggerLines || []));
const mfaLoginLines = findings => new Set(findings.filter(f=>f.rule.id==='mfa-worn-down').flatMap(f=>f.triggerLines || f.evidence.filter(e=>e.type==='Successful login').map(e=>e.n)));
export function buildStorylines(findings, events, cfg, reviewLines = sshReviewLines(findings), mfaLines = mfaLoginLines(findings)) {
  // Review leads are not attack steps. A context finding with an uncertain
  // SSH login trigger must not independently supply an Initial Access stage
  // (for example, a legitimate key login outside working hours). Context
  // remains in Findings, including any additional independent records.
  const context = new Set(['off-hours', 'new-source', 'baseline-login']);
  // Even a real sign-in after refusals is a review lead, not an attacker
  // identity. Only independent later suspicious activity on this account,
  // provider, source, input and clock can put it in an attack storyline.
  const mfaProof = new Map(), mfaLogins = findings.filter(f=>f.rule.id==='mfa-worn-down');
  if (mfaLogins.length) {
    const scope = e => e.user && promptSource(e) && ['okta','microsoft365'].includes(e.fields?.service) && clockGroup(e.time) ?
      JSON.stringify([e.user,e.src,e.fields.service,e.inputPart??0,clockGroup(e.time)]) : null;
    const support = new Map();
    for (const f of findings) if (f.severity>=3 && !['mfa-prompts','mfa-worn-down','on-list'].includes(f.rule.id)) {
      const triggers=f.triggerLines ? new Set(f.triggerLines) : null;
      for (const e of f.evidence) if (e.category!=='auth' && (!triggers || triggers.has(e.n))) {
        const key=scope(e); if (!key) continue;
        let rows=support.get(key); if (!rows) support.set(key,rows=[]);
        rows.push(e);
      }
    }
    for (const rows of support.values()) rows.sort((a,b)=>a.time.time-b.time.time);
    const ms=cfg.chainHours*3600000;
    for (const f of mfaLogins) {
      const login=recordedLogin(f), key=login&&scope(login), rows=key&&support.get(key);
      if (!rows) continue;
      const at=login.time.time; let i=firstAtOrAfter(rows,at);
      while(i<rows.length&&rows[i].time.time===at)i++;
      if(i<rows.length&&rows[i].time.time-at<=ms) mfaProof.set(f.key,new Set(f.evidence.filter(e=>e.type==='Sign-in prompt refused').map(e=>e.n)));
    }
  }
  const corroboratedMfa = mfaLoginLines(mfaLogins.filter(f=>mfaProof.has(f.key)));
  findings = findings.filter(f => {
    if (f.rule.id === 'mfa-worn-down') return mfaProof.has(f.key);
    if (f.rule.id === 'mfa-prompts') return f.evidence.some(e=>e.type==='Sign-in prompt refused' && mfaProof.get(f.key)?.has(e.n));
    if (['palo-account-saved', 'palo-logging-saved', 'wp-login-review', 'site-changed', 'ssh-login-review'].includes(f.rule.id)) return false;
    if (!context.has(f.rule.id)) return true;
    const triggers = new Set(f.triggerLines || f.evidence.map(e => e.n));
    return !f.evidence.some(e => triggers.has(e.n) && (reviewLines.has(e.n) || mfaLines.has(e.n) && !corroboratedMfa.has(e.n) ||
      e.parser === 'sshd' && e.type === 'Successful login' && !sshPassword(e)));
  });
  const bySrc = {};
  // A local date without a year/zone is not a UTC timestamp or a dated local
  // timestamp. Inferred timing links need one known clock across their proof.
  const clocks = new Map();
  const findingClock = f => {
    if (!clocks.has(f)) {
      const first = clockGroup(f.evidence[0]?.time);
      clocks.set(f, first && f.evidence.every(e => clockGroup(e.time) === first) ? first : null);
    }
    return clocks.get(f);
  };
  const sameClock = (a, b) => Boolean(findingClock(a) && findingClock(a) === findingClock(b));
  const groupClock = fs => {
    const first = fs.length ? findingClock(fs[0]) : null;
    return first && fs.every(f => findingClock(f) === first) ? first : null;
  };
  for (const f of findings) {
    const srcs = f.srcs || (f.rule.entity === 'src' ? [f.key] : uniq(f.evidence.map(e => e.src)));
    for (const s of srcs) (bySrc[s] ??= []).push(f);
  }
  // After a likely compromise (success-after-fail), user-level findings on the same host within
  // chainHours that are not tied to any other source join that source's storyline.
  for (const comp of findings.filter(f => f.rule.id === 'success-after-fail')) {
    const win = recordedLogin(comp); if (!win?.time || !win.user) continue;
    for (const f of findings) {
      if (f.rule.entity !== 'user' || bySrc[comp.key]?.includes(f) || !sameClock(comp, f)) continue;
      const foreign = f.evidence.some(e => e.src && e.src !== comp.key);
      const linked = f.evidence.some(e => e.time && e.time.time >= win.time.time && e.time.time - win.time.time <= cfg.chainHours * 3600000 && (!e.host || !win.host || e.host === win.host));
      const cmds = events.filter(e => e.user === win.user && e.fields?.command && clockGroup(e.time) === findingClock(comp) && e.time.time >= win.time.time && e.time.time - win.time.time <= cfg.chainHours * 3600000 && (!e.host || !win.host || e.host === win.host)).map(e => e.fields.command);
      const tied = f.evidence.some(e => e.user === win.user || e.raw.includes(win.user)) || cmds.some(c => c.includes(f.key));
      if (!foreign && linked && tied) { (bySrc[comp.key] ??= []).push(f); f.linkedVia = `followed the ${win.user} login from ${comp.key}`; }
    }
  }
  // Web foothold lead: a non-error response to an exploit-looking request and later service-account
  // activity may be related. For AWS, require the recorded target address to match the event host.
  const SERVICE = /^(www-data|apache|nginx|httpd|tomcat\d*|jenkins|node|git|wildfly|jboss|iis apppool\\.+)$/i;
  for (const ex of findings.filter(f => f.rule.id === 'web-exploit' || f.rule.id === 'web-shell')) {
    const ok = ex.evidence.filter(e => e.time && webResponseOK(e) && (ex.rule.id !== 'web-shell' || runsCommands(e))); if (!ok.length) continue;
    const win = cfg.windowMin * 6 * 60000;
    for (const f of findings) {
      if (f.rule.entity !== 'user' || bySrc[ex.key]?.includes(f) || !SERVICE.test(f.key) || !sameClock(ex, f)) continue;
      if (f.evidence.some(e => e.src && e.src !== ex.key)) continue;
      const near = f.evidence.some(e => e.time && ok.some(w => e.time.time > w.time.time && e.time.time - w.time.time <= win && (w.parser !== 'aws' || w.fields.dst === e.host)));
      if (near) { (bySrc[ex.key] ??= []).push(f); f.linkedVia ||= `ran as the web service account "${f.key}" within ${cfg.windowMin * 6} min of a non-error response to an exploit attempt from ${ex.key}`; }
    }
  }
  // Opened file: what the same person's account did on that computer afterwards joins the address the file's script contacted.
  for (const doc of findings.filter(f => f.rule.id === 'document-script' && f.srcs?.length)) {
    const start = doc.evidence.find(e => e.time); if (!start) continue;
    for (const f of findings) {
      if (f === doc || !sameClock(doc, f) || bySrc[doc.srcs[0]]?.includes(f)) continue;
      const theirs = f.rule.entity === 'user' && f.key === doc.key && !f.evidence.some(e => e.src && !isPrivate(e.src)), called = f.rule.id === 'c2-port' && f.evidence.some(e => doc.srcs.includes(e.fields.dst));
      if ((theirs || called) && f.evidence.every(e => e.host === start.host && e.time.time >= doc.first && e.time.time - doc.first <= cfg.chainHours * 3600000)) { (bySrc[doc.srcs[0]] ??= []).push(f); f.linkedVia ||= `happened on ${start.host || 'the same computer'} after ${doc.key} opened the file`; }
    }
  }
  // Attacked, then calling out: a computer that starts calling out after an attack on it joins the last address that attacked it.
  for (const f of findings.filter(f => ['ids-infected', 'c2-port', 'dns-tunnel'].includes(f.rule.id))) {
    const hits = findings.filter(a => a.rule.id === 'ids-attack' && sameClock(a, f)).flatMap(a => a.evidence.filter(e => e.fields.dst === f.key && !e.fields.blocked && e.time.time <= f.first && f.first - e.time.time <= cfg.chainHours * 3600000).map(e => ({ by: a.key, at: e.time.time })));
    const last = hits.sort((a, b) => b.at - a.at)[0]; if (!last || bySrc[last.by]?.includes(f)) continue;
    (bySrc[last.by] ??= []).push(f); f.linkedVia ||= `came from ${f.key} after ${last.by} attacked it`;
  }
  // A non-error response recorded from the target can put later AWS network activity at that address
  // in the same lead. It does not prove exploitation or that every event was caused by the request.
  const answered = findings.filter(a => ['web-exploit', 'web-shell'].includes(a.rule.id)).flatMap(a => a.evidence.filter(e => e.parser === 'aws' && e.time && webResponseOK(e) && (a.rule.id !== 'web-shell' || runsCommands(e))).map(e => ({ a, by: a.key, server: e.fields.dst, at: e.time.time })));
  if (answered.length) for (const f of findings.filter(f => ['c2-port', 'port-sweep', 'data-out'].includes(f.rule.id))) {
    const last = answered.filter(x => x.server === f.key && x.by !== f.key && sameClock(x.a, f) && x.at < f.first && f.first - x.at <= cfg.chainHours * 3600000 && f.evidence.every(e => e.parser === 'aws' && e.src === f.key)).sort((a, b) => b.at - a.at)[0];
    if (!last) continue;
    if (!bySrc[last.by].includes(f)) bySrc[last.by].push(f);
    bySrc[f.key] = bySrc[f.key].filter(x => x !== f); f.linkedVia ||= `came from ${f.key} after a recorded non-error target response to an attack-looking request from ${last.by}`;
  }
  // Account hops: user findings on the hosts an account hopped to, after the hop, belong to the hop's source.
  for (const lat of findings.filter(f => f.rule.id === 'lateral' && f.srcs?.length === 1)) {
    const hosts = new Set(lat.evidence.map(e => e.host?.toLowerCase()).filter(Boolean)), u = lat.key.toLowerCase(), src = lat.srcs[0];
    for (const f of findings) {
      if (f === lat || f.rule.entity !== 'user' || bySrc[src]?.includes(f) || f.evidence.some(e => e.src && e.src !== src) || !sameClock(lat, f)) continue;
      if (f.key.toLowerCase() !== u && !f.evidence.some(e => e.user?.toLowerCase() === u)) continue;
      if (f.evidence.some(e => e.host && hosts.has(e.host.toLowerCase()) && e.time && e.time.time >= lat.first)) { (bySrc[src] ??= []).push(f); f.linkedVia ||= `${lat.key} reached ${f.evidence.find(e => e.host)?.host} from ${src} just before this`; }
    }
  }
  // Cracked service account: what a service account did after someone collected its ticket joins their storyline.
  for (const roast of findings.filter(f => f.rule.id === 'kerberoast' && f.srcs?.length)) {
    const taken = new Set(roast.evidence.map(e => e.fields.service.toLowerCase())), src = roast.srcs[0];
    for (const f of findings) {
      if (f.rule.entity !== 'user' || !taken.has(f.key.toLowerCase()) || bySrc[src]?.includes(f) || f.evidence.some(e => e.src && e.src !== src) || !sameClock(roast, f)) continue;
      if (f.evidence.some(e => e.time && e.time.time >= roast.first && e.time.time - roast.first <= cfg.chainHours * 3600000)) { (bySrc[src] ??= []).push(f); f.linkedVia ||= `used ${f.key} after ${roast.key} collected its ticket`; }
    }
  }
  // Planted key: what an account did after someone logged in to it with a newly added key joins that address.
  for (const used of findings.filter(f => f.rule.id === 'ssh-key-used')) for (const login of used.evidence) for (const f of findings) {
    if (f.rule.entity !== 'user' || f.key !== used.key || bySrc[login.src]?.includes(f) || f.evidence.some(e => e.src) || !sameClock(used, f)) continue;
    const after = e => e.time && login.time && e.time.time >= login.time.time && e.time.time - login.time.time <= cfg.chainHours * 3600000 && (!e.host || !login.host || e.host === login.host);
    if (f.evidence.every(after)) { (bySrc[login.src] ??= []).push(f); f.linkedVia = `followed the ${used.key} login from ${login.src}`; }
  }
  // Through the VPN: a guessed VPN login is given an address inside the network. What that account did from it joins the storyline.
  const viaVpn = {};
  for (const comp of findings.filter(f => f.rule.id === 'success-after-fail')) {
    const win = recordedLogin(comp), to = win?.fields?.address; if (win?.parser !== 'openvpn' || !to || !win.time || !win.user) continue;
    const after = e => e.time && clockGroup(e.time) === findingClock(comp) && e.time.time >= win.time.time && e.time.time < (win.vpnEnd ?? Infinity) && e.time.time - win.time.time <= cfg.chainHours * 3600000;
    const viaLease = e => e.src === to && e.fields?.vpnLease === win.n;
    const used = events.filter(e => viaLease(e) && e.type === 'Successful login' && after(e)); if (!used.length) continue;
    const theirs = e => after(e) && (e.src ? viaLease(e) : used.some(l => l.user === e.user && l.host === e.host && l.time.time <= e.time.time));
    // An account it made is named in one of its commands.
    const made = events.filter(e => e.fields?.command && theirs(e)), byThem = f => e => theirs(e) || !e.src && after(e) && made.some(c => c.host === e.host && c.time.time <= e.time.time && c.fields.command.split(/\s+/).includes(f.key));
    const inside = findings.filter(f => f.evidence.some(byThem(f)) && (f.focus || f.evidence).every(byThem(f)));
    for (const f of inside) {
      if (bySrc[to]) bySrc[to] = bySrc[to].filter(x => x !== f);
      if (!bySrc[comp.key].includes(f)) { bySrc[comp.key].push(f); f.linkedVia ||= `came through the VPN from ${comp.key}, as ${to}`; }
    }
    (viaVpn[comp.key] ??= []).push({ to, via: win.user, kind: 'pivot' });
  }
  // Identity hand-off: an account created or changed by one source, then used from another, continues the same storyline.
  const paloAssignments = new Map((events || []).filter(e => e.parser === 'paloalto' && e.paloVpnChange === 'connect').map(e => [e.n, e]));
  const groups = Object.entries(bySrc).map(([src, fs]) => ({ src, also: (viaVpn[src] || []).map(h => h.to), handoffs: viaVpn[src], fs: [...fs], clock: groupClock(fs) }));
  for (let changed = true; changed;) {
    changed = false;
    for (const a of groups) for (const b of groups) {
      if (a === b || !a.fs.length || !b.fs.length) continue;
      if (!a.clock || a.clock !== b.clock) continue;
      // Compromised account moved inward: guessed from outside (a), then used from an internal address (b).
      const win = recordedLogin(a.fs.find(f => f.rule.id === 'success-after-fail' && f.key === a.src));
      if (win?.user && win.time && win.parser !== 'openvpn' && isPrivate(b.src) && !isPrivate(a.src)) {
        const u = win.user.toLowerCase(), startB = minOf(b.fs.filter(f => !a.fs.includes(f)).map(f => f.first));
        const paloVpn = win.parser === 'paloalto' && win.fields?.method === 'VPN';
        const direct = paloVpn ? b.fs.flatMap(f => f.evidence.filter(e => e.src === b.src)) : [];
        const proven = direct.length > 0 && direct.every(e => e.parser === 'paloalto' && paloAssignments.get(e.fields?.paloVpnLease)?.paloVpnAuth === win.n);
        const whoMatches = paloVpn ? proven : b.fs.some(f => f.key?.toLowerCase() === u || f.evidence.some(e => e.user?.toLowerCase() === u));
        if (startB >= win.time.time && startB - win.time.time <= cfg.chainHours * 3600000 && whoMatches) {
          for (const f of b.fs) { if (!a.fs.includes(f)) { a.fs.push(f); f.linkedVia ||= paloVpn ? `matched the recorded VPN address assignment after the ${win.user} login from ${a.src}` : `used the "${win.user}" account guessed from ${a.src}, now from inside the network (${b.src})`; } }
          a.also.push(b.src, ...b.also); a.handoffs = [...(a.handoffs || []), { to: b.src, via: win.user, kind: 'pivot' }, ...(b.handoffs || [])]; b.fs = []; changed = true; continue;
        }
      }
      const made = a.fs.filter(f => f.rule.id === 'account-change' && f.evidence.some(e => e.fields?.target && e.fields.target !== e.user && e.src === a.src)).map(f => f.key);
      const via = made.find(k => b.fs.some(f => f.key === k || f.evidence.some(e => e.user === k && e.src === b.src)));
      // A key one address planted, then used from another.
      const key = !via && b.fs.find(f => f.rule.id === 'ssh-key-used' && f.srcs.includes(b.src) && a.fs.some(k => k.rule.id === 'ssh-key-added' && k.key === f.key && k.first <= f.first));
      if (key) {
        for (const f of b.fs) if (!a.fs.includes(f)) { a.fs.push(f); f.linkedVia ||= `used the key added to "${key.key}" after the login from ${a.src}`; }
        a.also.push(b.src, ...b.also); a.handoffs = [...(a.handoffs || []), { to: b.src, via: key.key, kind: 'key' }, ...(b.handoffs || [])]; b.fs = []; changed = true; continue;
      }
      if (!via) continue;
      const startB = minOf(b.fs.map(f => f.first)), madeAt = minOf(a.fs.filter(f => f.rule.id === 'account-change' && f.key === via).flatMap(f => f.evidence.filter(e => e.fields?.target === via && e.fields.target !== e.user && e.src === a.src).map(e => e.time.time)));
      if (startB < madeAt) continue;
      for (const f of b.fs) { if (!a.fs.includes(f)) { a.fs.push(f); f.linkedVia ||= `used the "${via}" account created from ${a.src}`; } }
      a.also.push(b.src, ...b.also); a.handoffs = [...(a.handoffs || []), { to: b.src, via }, ...(b.handoffs || [])]; b.fs = []; changed = true;
    }
  }
  return groups.filter(g => g.fs.length).map(({ src, also, fs, handoffs }) => {
    const stages = uniq(fs.map(f => f.rule.attack.tactic)).sort((a, b) => TACTIC_ORDER.indexOf(a) - TACTIC_ORDER.indexOf(b));
    const score = fs.reduce((s, f) => s + f.score, 0) + stages.length * 10;
    return { src, also, handoffs: handoffs || [], findings: fs.sort((a, b) => a.first - b.first || TACTIC_ORDER.indexOf(a.rule.attack.tactic) - TACTIC_ORDER.indexOf(b.rule.attack.tactic)), stages, score };
  }).filter(s => s.stages.length >= 2).sort((a, b) => b.score - a.score);
}

/** Rebuild the working account of an attack after review. A harmless finding
 * stays inspectable, but cannot connect sources, supply a stage or justify an action.
 * Remove inferred linkage before re-deriving it from the remaining proof. */
export function reviewedStorylines(findings, events, cfg, verdicts = {}) {
  for (const f of findings) delete f.linkedVia;
  return buildStorylines(findings.filter(f => verdicts[f.id] !== 'benign'), events, cfg, sshReviewLines(findings), mfaLoginLines(findings));
}

export const TACTICS = ['Reconnaissance', 'Discovery', 'Credential Access', 'Initial Access', 'Execution', 'Privilege Escalation', 'Persistence', 'Defense Evasion', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact'];

/** Turn an analyst-written definition into a rule: "count events matching <query>, grouped by <field>, ≥ N within W minutes". */
export function customRule(def) {
  if (def.sigma) return sigmaRule(def);
  const match = compile(def.query);
  const by = def.groupBy || 'src';
  return {
    id: `custom-${def.id}`, custom: true, name: def.name || 'Custom rule', severity: Math.max(0, Math.min(4, Number(def.severity) || 2)), entity: by === 'user' ? 'user' : 'src',
    attack: { id: def.technique || 'custom', name: def.techniqueName || 'Analyst-defined', tactic: TACTICS.includes(def.tactic) ? def.tactic : 'Discovery' },
    logic: () => `≥ ${def.threshold} events matching \`${def.query}\`${by !== 'none' ? ` from one ${{ src: 'source', user: 'account', host: 'host' }[by]}` : ''}${def.windowMin ? ` within ${def.windowMin} min` : ''} (your rule)`,
    benign: ['You wrote this rule: check that the query matches what you intended'], next: ['Review the matching events in the Events view'],
    run(evs) {
      const hits = evs.filter(match);
      const groups = by === 'none' ? { all: hits } : group(hits, e => by === 'user' ? e.user : by === 'host' ? e.host : e.src);
      const out = [];
      for (const [k, items] of Object.entries(groups)) {
        const cl = def.windowMin ? slide(items, def.windowMin * 60000, def.threshold) : (items.length >= def.threshold ? items : null);
        if (cl) out.push({ key: k, title: `${def.name}${k !== 'all' ? ` · ${k}` : ''}`, evidence: cl, summary: `${cl.length} matching events${cl.length > 1 ? ` in ${fmtSpan(span(cl))}` : ''}.`, confidence: 'medium' });
      }
      return out;
    }
  };
}

function sigmaRule(def) {
  let c; try { c = compileSigma(def.sigma); } catch (err) { c = { match: () => false, notes: [], meta: { title: def.name || 'Sigma rule', severity: 2, tactic: 'Discovery', falsepositives: [] }, error: err.message }; }
  const m = c.meta;
  return {
    id: `custom-${def.id}`, custom: true, sigma: true, error: c.error, notes: c.notes, name: m.title, severity: m.severity, entity: 'src',
    attack: { id: m.technique || 'sigma', name: m.technique ? 'from Sigma tags' : 'Sigma rule', tactic: m.tactic },
    logic: () => `Sigma rule "${m.title}"${m.description ? ': ' + m.description : ''} (fields: ${c.notes.join('; ') || 'none'})`,
    benign: m.falsepositives.length ? m.falsepositives : ['See the rule author\'s notes'], next: ['Review the matching events', 'Check that the field mapping fits your logs'],
    run(evs) {
      return Object.entries(group(evs.filter(c.match), e => e.src || e.user || e.host || 'unattributed')).map(([k, items]) => ({ key: k, title: `${m.title} · ${k}`, evidence: items, summary: `${items.length} event(s) matched the Sigma rule.`, confidence: 'medium' }));
    }
  };
}

/** Thresholds lowered one notch; used to show findings that almost fired. */
export const NEAR = { failThreshold: c => Math.max(2, c.failThreshold - 1), sprayUsers: c => Math.max(2, c.sprayUsers - 1), distributedSources: c => Math.max(2, c.distributedSources - 1),
  scan404: c => Math.max(3, Math.floor(c.scan404 * .6)), webBurst: c => Math.max(5, Math.floor(c.webBurst * .6)), portSweep: c => Math.max(3, c.portSweep - 1),
  lateralHosts: c => Math.max(2, c.lateralHosts - 1), exfilMB: c => Math.max(1, Math.floor(c.exfilMB * .6)) };
export function nearMisses(events, cfg, enabled, found) {
  const relaxed = { ...cfg }; for (const [k, f] of Object.entries(NEAR)) relaxed[k] = f(cfg);
  const have = new Set(found.map(f => f.id));
  const changed = Object.keys(NEAR).filter(k => relaxed[k] !== cfg[k]);
  return runRules(events, relaxed, enabled).filter(f => !have.has(f.id) && !f.rule.needsBaseline && !found.some(g => g.rule.id === f.rule.id && g.evidence.some(e => f.evidence.includes(e))))
    .map(f => { const only = Object.fromEntries(RULES.map(r => [r.id, r.id === f.rule.id])); return { ...f, near: changed.filter(k => runRules(events, { ...cfg, [k]: relaxed[k] }, only).some(g => g.id === f.id)).map(k => ({ k, from: cfg[k], to: relaxed[k] })) }; });
}

/** A comparison needs at least one observed example of its own kind. */
export const baselineReady = (rule, baseline) => !rule.needsBaseline || Boolean(baseline?.[rule.baselineKey]?.size);

// The existing comparison keys are shared with the baseline proof view so it
// shows exactly the records that supplied these sets, not all parsed lines.
const baselineKey = (e, kind) => {
  if (kind === 'logins' && e.type === 'Successful login' && e.user && e.src) return `${e.user}|${e.src}`;
  if (kind === 'cmds' && e.category === 'priv' && e.fields?.command) return `${e.user}|${e.fields.command.trim().split(/\s+/)[0]}`;
  if (kind === 'egress' && goesOut(e) && e.fields?.dst) return `${e.fields.dst}:${e.fields.dport}`;
  return null;
};
export function baselineComparisonRows(events, kind) {
  return events.filter(e => baselineKey(e, kind) !== null);
}
export function baselineComparisonStatus(baseline, enabled = {}) {
  return RULES.filter(r => r.needsBaseline).map(r => ({
    kind: r.baselineKey, count: baseline?.[r.baselineKey]?.size ?? 0,
    status: enabled[r.id] === false ? 'disabled' : baselineReady(r, baseline) ? 'active' : 'missing'
  }));
}

/** Summarize known-good logs into the sets the baseline rules compare against. */
export function buildBaseline(events) {
  const b = { logins: new Set(), cmds: new Set(), egress: new Set(), users: new Set(), events: events.length };
  for (const e of events) {
    if (e.user) b.users.add(e.user);
    for (const kind of ['logins', 'cmds', 'egress']) {
      const key = baselineKey(e, kind);
      if (key !== null) b[kind].add(key);
    }
  }
  return b;
}

export function runRules(events, cfg, enabled = null, custom = []) {
  const findings = [];
  for (const rule of [...RULES, ...custom.map(customRule)]) {
    if (enabled && enabled[rule.id] === false) continue;
    for (const hit of rule.run(events, cfg)) {
      const sev = Math.min(4, rule.severity + (hit.severityBoost || 0));
      const ev = [...new Map(hit.evidence.map(e => [e.n, e])).values()].sort((a, b) => a.n - b.n);
      const times = (hit.focus || ev).filter(e => e.time).map(e => e.time.time);
      let confidence = hit.confidence, context = null;
      if (rule.entity === 'src' && !rule.inside && ['private', 'loopback', 'link-local'].includes(ipContext(hit.key))) {
        confidence = { high: 'medium', medium: 'low', low: 'low' }[confidence]; context = `Source is a ${ipContext(hit.key)} address: often an internal system, so confidence was lowered.`;
      }
      findings.push({ id: `${rule.id}:${hit.key}`, rule: hit.attack ? { ...rule, attack: hit.attack, ...(hit.ruleName ? { name: hit.ruleName } : {}) } : rule, key: hit.key, srcs: hit.srcs, title: hit.title, summary: hit.summary, evidence: ev, confidence, context,
        // Explicit triggers are a subset of proof; other lines can explain why a rule fired without being suspicious themselves.
        ...(hit.focus ? { triggerLines: [...new Set(hit.focus.map(e => e.n))] } : {}),
        severity: sev, score: [1, 4, 10, 25, 50][sev] * ({ low: .6, medium: 1, high: 1.3 }[confidence] || 1), first: minOf(times), last: maxOf(times) });
    }
  }
  return findings.sort((a, b) => b.severity - a.severity || b.score - a.score);
}
