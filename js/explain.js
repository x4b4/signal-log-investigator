// Says in plain English what a recorded command asks for. Pure functions, no DOM.
// Commands come from logs, which an attacker can write to, so nothing here is ever run.
// One part it doesn't know means no explanation at all: half an answer could hide the bad half.
import { decodePowerShell } from './rules.js';

const LONGEST = 1500;
const last = path => String(path).split(/[\\/]/).filter(Boolean).pop() || String(path);
const programOf = word => last(word).toLowerCase().replace(/\.exe$/, '');
const list = items => items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items.at(-1)}`;
const flags = args => args.filter(a => /^-./.test(a));
const shorten = text => text.length > 60 ? `${text.slice(0, 57)}…` : text;

const FILES = [
  [/^\/etc\/shadow$/, 'the file of scrambled passwords'], [/^\/etc\/passwd$/, 'the list of accounts'], [/^\/etc\/sudoers/, 'the list of who has admin rights'],
  [/\/\.ssh\/authorized_keys$/, 'the list of keys that can log in'], [/\/\.ssh\/id_\w+$/, 'a private login key'], [/\/\.\w*_history$/, 'the record of typed commands'],
  [/^\/var\/log\/(?:auth\.log|secure|[wb]tmp|lastlog)/, 'the login log'], [/^\/var\/log\/(?:syslog|messages)/, 'the system log'], [/^\/var\/log\/audit\//, 'the activity log'],
  [/(?:^|\/)wp-config\.php$/, 'the website\'s settings and database password'], [/\/serviceaccount\/token$/, 'the container\'s access token']
];
const file = path => { const known = FILES.find(([re]) => re.test(path)); return known ? `${known[1]} (${path})` : path; };
const files = paths => list(paths.map(file));

function site(text) {
  try { const u = new URL(/^[a-z]+:\/\//i.test(text) ? text : `http://${text}`); return u.hostname ? { host: u.hostname, name: u.pathname.split('/').pop() } : null; } catch { return null; }
}
const download = (url, saved) => { const s = site(url); return s && `downloads ${s.name || 'a page'} from ${s.host}${saved ? ` and saves it as ${saved}` : ''}`; };

/** Splits arguments into plain words and options. `takes` names the options followed by a value. */
function options(args, takes) {
  const words = [], got = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (/^--./.test(a)) { const [name, value] = a.split(/=(.*)/s); got[name] = value ?? (takes.includes(name) ? args[++i] : true); }
    else if (/^-./.test(a)) for (let j = 1; j < a.length; j++) {
      const name = `-${a[j]}`;
      if (takes.includes(name)) { got[name] = a.slice(j + 1) || args[++i]; break; }
      got[name] = true;
    } else words.push(a);
  }
  return { words, got };
}

const ADMINS = /^(?:sudo|wheel|root|admin)$/;
const CURL = ['-o', '-T', '-d', '-F', '-H', '-A', '-e', '-u', '-X', '-b', '-c', '-m', '-x', '-w', '-K', '--output', '--upload-file', '--data', '--data-raw', '--data-binary', '--form', '--header', '--user-agent', '--user', '--request', '--url', '--max-time', '--connect-timeout', '--proxy', '--retry'];
function curl(args) {
  const { words, got } = options(args, CURL), url = got['--url'] || words[0], s = url && site(url);
  if (!s || words.length > 1 || got['-K'] || got['--config']) return null;
  const up = got['-T'] || got['--upload-file'], sent = got['-d'] || got['-F'] || got['--data'] || got['--data-raw'] || got['--data-binary'] || got['--form'], method = got['-X'] || got['--request'];
  if (up) return `uploads ${up === '-' ? 'it' : file(up)} to ${s.host}`;
  if (sent) { const from = String(sent).match(/^(?:[^=@]*=)?@(.+)/); return `sends ${from ? from[1] === '-' ? 'it' : file(from[1]) : 'data'} to ${s.host}`; }
  if (method && method !== 'GET') return null;
  return download(url, got['-o'] || got['--output'] || (got['-O'] ? s.name : ''));
}
function wget(args) {
  const { words, got } = options(args, ['-O', '-o', '-P', '-U', '-t', '-T', '--output-document', '--post-data', '--post-file', '--header', '--user-agent']), s = words.length === 1 && site(words[0]);
  if (!s || got['-e'] || got['--use-askpass']) return null;
  if (got['--post-file']) return `sends ${file(got['--post-file'])} to ${s.host}`;
  if (got['--post-data']) return `sends data to ${s.host}`;
  const saved = got['-O'] || got['--output-document'];
  return download(words[0], saved === '-' ? '' : saved);
}
function useradd(args) {
  const { words, got } = options(args, ['-s', '-d', '-u', '-g', '-G', '-c', '-p', '-k', '-e', '--shell', '--home', '--uid', '--gid', '--groups', '--comment', '--password', '--ingroup', '--home-dir']);
  if (words.length !== 1) return null;
  const uid = got['-u'] || got['--uid'], groups = String(got['-G'] || got['--groups'] || '').split(',');
  return `creates the account ${words[0]}${uid === '0' ? ' with full control of the computer' : groups.some(g => ADMINS.test(g)) ? ' with admin rights' : ''}`;
}
function usermod(args) {
  const { words, got } = options(args, ['-G', '-g', '-s', '-d', '-l', '-u', '-e', '-p', '-c', '--groups', '--expiredate', '--shell', '--password']), [who] = words, groups = got['-G'] || got['--groups'];
  if (words.length !== 1) return null;
  if (groups) return groups.split(',').some(g => ADMINS.test(g)) ? `gives ${who} admin rights` : `puts ${who} in the ${groups} group`;
  return got['-L'] || got['--lock'] ? `locks the account ${who}` : got['-U'] || got['--unlock'] ? `unlocks the account ${who}` : null;
}
function chmod(args) {
  const [mode, ...paths] = args.filter(a => !/^-[Rfv]+$/.test(a)), what = files(paths);
  if (!paths.length) return null;
  if (/^[ugoa]*\+[rwx]*s|^[4-7]\d{3}$/.test(mode)) return `lets anyone who runs ${what} borrow its owner's power`;
  if (/^0?777$|^(?:a|o|ugo)?\+[rx]*w/.test(mode)) return `lets anyone change ${what}`;
  return /^[ugoa]*\+x$/.test(mode) ? `lets ${what} run as a program` : `changes who can use ${what}`;
}
function tar(args) {
  const [first = '', ...rest] = args, mode = first.replace(/^-/, '');
  if (!/^[a-zA-Z]*f$/.test(mode) || flags(rest).length || !rest.length) return null;
  const [archive, ...inside] = rest;
  if (/x/.test(mode)) return `unpacks ${archive === '-' ? 'it' : archive}`;
  return /c/.test(mode) && inside.length ? `packs ${files(inside)}${archive === '-' ? '' : ` into ${archive}`}` : null;
}
function copyAway(args) {
  const { words, got } = options(args, ['-i', '-P', '-e', '-o', '-S', '-F', '-l', '--rsh', '--exclude']), to = words.at(-1), from = words.slice(0, -1), far = p => p.match(/^(?:[^@/\s]+@)?([\w.-]{2,}):/)?.[1];
  if (!from.length || got['-o'] || got['-S'] || got['--rsh'] || got['-e'] && got['-e'] !== 'ssh') return null; // these can start another program
  if (far(to)) return `copies ${files(from)} to ${far(to)}`;
  return far(from[0]) ? `copies ${last(from[0])} from ${far(from[0])}` : `copies ${files(from)} to ${to}`;
}
const DOES = { rsyslog: 'which writes the logs', 'syslog-ng': 'which writes the logs', auditd: 'which records activity', ufw: 'the firewall', firewalld: 'the firewall', fail2ban: 'which blocks password guessers' };
function service(verb, units, now) {
  if (units.length !== 1) return null;
  const name = units[0].replace(/\.service$/, ''), does = DOES[name] ? `${name}, ${DOES[name]}` : name;
  return { start: `starts ${does}`, stop: `stops ${does}`, restart: `restarts ${does}`, reload: `reloads the settings of ${does}`, status: `checks if ${name} is running`,
    enable: `makes ${name} start with the computer${now ? ' and starts it now' : ''}`, disable: `keeps ${name} from starting with the computer${now ? ' and stops it now' : ''}`, mask: `blocks ${name} from starting` }[verb] || null;
}
function crontab(args) {
  const { words, got } = options(args, ['-u']), whose = `${got['-u'] ? `${got['-u']}'s` : 'the'} timed jobs`;
  if (got['-l']) return `lists ${whose}`;
  if (got['-r']) return `deletes ${whose}`;
  if (got['-e']) return `edits ${whose}`;
  return words.length === 1 ? `replaces ${whose} with ${words[0] === '-' ? 'that' : words[0]}` : null;
}
function netcat(args, { piped }) {
  const { words, got } = options(args, ['-e', '-c', '-p', '-w', '-s']);
  if (got['-l']) { const port = got['-p'] || words.at(-1); return port ? `waits for connections on port ${port}` : null; }
  if (words.length !== 2) return null;
  return got['-e'] || got['-c'] ? `lets ${words[0]} control this computer` : piped ? `sends it to ${words[0]}` : `connects to ${words[0]} on port ${words[1]}`;
}
const read = args => { const paths = options(args, ['-n', '-c']).words; return paths.length ? `reads ${files(paths)}` : null; };
const shell = (args, { piped }) => {
  const [script] = args.filter(a => !/^-/.test(a));
  return script ? `runs ${script}` : piped ? 'runs it' : 'opens a command window';
};
const packages = args => {
  const { words: [verb, ...names], got } = options(args, []);
  if (got['-o'] || got['--option']) return null;
  return { update: 'checks for software updates', upgrade: 'installs software updates', install: names.length ? `installs ${list(names)}` : null, remove: names.length ? `removes ${list(names)}` : null, purge: names.length ? `removes ${list(names)}` : null }[verb] || null;
};

// Windows switches look like /name, and their value is the next word.
const after = (args, name) => { const i = args.findIndex(a => a.toLowerCase() === name); return i < 0 ? '' : args[i + 1] || ''; };
const has = (args, name) => args.some(a => a.toLowerCase() === name);
const plain = args => args.filter(a => !a.startsWith('/'));
const WHEN = { onlogon: 'at every sign-in', onstart: 'every time Windows starts', daily: 'every day', hourly: 'every hour', weekly: 'every week', once: 'once', minute: 'every few minutes' };
function schtasks(args) {
  const name = after(args, '/tn'), runs = after(args, '/tr');
  if (has(args, '/create')) return runs ? `makes ${runs} run ${WHEN[after(args, '/sc').toLowerCase()] || 'on a timer'}` : null;
  if (has(args, '/query')) return name ? `looks up the scheduled task ${name}` : 'lists the scheduled tasks';
  return !name ? null : has(args, '/delete') ? `deletes the scheduled task ${name}` : has(args, '/run') ? `runs the scheduled task ${name}` : null;
}
function sc([verb = '', name, ...rest]) {
  const path = after(rest, 'binpath=') || rest.find(a => /^binpath=./i.test(a))?.slice(8);
  if (!name) return null;
  if (verb.toLowerCase() === 'create') return path ? `installs the service ${name}, which runs ${path}${/start=\s*auto/i.test(rest.join(' ')) ? ' every time Windows starts' : ''}` : null;
  return { start: `starts the service ${name}`, stop: `stops the service ${name}`, delete: `deletes the service ${name}` }[verb.toLowerCase()] || null;
}
function reg([verb = '', key = '', ...rest]) {
  const value = after(rest, '/v'), data = after(rest, '/d'), startup = key.match(/\\CurrentVersion\\Run(Once)?$/i);
  switch (verb.toLowerCase()) {
    case 'add': return startup && data ? `makes ${data} start at ${startup[1] ? 'the next' : 'every'} sign-in` : `changes the Windows setting ${value || key}`;
    case 'delete': return `removes the Windows setting ${value || key}`;
    case 'query': return `reads the Windows setting ${value || key}`;
    case 'save': return /\\(?:sam|security|system)$/i.test(key) ? `copies part of Windows' stored passwords to ${rest[0] || 'a file'}` : null;
  }
  return null;
}
function net([verb = '', ...args]) {
  const [a, b] = plain(args), add = has(args, '/add'), gone = has(args, '/delete') || has(args, '/del');
  switch (verb.toLowerCase()) {
    case 'user': return !a ? 'lists the accounts' : add ? `creates the account ${a}` : gone ? `deletes the account ${a}` : has(args, '/active:no') ? `turns off the account ${a}` : has(args, '/active:yes') ? `turns on the account ${a}` : b ? `changes the password for ${a}` : `looks up the account ${a}`;
    case 'group': case 'localgroup': {
      if (!a) return 'lists the groups';
      const boss = /^(?:domain |enterprise )?admin(?:istrator)?s$/i.test(a);
      return !b ? `lists who is in the ${a} group` : add ? boss ? `gives ${b} admin rights` : `puts ${b} in the ${a} group` : gone ? `takes ${b} out of the ${a} group` : null;
    }
    case 'stop': return a ? `stops the service ${a}` : null;
    case 'start': return a ? `starts the service ${a}` : null;
    case 'view': return 'lists the computers and shared folders nearby';
  }
  return null;
}
const WHO = 'shows which account this is', NETWORK = 'shows this computer\'s network addresses', CONNECTIONS = 'lists network connections';

const PROGRAMS = {
  id: () => WHO, whoami: args => args.some(a => !/^\/\w+$/.test(a)) ? null : args.length ? `${WHO} and what it can do` : WHO, uname: () => 'shows what system this is', hostname: () => 'shows this computer\'s name', systeminfo: () => 'shows what system this is',
  dir: args => `lists the files in ${plain(args).length ? list(plain(args)) : 'this folder'}`,
  who: () => 'lists who is logged in', w: () => 'lists who is logged in', last: () => 'lists recent logins', ps: () => 'lists running programs', tasklist: () => 'lists running programs',
  ifconfig: () => NETWORK, ipconfig: () => NETWORK, netstat: () => CONNECTIONS, ss: () => CONNECTIONS,
  ls: args => { const paths = args.filter(a => !/^-/.test(a)); return `lists the files in ${paths.length ? list(paths) : 'this folder'}`; },
  cat: read, less: read, more: read, head: read, tail: read,
  grep: args => { const { words: [text, ...paths] } = options(args, ['-A', '-B', '-C', '-m']); return paths.length ? `searches ${files(paths)} for "${shorten(text)}"` : null; },
  echo: args => `prints "${shorten(args.filter(a => !/^-[neE]+$/.test(a)).join(' '))}"`,
  curl, wget, useradd, adduser: useradd, usermod, chmod, tar, scp: copyAway, rsync: copyAway, crontab, nc: netcat, ncat: netcat, netcat,
  userdel: args => { const { words } = options(args, []); return words.length === 1 ? `deletes the account ${words[0]}` : null; },
  passwd: args => args.length === 1 && !/^-/.test(args[0]) ? `changes the password for ${args[0]}` : !args.length ? 'changes the password' : args.length === 2 && args[0] === '-l' ? `locks the password for ${args[1]}` : null,
  shred: args => { const { words, got } = options(args, ['-n', '-s']); return words.length ? `overwrites ${files(words)}${got['-u'] ? ' and deletes it' : ''}, so it's hard to recover` : null; },
  rm: args => { const { words } = options(args, []); return words.length ? `deletes ${files(words)}` : null; },
  truncate: args => { const { words, got } = options(args, ['-s', '--size']); return words.length && [got['-s'], got['--size']].includes('0') ? `empties ${files(words)}` : null; },
  tee: args => { const { words, got } = options(args, []); return words.length ? `${got['-a'] || got['--append'] ? 'adds text to' : 'replaces the text in'} ${files(words)}` : null; },
  sed: args => {
    const edit = args.some(a => /^-i|^--in-place/.test(a)), [script, ...paths] = args.filter(a => !/^-/.test(a)), cut = script?.match(/^\/(.+)\/d$/);
    return edit && paths.length ? cut ? `removes lines with "${shorten(cut[1])}" from ${files(paths)}` : `edits ${files(paths)}` : null;
  },
  cp: copyAway, mkdir: args => { const { words } = options(args, ['-m']); return words.length ? `makes the folder ${list(words)}` : null; },
  chattr: args => args.length === 2 && /^[+-]i$/.test(args[0]) ? `${args[0] === '+i' ? 'locks' : 'unlocks'} ${file(args[1])}, so it ${args[0] === '+i' ? 'can\'t' : 'can'} be changed` : null,
  kill: args => { if (flags(args).some(a => !/^-(?:9|15|(?:SIG)?(?:KILL|TERM))$/.test(a))) return null; const ids = args.filter(a => /^\d+$/.test(a)); return ids.length ? `stops program number ${list(ids)}` : null; },
  pkill: args => { if (flags(args).some(a => !/^-(?:9|15|KILL|TERM|f|x|e)$/.test(a))) return null; const words = args.filter(a => !/^-/.test(a)); return words.length === 1 ? `stops every program named ${words[0]}` : null; },
  systemctl: args => { const { words: [verb, ...units], got } = options(args, []); return service(verb, units, got['--now']); },
  service: ([name, verb, ...rest]) => name && !rest.length ? service(verb, [name]) : null,
  journalctl: args => { const old = args.join(' ').match(/--vacuum-time[= ](\w+)/); return old ? `deletes logs older than ${old[1]}` : /--vacuum/.test(args.join(' ')) ? 'deletes the oldest logs' : 'reads the system log'; },
  auditctl: args => args[0] === '-D' ? 'removes every rule for recording activity' : args[0] === '-e' && args[1] === '0' ? 'turns off activity recording' : args[0] === '-l' ? 'lists the rules for recording activity' : null,
  history: args => args[0] === '-c' ? 'erases the record of typed commands' : !args.length ? 'lists the typed commands' : null,
  base64: args => /^(?:-d|-D|--decode)$/.test(args[0] || '') ? args[1] ? `decodes ${args[1]}` : 'decodes it' : null,
  'run-parts': args => { const { words } = options(args, []); return words.length === 1 ? `runs everything in ${words[0]}` : null; },
  apt: packages, 'apt-get': packages, yum: packages, dnf: packages,
  sh: shell, bash: shell, zsh: shell, dash: shell,
  vssadmin: args => has(args, 'delete') ? `deletes ${has(args, '/all') ? 'every restore point' : 'restore points'}` : has(args, 'list') ? 'lists the restore points' : null,
  wbadmin: args => has(args, 'delete') ? has(args, 'catalog') ? 'deletes the list of Windows backups' : 'deletes Windows backups' : null,
  bcdedit: args => { const v = after(args, 'recoveryenabled').toLowerCase(); return v ? `turns ${/^(?:no|off|0)$/.test(v) ? 'off' : 'on'} Windows' automatic repair` : null; },
  schtasks, sc, reg, net, net1: net,
  taskkill: args => { const what = after(args, '/im') || (after(args, '/pid') && `program number ${after(args, '/pid')}`); return what ? `stops ${what}` : null; },
  shutdown: args => has(args, '/r') || has(args, '-r') ? 'restarts the computer' : has(args, '/s') || has(args, '-h') ? 'turns off the computer' : null,
  wevtutil: ([verb, log]) => /^(?:cl|clear-log)$/i.test(verb || '') && log ? `erases the ${log} log` : null,
  certutil: args => { const url = args.find(a => /^https?:/i.test(a)); return has(args, '-urlcache') && url ? download(url, args.slice(args.indexOf(url) + 1).find(a => !/^[-/]/.test(a))) : null; },
  rmdir: args => plain(args).length ? `deletes the folder ${list(plain(args))}` : null, rd: args => PROGRAMS.rmdir(args), del: args => plain(args).length ? `deletes ${list(plain(args))}` : null,
  ntdsutil: args => { const to = args.join(' ').match(/\bifm\b.*\bcreate full (\S+)/i); return to ? `copies the network's password database to ${to[1]}` : null; },
  setspn: args => has(args, '-q') && args.includes('*/*') ? 'lists every service account' : null
};

/** Words and separators of one command line, or null if it holds something too tangled to follow. */
function parts(text) {
  const tidy = text.replace(/\s*(?:\d|&)?>{1,2}\s*(?:\/dev\/null|nul)(?=[\s;|&)]|$)/gi, '').replace(/\s*\d>&\d/g, '');
  const out = [{ words: [], piped: false }];
  let word = null, quote = '';
  const end = () => { if (word !== null) { const seg = out.at(-1); if (seg.into === '') seg.into = word; else seg.words.push(word); } word = null; };
  for (let i = 0; i < tidy.length; i++) {
    const c = tidy[i], next = tidy[i + 1];
    if (c === '`' && quote !== "'" || c === '$' && next === '(' && quote !== "'") return null; // a command inside a command
    if (quote) { if (c === quote) quote = ''; else word += c; }
    else if (c === '"' || c === "'") { quote = c; word ??= ''; }
    else if (c === '\n') { end(); out.push({ words: [], piped: false }); }
    else if (/\s/.test(c)) end();
    else if (c === '(' || c === ')') end();
    else if (c === '<' || c === '|' && next === '|') return null;
    else if (c === ';' || c === '|' || c === '&') { end(); if (c === '&' && next === '&') i++; out.push({ words: [], piped: c === '|' }); }
    else if (c === '>') { end(); const seg = out.at(-1); if (seg.into !== undefined) return null; seg.into = ''; if (next === '>') { seg.adds = true; i++; } }
    else word = (word ?? '') + c;
  }
  if (quote) return null;
  end();
  return out.filter(seg => seg.words.length || seg.into !== undefined);
}

function explainPart({ words, into, adds, piped }, alone) {
  while (/^(?:nohup|exec|setsid|command)$/.test(words[0]) || /^[A-Z_]+=\S*$/.test(words[0] || '')) words = words.slice(1);
  if (programOf(words[0] || '') === 'sudo') { if (/^-/.test(words[1] || '')) return null; words = words.slice(1); }
  if (into === '') return null;
  if (!words.length) return into ? `empties ${file(into)}` : null;
  const [first, ...args] = words, name = programOf(first), known = Object.hasOwn(PROGRAMS, name);
  if (into && name === 'echo') return `${adds ? 'adds' : 'writes'} "${shorten(args.filter(a => !/^-[neE]+$/.test(a)).join(' '))}" to ${file(into)}`;
  const says = known ? PROGRAMS[name](args, { piped }) : !alone && /^\.{0,2}\//.test(first) ? `runs ${first}` : null;
  return says && into ? `${says} and saves the result ${adds ? 'at the end of' : 'in'} ${file(into)}` : says;
}

const LINK = String.raw`['"]?(https?:\/\/[^\s'"()]+)['"]?`, CLIENT = String.raw`\(New-Object\s+(?:System\.)?Net\.WebClient\)`, WEB = String.raw`(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)(?:\s+-UseBasicParsing)?\s+(?:-Uri\s+)?`, TO_FILE = String.raw`['"]?([^\s'"()]+)['"]?`, IEX = '(?:IEX|Invoke-Expression)';
const SCRIPT_RUN = new RegExp([`^${IEX}\\s*\\(?\\s*${CLIENT}\\.DownloadString\\(${LINK}\\)\\s*\\)?$`, `^${IEX}\\s*\\(\\s*${WEB}${LINK}(?:\\s+-UseBasicParsing)?\\s*\\)$`, `^${CLIENT}\\.DownloadString\\(${LINK}\\)\\s*\\|\\s*${IEX}$`, `^${WEB}${LINK}(?:\\s+-UseBasicParsing)?\\s*\\|\\s*${IEX}$`].join('|'), 'i');
const FILE_SAVED = new RegExp(`^${CLIENT}\\.DownloadFile\\(${LINK}\\s*,\\s*${TO_FILE}\\)$|^${WEB}${LINK}\\s+-OutFile\\s+${TO_FILE}$`, 'i');
function explainPowerShell(body) {
  const says = body.split(';').map(s => s.trim()).filter(Boolean).map(s => {
    // Matched from end to end, so nothing extra on the line goes unmentioned.
    const run = s.match(SCRIPT_RUN)?.slice(1).find(Boolean); if (run) return `downloads a script from ${site(run)?.host} and runs it`;
    const got = s.match(FILE_SAVED), url = got && (got[1] || got[3]); if (url) return download(url, got[2] || got[4]);
    const zip = s.match(/^Compress-Archive\s+(?:-Path\s+)?(\S+)\s+(?:-DestinationPath\s+)?(\S+)$/i); if (zip) return `packs ${zip[1]} into ${zip[2]}`;
    const guard = s.match(/^Set-MpPreference\s+-DisableRealtimeMonitoring\s+(?:\$?(true|false)|([01]))$/i);
    if (guard) return `turns ${/true|1/i.test(guard[1] || guard[2]) ? 'off' : 'on'} live virus protection`;
    const skip = s.match(/^Add-MpPreference\s+-Exclusion(?:Path|Process|Extension)\s+['"]?([^'"|]+?)['"]?$/i);
    if (skip) return `tells the antivirus to skip ${skip[1]}`;
    const one = parts(s);
    return one?.length === 1 ? explainPart(one[0], true) : null;
  });
  return says.length && says.every(Boolean) ? says : null;
}

function steps(text, depth = 0) {
  if (depth > 3) return null;
  const remote = text.match(/\/dev\/(?:tcp|udp)\/([\w.:-]+)\/\d+/);
  if (remote && /\b(?:ba|z|da)?sh\b/.test(text)) return [`lets ${remote[1]} control this computer`];
  const pool = text.match(/\bstratum\+\w+:\/\/([\w.-]+)/i);
  if (pool) return [`mines cryptocurrency through ${pool[1]}`];
  const [, start, rest = ''] = text.match(/^\s*("[^"]+"|\S+)\s*(.*)$/s) || [], name = programOf((start || '').replace(/"/g, ''));
  const unwrap = s => { const m = s.trim().match(/^(["'])(.*)\1$/s); return m && !m[2].includes(m[1]) ? m[2] : s; };
  if (name === 'powershell' || name === 'pwsh') {
    const hidden = decodePowerShell(text); if (hidden) return explainPowerShell(hidden);
    const script = rest.match(/(?:^|\s)-f(?:ile)?\s+("[^"]+"|\S+)/i); if (script) return [`runs ${script[1].replace(/"/g, '')}`];
    const body = rest.replace(/^(?:-(?:ep|ex\w*|w|windowstyle|version)\s+\S+\s*|-(?:nop\w*|noni\w*|nol\w*|noe\w*|sta|mta)\s*)*/i, '').replace(/^-c(?:ommand)?\s+/i, '');
    return body.startsWith('-') ? null : explainPowerShell(unwrap(body));
  }
  if (name === 'cmd') { const inner = rest.match(/^(?:\/[a-z]\s+)*\/c\s+(.+)$/is); return inner && steps(unwrap(inner[1]), depth + 1); }
  const inner = /^(?:ba|z|da)?sh$/.test(name) && rest.match(/^(?:-\w+\s+)*?-\w*c\s+(.+)$/s);
  if (inner) return steps(unwrap(inner[1]), depth + 1);
  const all = parts(text)?.filter(seg => seg.words[0] !== 'cd');
  if (!all?.length) return null;
  const says = all.map(seg => explainPart(seg, all.length === 1));
  return says.every(Boolean) ? says : null;
}

/** One sentence, or null when any part of the command isn't known. */
export function explainCommand(command) {
  const text = String(command || '').trim();
  if (!text || text.length > LONGEST) return null;
  const says = steps(text); if (!says) return null;
  const line = says.length > 2 ? `${says.slice(0, -1).join(', ')}, then ${says.at(-1)}` : says.join(', then ');
  return `${line[0].toUpperCase()}${line.slice(1)}.`;
}

const TYPES = new Set(['Privileged command', 'Privilege denied', 'Process created', 'Scheduled task ran', 'Container exec', 'Service installed']);
/** The command a log line records, including one sent to a web shell. */
export function commandOf(e) {
  if (TYPES.has(e?.type)) return e.fields?.command || '';
  const sent = e?.category === 'web' && String(e.fields?.path || '').match(/\.(?:php\d?|phtml|jsp|aspx?|cgi)\?(?:[^#]*&)?(?:cmd|exec|command|run|shell)=([^&#]*)/i);
  try { return sent ? decodeURIComponent(sent[1].replace(/\+/g, ' ')) : ''; } catch { return ''; }
}

/** Every different command in these events that can be explained, and how many can't. */
export function explainCommands(events) {
  const byCommand = new Map();
  for (const event of events) {
    const command = commandOf(event); if (!command) continue;
    if (!byCommand.has(command)) byCommand.set(command, null);
    const n = event.n, previous = byCommand.get(command);
    if (Number.isSafeInteger(n) && n > 0 && (previous === null || n < previous)) byCommand.set(command, n);
  }
  const all = [...byCommand].map(([command, firstLine]) => ({ command, says: explainCommand(command), firstLine }));
  return { known: all.filter(c => c.says), unknown: all.filter(c => !c.says).length };
}

/** Browse every recognized explanation without changing its evidence or meaning. */
export function commandExplanationPage(known, requested = 0) {
  const size = 8, count = Math.max(1, Math.ceil(known.length / size));
  const index = Math.max(0, Math.min(count - 1, Number.isInteger(requested) ? requested : 0));
  const start = index * size, end = Math.min(known.length, start + size);
  return { index, count, start, end, rows: known.slice(start, end) };
}
