// Signal — log parsing. Every parser turns one raw line into a normalized event
// or returns null. Nothing is guessed silently: each event records the parser
// that produced it and how its timestamp should be trusted.

import { clockGroup } from './query.js';

export const MONTHS = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
const IPV4 = '(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)){3}';
const IPV6 = '(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}|::1';
export const IP_RE = new RegExp(`\\b(?:${IPV4})\\b|(?:${IPV6})`);

/**
 * Timestamps carry a "clock". Events are only compared when their clocks match:
 *  - "abs"   absolute instant (ISO 8601 with zone, web logs, epoch, Windows UTC)
 *  - "local" yearless syslog: month/day/time in an unknown year and zone
 * If the analyst anchors syslog to a year and UTC, "local" becomes "abs".
 */
export function parseTimestamp(text, cfg = {}) {
  let m = text.match(/^\s*(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?)/);
  if (m) {
    const stamp = m[1], zone = m[2], zoned = Boolean(zone);
    const tail = text.slice(m[0].length, m[0].length + 2);
    // Never read a broken offset, seconds or fractional suffix as a shorter valid timestamp.
    if (/^[\w+.:\-]|^,\d/.test(tail)) return null;
    // Date.parse rolls some impossible dates and 24:00 into the following day.
    // Validate the recorded wall date before conversion, not the shifted UTC date.
    const y = +stamp.slice(0, 4), mo = +stamp.slice(5, 7), d = +stamp.slice(8, 10);
    const days = mo === 2 ? (y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0) ? 29 : 28) : [4, 6, 9, 11].includes(mo) ? 30 : 31;
    if (mo < 1 || mo > 12 || d < 1 || d > days || +stamp.slice(11, 13) > 23 || +stamp.slice(14, 16) > 59 || +stamp.slice(17, 19) > 59) return null;
    if (zone && zone !== 'Z' && (+zone.slice(1, 3) > 23 || +zone.slice(-2) > 59)) return null;
    const t = Date.parse(stamp.replace(' ', 'T').replace(/(\.\d{3})\d+/, '$1').replace(/([+-]\d{2})(\d{2})$/, '$1:$2') + (zoned ? '' : 'Z'));
    if (Number.isFinite(t)) return { time: t, clock: zoned ? 'abs' : 'local', len: m[0].length, label: zoned ? 'ISO 8601' : 'ISO 8601 (no zone)' };
  }
  m = text.match(/^\s*(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\b/);
  if (m) {
    const month = MONTHS.indexOf(m[1]); const [d, h, mi, s] = m.slice(2).map(Number);
    const anchored = Number.isInteger(cfg.syslogYear);
    const t = Date.UTC(anchored ? cfg.syslogYear : 2000, month, d, h, mi, s);
    const dt = new Date(t);
    if (dt.getUTCMonth() !== month || dt.getUTCDate() !== d || h > 23 || mi > 59 || s > 59) return null;
    return { time: t, clock: anchored ? 'abs' : 'local', len: m[0].length, label: anchored ? `syslog (anchored ${cfg.syslogYear} UTC)` : 'syslog (no year/zone)' };
  }
  m = text.match(/^\s*(\d{10})(?:\.(\d{1,6}))?\b/);
  if (m) return { time: Number(m[1]) * 1000 + Math.floor(Number('0.' + (m[2] || '0')) * 1000), clock: 'abs', len: m[0].length, label: 'Unix epoch' };
  return null;
}

export function webTime(s) {
  const m = s.match(/^(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/);
  if (!m) return null;
  const mon = MONTHS.indexOf(m[2]); if (mon < 0) return null;
  const t = parseTimestamp(`${m[3]}-${String(mon + 1).padStart(2, '0')}-${m[1]}T${m[4]}:${m[5]}:${m[6]}${m[7]}${m[8]}${m[9]}`);
  return t && { time: t.time, clock: 'abs', label: 'web access (zoned)' };
}

function kv(text) {
  const out = {};
  for (const m of text.matchAll(/([A-Za-z_][\w.]*)=("([^"]*)"|'([^']*)'|[^\s,;]*)/g)) out[m[1].toLowerCase()] = m[3] ?? m[4] ?? m[2];
  return out;
}

const pick = (o, ...keys) => { for (const k of keys) { const v = o[k.toLowerCase()]; if (v !== undefined && v !== '' && v !== '-') return v; } };

// ---------- parsers (order matters: most specific first) ----------
/**
 * Logs with a "#Fields:" line that names the columns: IIS (Microsoft's web server), the Windows Firewall
 * and Amazon CloudFront. A log rotated or pasted without that line is read with the usual columns.
 */
const W3C_HEADING = /^#(?:Software|Version|Date|Start-Date|End-Date|Remark|Time Format|Fields): ?/;
const W3C_USUAL = [
  'date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(user-agent) cs(referer) sc-status sc-substatus sc-win32-status time-taken',
  'date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path',
  'date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid'
].map(s => s.split(' '));
const W3C_IP = /^[\da-fA-F.:]{2,45}(?:%\w+)?$/;
function w3c(line, ctx) {
  if (!/^\d{4}-\d\d-\d\d[ \t]\d\d:\d\d:\d\d[ \t]/.test(line)) return null;
  const cells = line.trimEnd().split(line[10] === '\t' ? '\t' : ' ');
  for (const names of [...(ctx.w3c ? [ctx.w3c] : []), ...W3C_USUAL]) {
    if (names.length !== cells.length) continue;
    const f = Object.fromEntries(names.map((name, i) => [name, cells[i] === '-' ? undefined : cells[i]]));
    const parsedTime = parseTimestamp(`${f.date}T${f.time}Z`), ip = k => f[k] && W3C_IP.test(f[k]) ? f[k].replace(/%.*/, '') : undefined;
    if (!parsedTime) continue;
    const time = parsedTime.time;
    if (/^[A-Z]{3,20}$/.test(f['cs-method'] || '') && ip('c-ip') && /^\d{3}$/.test(f['sc-status'] || '')) {
      const cdn = ['x-edge-location', 'x-edge-result-type', 'x-edge-response-result-type', 'x-edge-detailed-result-type'].some(k => Object.hasOwn(f, k));
      const status = Number(f['sc-status']), agent = f['cs(user-agent)'], query = f['cs-uri-query'];
      const recordedNumber = k => typeof f[k] === 'string' && /^\d+$/.test(f[k]) && Number.isSafeInteger(Number(f[k])) ? Number(f[k]) : undefined;
      const response = cdn ? { edgeLocation: f['x-edge-location'], edgeResult: f['x-edge-result-type'], edgeResponse: f['x-edge-response-result-type'], edgeDetail: f['x-edge-detailed-result-type'] }
        : { substatus: recordedNumber('sc-substatus'), winstatus: recordedNumber('sc-win32-status') };
      // A recorded 000 does not establish that the HTTP request succeeded.
      return { time: { time, clock: 'abs', label: cdn ? 'CloudFront (UTC)' : 'IIS (UTC)' }, host: f['s-computername'], type: 'Web request', category: 'web', outcome: status === 0 ? null : status >= 400 ? 'failure' : 'success',
        src: ip('c-ip'), user: f['cs-username']?.replace(/^.*\\/, ''),
        fields: { service: cdn ? 'cloudfront' : 'iis', method: f['cs-method'], path: (f['cs-uri-stem'] || '/') + (query ? '?' + query : ''), status, bytes: Number(f['sc-bytes']) || undefined, referrer: f['cs(referer)'], agent: cdn ? agent?.replace(/(?:%25|%)20/g, ' ') : agent?.replace(/\+/g, ' '), ...response } };
    }
    if (/^(?:ALLOW|DROP)$/.test(f.action || '') && ip('src-ip') && ip('dst-ip')) {
      const denied = f.action === 'DROP';
      return { time: { time, clock: 'local', label: 'Windows Firewall (no zone)' }, host: undefined, type: denied ? 'Firewall deny' : 'Firewall allow', category: 'network', outcome: denied ? 'failure' : 'success', src: ip('src-ip'),
        fields: { service: 'windows-firewall', dst: ip('dst-ip'), dport: Number(f['dst-port']) || undefined, proto: f.protocol, inbound: f.path === 'RECEIVE' || undefined } };
    }
  }
  return null;
}

/**
 * Cisco IOS: an optional log server's time and name, a sequence number, the device's own time, then %AREA-LEVEL-NAME: message.
 * The whole start has to match, so text inside another program's line can't pass as a router's.
 * Cisco ASA firewalls write different messages, read by asa() below.
 */
const IOS = new RegExp(String.raw`^(?:<\d{1,3}>)?\s*(?:([A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)?)\s+([\w.:-]{0,200}\w)(?:\s*:)?\s+)?`
  + String.raw`(?:\d+:\s*)?(?:([*.]?)([A-Z][a-z]{2})\s+(\d{1,2})\s+(?:(\d{4})\s+)?(\d\d:\d\d:\d\d)(\.\d{1,3})?(?:\s+([A-Z][\w+-]{1,7}))?:\s*)?%(?!ASA|FTD|PIX)([A-Z][A-Z0-9_-]{0,60}-[0-7]-[A-Z0-9_]{1,60}):\s*(.*)$`);
function cisco(line, cfg) {
  const m = line.match(IOS); if (!m) return null;
  const [, received, host, mark, mon, day, year, clock, ms, zone, code, msg] = m, name = code.replace(/^.*-[0-7]-/, '');
  // A full date in UTC beats the log server's yearless one. "*" means the device wasn't sure of its own clock.
  const t = mon && parseTimestamp(`${mon} ${day} ${clock}`, year ? { syslogYear: +year } : cfg);
  const time = t && { ...t, time: t.time + Math.round(Number(ms || 0) * 1000), ...(year && { clock: /^(UTC|GMT)$/.test(zone || '') && mark !== '*' ? 'abs' : 'local', label: `Cisco (${zone || 'no zone'})` }) };
  const base = { fields: { action: code }, ...(host && { host }), time: time && (time.clock === 'abs' || !host) ? time : received ? parseTimestamp(received, cfg) : null };
  const event = (type, category, outcome, more = {}, fields = {}) => ({ ...base, type, category, outcome, ...more, fields: { ...base.fields, ...fields } });
  const from = ip => ip && ip !== '0.0.0.0' ? ip : undefined; // the console port has no address
  let p;
  if (/^LOGIN_(FAILED|SUCCESS)$/.test(name) && (p = msg.match(/^Login \w+ \[user: ?(.{0,200})\] ?\[Source: ?([\da-fA-F.:]+)\]/))) { // greedy: a typed name can't add its own Source
    const ok = name === 'LOGIN_SUCCESS';
    return event(ok ? 'Successful login' : 'Failed login', 'auth', ok ? 'success' : 'failure', { user: p[1].trim() || undefined, src: from(p[2]) });
  }
  if (name === 'CFGLOG_LOGGEDCMD' && (p = msg.match(/^User: ?(.*?)\s{1,4}logged command: ?(.*)$/))) {
    const command = p[2].replace(/^!exec: ?/, '').trim(), account = command.match(/^username (\S+)/)?.[1], level = command.match(/\bprivilege (\d+)/)?.[1];
    return account ? event('Router account changed', 'account', null, { user: p[1] }, { command, target: account, people: [account], group: level === '15' ? 'full admin' : undefined })
      : event('Router command', 'priv', null, { user: p[1] }, { command });
  }
  if (name === 'CONFIG_I' && (p = msg.match(/^Configured from \S+ by (.+?)(?: on (\S+)(?: \(([\da-fA-F.:]+)\))?)?$/))) return event('Router settings changed', 'system', null, { user: p[1], src: from(p[3]) });
  if (name === 'LOGGINGHOST_STARTSTOP' && /\bstopped\b/.test(msg)) return event('Router logging stopped', 'defense', null, {}, { dst: msg.match(/host (\S+)/)?.[1] });
  if (/^IPACCESSLOG/.test(name) && (p = msg.match(/^list (\S+) (denied|permitted) (?:(\S+) )?(\d+\.\d+\.\d+\.\d+)(?:\((\d+)\))?(?: \([^)]*\))?(?: -> (\d+\.\d+\.\d+\.\d+)(?:\((\d+)\))?)?/))) {
    const denied = p[2] === 'denied';
    return event(denied ? 'Firewall deny' : 'Firewall allow', 'network', denied ? 'failure' : 'success', { src: p[4] }, { list: p[1], proto: p[3], dst: p[6], dport: Number(p[7]) || undefined });
  }
  return event('Other Cisco event', 'system', null, {}, { message: msg });
}

/**
 * Cisco ASA firewalls: an optional log server's time and name, the firewall's own time and name, then %ASA-LEVEL-NUMBER: message.
 * Most ASAs write no time zone, so their own time is "local".
 */
const ASA_NAME = String.raw`[\w.:-]{0,200}\w`, ADDR = String.raw`[\da-fA-F.:]{2,45}`;
const ASA = new RegExp(String.raw`^(?:<\d{1,3}>)?\s*(?:([A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)?)(?:\s{1,4}local\d\.\w+)?(?:\s{1,4}(?![A-Z][a-z]{2}\s+\d{1,2} \d{4} )(${ASA_NAME}))?(?:\s{0,4}:)?\s{1,4})?`
  + String.raw`(?:([A-Z][a-z]{2})\s+(\d{1,2}) (\d{4}) (\d\d:\d\d:\d\d)(?: ([A-Z]{3,5})(?=\s{0,4}:|\s{1,4}\S{1,200}\s{0,4}:))?(?:\s{1,4}(?!%)(${ASA_NAME}))?\s{0,4}:?\s{1,4})?%(?:ASA|FTD)-(?:[a-z]+-)?[0-7]-(\d{6}):?\s*(.*)$`);
const ASA_LINE = Object.fromEntries(Object.entries({
  admin: String.raw`^Login (denied|permitted) from (?:serial|(${ADDR})\/\d+) to \S+ for user ["'\\]*(.*?)["'\\]*\s*$`,
  // Greedy: a typed name can't add its own address, because the last one counts.
  refused: String.raw`^AAA user authentication Rejected ?: reason = [^:]*: (?:local database|server = \S+) ?: user ?= ?(.*?)(?: ?: user IP ?= ?(${ADDR}))?\s*$`,
  vpn: String.raw`^Group <?(?:.*?)>? User <?(.*[^>\s])>? IP <?(${ADDR})>? (?:AnyConnect|WebVPN|SVC|Secure Client)\b.* session started\.?\s*$`,
  given: String.raw`^Group <?(?:.*?)>? User <?(.*[^>\s])>? IP <?(${ADDR})>? IPv4 Address <?([\d.]+)>? .*assigned to session\s*$`,
  left: String.raw`^Group = .*?, Username = (.*), IP = (${ADDR}), Session disconnected\.`,
  ran: String.raw`^User '(.*?)', running '.*?' from IP (${ADDR}), executed '(.*)'\s*$`,
  did: String.raw`^User '(.*?)' executed the '(.*)' command\.?\s*$`,
  locked: String.raw`^User '(.*)' locked out on exceeding`,
  added: String.raw`^New user added to local dbase: Uname: (\S+) Priv: (\d+)`,
  deny: String.raw`^Deny (?:inbound )?(\S+) (?:\(no connection\) )?src [^:\s]+:(${ADDR})(?:\/(\d+))?.{0,200}? dst [^:\s]+:(${ADDR})(?:\/(\d+))?(?=[\s(]|$)`,
  denied: String.raw`^(?:Inbound (\S+) connection denied|Deny inbound (\S+)) from (${ADDR})\/\d+ to (${ADDR})\/(\d+)`,
  list: String.raw`^access-list (\S+) (denied|permitted) (\S+) [^\/\s]+\/(${ADDR})\(\d+\).{0,200}? -> [^\/\s]+\/(${ADDR})\((\d+)\)`,
  built: String.raw`^Built (inbound|outbound) (?:Probe )?(\S+) connection \d+ for [^:\s]+:(${ADDR})\/(\d+).{0,300}? to [^:\s]+:(${ADDR})\/(\d+)`
}).map(([k, v]) => [k, new RegExp(v)]));
function asa(line, cfg, ctx) {
  const m = line.match(ASA); if (!m) return null;
  const [, received, relay, mon, day, year, clock, zone, named, code, msg] = m, utc = /^(UTC|GMT)$/.test(zone || '');
  const own = mon && parseTimestamp(`${mon} ${day} ${clock}`, { syslogYear: +year }), got = received && parseTimestamp(received, cfg);
  const time = own && (utc || got?.clock !== 'abs') ? { ...own, clock: utc ? 'abs' : 'local', label: `Cisco ASA (${zone || 'no zone'})` } : got || null;
  const host = named || relay, action = `ASA-${code}`;
  // An address the VPN gave someone stays theirs until they disconnect.
  const inside = ctx.asaVpn ??= new Map();
  const event = (type, category, outcome, more = {}, fields = {}) => ({ time, ...(host && { host }), type, category, outcome, ...more, fields: { action, ...(inside.has(more.src) && { vpn: true }), ...fields } });
  const from = ip => ip && ip !== '0.0.0.0' ? ip : undefined, name = u => /^\**$/.test(u.trim()) ? undefined : u.trim(); // the ASA hides names it doesn't know
  // An ASA message is never this long. A made-up one could take minutes to match, so it's only listed.
  const is = (kind, ...codes) => codes.includes(code) && msg.length <= 2000 ? msg.match(ASA_LINE[kind]) : null;
  const allow = (src, dst, dport, more) => event('Firewall allow', 'network', 'success', { src }, { dst, dport: Number(dport) || undefined, ...more });
  const deny = (src, dst, dport, more) => event('Firewall deny', 'network', 'failure', { src }, { dst, dport: Number(dport) || undefined, ...more });
  let p;
  if ((p = is('refused', '113005', '113015'))) { ctx.asaRefused = { src: p[2], host, time: time?.time }; return event('Failed login', 'auth', 'failure', { user: name(p[1]), src: from(p[2]) }); }
  if ((p = is('admin', '605004', '605005'))) {
    if (p[1] === 'permitted') return event('Successful login', 'auth', 'success', { user: name(p[3]), src: from(p[2]) }, { method: 'admin' });
    // One wrong admin password writes two lines. The second one isn't another try.
    const last = ctx.asaRefused; ctx.asaRefused = null;
    const again = last?.src && last.src === p[2] && last.host === host && Math.abs(last.time - time?.time) <= 2000;
    return event(again ? 'Failed login closed' : 'Failed login', 'auth', again ? null : 'failure', { user: name(p[3]), src: from(p[2]) });
  }
  if ((p = is('vpn', '113039', '716001'))) return event('Successful login', 'auth', 'success', { user: name(p[1]), src: from(p[2]) }, { method: 'VPN' });
  if ((p = is('given', '722051'))) { inside.set(p[3], `${p[1]} ${p[2]}`); return event('VPN address given', 'system', null, { user: name(p[1]), src: from(p[2]) }, { address: p[3] }); }
  if ((p = is('left', '113019'))) { for (const [ip, who] of inside) if (who === `${p[1]} ${p[2]}`) inside.delete(ip); return event('Session closed', 'auth', null, { user: name(p[1]), src: from(p[2]) }); }
  if ((p = is('locked', '113006'))) return event('Account locked out', 'auth', 'failure', { user: name(p[1]) });
  if ((p = is('added', '502101'))) return event('Account created', 'account', null, { user: p[1] }, { group: p[2] === '15' ? 'full admin' : undefined });
  if ((p = is('ran', '111010') || is('did', '111008'))) {
    const [command, src] = p[3] !== undefined ? [p[3].trim(), from(p[2])] : [p[2].trim()], account = command.match(/^username (\S+) (?!attributes)/)?.[1];
    return account ? event('Firewall account changed', 'account', null, { user: p[1], src }, { command, target: account, people: [account], group: /\bprivilege 15\b/.test(command) ? 'full admin' : undefined })
      : event('Firewall command', 'priv', null, { user: p[1], src }, { command });
  }
  if ((p = is('deny', '106023', '106014', '106010'))) return deny(p[2], p[4], p[5], { proto: p[1] });
  if ((p = is('denied', '106001', '106006', '106007'))) return deny(p[3], p[4], p[5], { proto: p[1] || p[2] });
  if ((p = is('list', '106100'))) return (p[2] === 'denied' ? deny : allow)(p[4], p[5], p[6], { list: p[1], proto: p[3] });
  // The outside address comes first either way. "outbound" means the second one started it.
  if ((p = is('built', '302013', '302015'))) return p[1] === 'inbound' ? allow(p[3], p[5], p[6], { proto: p[2], inbound: true }) : allow(p[5], p[3], p[4], { proto: p[2] });
  return event('Other Cisco event', 'system', null, {}, { message: msg });
}

const CT_IAM = { CreateUser: 'Cloud user created', CreateLoginProfile: 'Console password set', UpdateLoginProfile: 'Console password set', CreateAccessKey: 'Access key created',
  AttachUserPolicy: 'Policy attached', PutUserPolicy: 'Policy attached', AttachRolePolicy: 'Policy attached', PutRolePolicy: 'Policy attached', AddUserToGroup: 'Added to group',
  CreateRole: 'Role created', UpdateAssumeRolePolicy: 'Role trust changed', DeactivateMFADevice: 'MFA removed', DeleteVirtualMFADevice: 'MFA removed' };
const CT_LOGGING = /^(StopLogging|DeleteTrail|UpdateTrail|PutEventSelectors|DeleteFlowLogs|DeleteDetector|DisableSecurityHub|DeleteConfigurationRecorder|StopConfigurationRecorder)$/;
const asList = v => Array.isArray(v) ? v : v == null ? [] : [v];
/** What an AWS call opened to everyone on the internet, or closed again. Null for anything narrower. */
function cloudExposure(name, req) {
  const target = String(req.bucketName || req.snapshotId || req.dBSnapshotIdentifier || req.groupId || req.groupName || '');
  if (name === 'PutBucketPolicy') {
    let policy = req.bucketPolicy; if (typeof policy === 'string') try { policy = JSON.parse(policy); } catch { return null; }
    // A condition can limit a "*" rule to a company network, so only rules without one count.
    return asList(policy?.Statement).some(s => s?.Effect === 'Allow' && !s.Condition && (s.Principal === '*' || asList(s.Principal?.AWS).includes('*'))) ? { type: 'Cloud files made public', target } : null;
  }
  if (name === 'PutBucketAcl') {
    const grants = asList(req.AccessControlPolicy?.AccessControlList?.Grant).map(g => String(g?.Grantee?.URI || ''));
    return asList(req['x-amz-acl']).some(a => /^public-read/.test(a)) || grants.some(u => u.endsWith('/global/AllUsers')) ? { type: 'Cloud files made public', target } : null;
  }
  if (name === 'ModifySnapshotAttribute') return asList(req.createVolumePermission?.add?.items).some(i => i?.group === 'all') ? { type: 'Cloud files made public', target } : null;
  if (name === 'ModifyDBSnapshotAttribute') return asList(req.valuesToAdd).includes('all') ? { type: 'Cloud files made public', target } : null;
  if (name === 'DeleteBucketPublicAccessBlock') return { type: 'Public access block removed', target };
  if (name === 'PutBucketPublicAccessBlock') {
    const c = req.PublicAccessBlockConfiguration || {}, flags = ['BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets'].map(k => String(c[k]));
    return flags.every(v => v === 'true') ? { type: 'Public access blocked', target } :
      flags.some(v => v === 'false') ? { type: 'Public access block removed', target } : null;
  }
  if (name === 'AuthorizeSecurityGroupIngress') {
    const ports = asList(req.ipPermissions?.items).filter(r => /^(tcp|udp|6|17|-1)$/.test(String(r?.ipProtocol)) && (asList(r.ipRanges?.items).some(x => x?.cidrIp === '0.0.0.0/0') || asList(r.ipv6Ranges?.items).some(x => x?.cidrIpv6 === '::/0')))
      .map(r => String(r.ipProtocol) === '-1' || r.fromPort == null ? '0-65535' : r.fromPort === (r.toPort ?? r.fromPort) ? String(r.fromPort) : `${r.fromPort}-${r.toPort}`);
    return ports.length ? { type: 'Cloud firewall opened', target, ports } : null;
  }
  return null;
}
/** AWS CloudTrail record (one JSON object per line, e.g. from `jq -c '.Records[]'`). */
function cloudTrail(o, f, time) {
  const name = String(f.eventname), err = f.errorcode ? String(f.errorcode) : f.errormessage ? String(f.errormessage) : '';
  const actor = f['useridentity.type'] === 'Root' ? 'root' : /^anonymous/i.test(String(f['useridentity.accountid'] || '')) ? 'anonymous' : String(f['useridentity.username'] || f['useridentity.sessioncontext.sessionissuer.username'] || String(f['useridentity.arn'] || '').split(/[/:]/).pop() || 'unknown');
  const fields = { action: name, service: String(f.eventsource).replace('.amazonaws.com', ''), region: f.awsregion, error: err || undefined, agent: f.useragent, arn: f['useridentity.arn'], keyId: f['useridentity.accesskeyid'] };
  const base = { time, src: f.sourceipaddress && String(f.sourceipaddress), user: actor, fields };
  if (name === 'ConsoleLogin') { const ok = String(f['responseelements.consolelogin'] || '') === 'Success' && !err;
    return { ...base, category: 'auth', outcome: ok ? 'success' : 'failure', type: ok ? 'Successful login' : 'Failed login', fields: { ...fields, mfa: f['additionaleventdata.mfaused'] } }; }
  if (err && /AccessDenied|Unauthorized|Forbidden/i.test(err)) return { ...base, category: 'cloud', outcome: 'failure', type: 'Cloud API denied' };
  if (CT_LOGGING.test(name)) return { ...base, category: 'defense', outcome: 'success', type: 'Cloud logging disabled', fields: { ...fields, target: f['requestparameters.name'] } };
  const opened = err ? null : cloudExposure(name, o.requestParameters || {});
  const storageAccount = /^\d{12}$/.test(String(f.recipientaccountid || '')) ? String(f.recipientaccountid) : undefined;
  if (opened) {
    const storage = ['Cloud files made public','Public access blocked','Public access block removed'].includes(opened.type);
    return { ...base, category: 'cloud', outcome: 'success', type: opened.type, fields: { ...fields, target: opened.target || undefined, ports: opened.ports,
      ...(storage ? { storageAccount, ...(opened.type === 'Cloud files made public' ? { storageAudience: 'anonymous' } : {}) } : {}) } };
  }
  if (CT_IAM[name]) return { ...base, category: 'account', outcome: err ? 'failure' : 'success', type: CT_IAM[name],
    fields: { ...fields, target: String(f['requestparameters.username'] || f['requestparameters.rolename'] || actor), group: f['requestparameters.policyarn'] ? String(f['requestparameters.policyarn']).split('/').pop() : f['requestparameters.groupname'] } };
  if (/^(GetObject|GetSecretValue|GetParameter|CopyObject|CreateSnapshot|ModifySnapshotAttribute)$/.test(name)) return { ...base, category: 'data', outcome: err ? 'failure' : 'success', type: err ? 'File access failed' : 'File accessed',
    fields: { ...fields, path: [f['requestparameters.bucketname'], f['requestparameters.key'] || f['requestparameters.secretid'] || f['requestparameters.name']].filter(Boolean).join('/'),
      ...(name === 'GetObject' && fields.service === 's3' ? { storageAccount, storageTarget: typeof f['requestparameters.bucketname'] === 'string' && typeof f['requestparameters.key'] === 'string' && f['requestparameters.key'] ? f['requestparameters.bucketname'] : undefined, storageAnonymous: f['useridentity.accountid'] === 'ANONYMOUS_PRINCIPAL' && f['useridentity.type'] === 'AWSAccount' } : {}) } };
  return { ...base, category: 'cloud', outcome: err ? 'failure' : 'success', type: 'Cloud API call' };
}

/**
 * Google Cloud audit record (a Cloud Logging entry with an AuditLog inside).
 * Google writes some callers as words such as "private" instead of an address, so those get no source.
 */
const GC_FILES = /^(storage|compute|bigquery)$/, GC_ANYONE = /^all(Authenticated)?Users$/;
function googleCloud(o, time) {
  const p = o.protoPayload, req = p.request || {}, who = p.authenticationInfo || {}, rawCode = p.status?.code;
  // Cloud AuditLog omits the status code for success. A malformed explicit
  // code must not become success through Number(...) || 0.
  const code = rawCode === undefined ? 0 : (typeof rawCode === 'number' || typeof rawCode === 'string' && /^\d+$/.test(rawCode.trim())) ? Number(rawCode) : NaN;
  const knownStatus=Number.isSafeInteger(code)&&code>=0;
  const service = String(p.serviceName).replace('.googleapis.com', ''), method = String(p.methodName), call = method.split('.').pop();
  const action = /^google\./.test(method) ? call : method.replace(/^(v\d\w*|alpha|beta)\./, ''), resource = String(p.resourceName || '');
  const [, bucket, object] = resource.match(/^projects\/_\/buckets\/([^/]+)(?:\/objects\/(.+))?$/) || [], store = bucket || resource || undefined;
  const storageProject = typeof o.resource?.labels?.project_id === 'string' && o.resource.labels.project_id || String(o.logName || '').match(/^projects\/([^/]+)\/logs\//)?.[1];
  const ip = String(p.requestMetadata?.callerIp || '');
  const fields = { action, service, cloud: 'Google Cloud', project: o.resource?.labels?.project_id, target: store, error: code ? p.status.message || String(code) : undefined, agent: p.requestMetadata?.callerSuppliedUserAgent, keyId: who.serviceAccountKeyName ? String(who.serviceAccountKeyName).split('/').pop() : undefined,
    // Every account named in the record, so exports can hide them all.
    people: [...new Set([...(JSON.stringify(p).match(EMAIL) || []), req.account_id].filter(Boolean).map(String))] };
  const base = { time, src: new RegExp(`^(?:${IPV4}|[0-9a-fA-F]*:[0-9a-fA-F:.]+)$`).test(ip) ? ip : undefined, user: String(who.principalEmail || who.principalSubject || 'unknown'), outcome: !knownStatus ? null : code ? 'failure' : 'success', fields };
  const event = (category, type, more) => ({ ...base, category, type, fields: { ...fields, ...more } });
  if (!knownStatus) return event('cloud','Cloud API call');
  if (service === 'login' && /^login(Success|Failure)$/.test(call)) return { ...event('auth', call === 'loginSuccess' ? 'Successful login' : 'Failed login'), outcome: call === 'loginSuccess' ? 'success' : 'failure' };
  if (code) return event('cloud', code === 7 || code === 16 ? 'Cloud API denied' : 'Cloud API call');
  const delta = p.serviceData?.policyDelta || {}, changes = asList(delta.bindingDeltas).filter(d => d?.member);
  if ((service === 'logging' && (/^(DeleteSink|CreateExclusion|DeleteBucket)$/.test(call) || (call === 'UpdateSink' && req.sink?.disabled === true))) || asList(delta.auditConfigDeltas).some(d => d?.action === 'REMOVE'))
    return event('defense', 'Cloud logging disabled', { target: resource.split('/').pop() || undefined });
  if (changes.length) {
    // Only explicit unconditional broad grants count. An authenticated
    // audience is not anonymous access, and one removed binding cannot
    // establish that all public access (including inherited) was stopped.
    const audience = act => { const members = changes.filter(d => d.action === act && GC_ANYONE.test(d.member) && !d.condition).map(d => d.member);
      return members.includes('allUsers') ? (members.includes('allAuthenticatedUsers') ? 'both' : 'anonymous') : members.includes('allAuthenticatedUsers') ? 'authenticated' : null; };
    if (GC_FILES.test(service) && audience('ADD')) return event('cloud', 'Cloud files made public', { storageAudience: audience('ADD'), storageProject });
    if (GC_FILES.test(service) && audience('REMOVE')) return event('cloud', 'Public access grant removed', { storageAudience: audience('REMOVE'), storageProject });
    const given = changes.filter(d => d.action === 'ADD' && !GC_ANYONE.test(d.member));
    if (given.length) return event('account', 'Policy attached', { target: String(given[0].member).replace(/^\w+:/, ''), group: [...new Set(given.map(d => d.role))].join(', ') });
  }
  if (service === 'iam' && /^CreateServiceAccount(Key)?$/.test(call)) {
    const robot = [p.response?.email, p.response?.name, req.name, resource].map(x => String(x || '').match(/[\w.-]+@[\w.-]+/)?.[0]).find(Boolean) || req.account_id;
    return event('account', call === 'CreateServiceAccount' ? 'Cloud user created' : 'Access key created', { target: robot || base.user });
  }
  if (service === 'compute' && /\.firewalls\.(insert|patch|update)$/.test(method) && !/^egress$/i.test(req.direction || '') && req.disabled !== true && asList(req.sourceRanges).some(r => r === '0.0.0.0/0' || r === '::/0')) {
    const ports = asList(req.alloweds || req.allowed).filter(a => /^(tcp|udp|all|6|17)$/i.test(String(a?.IPProtocol))).flatMap(a => a.ports?.length ? asList(a.ports).map(String) : ['0-65535']);
    if (ports.length) return event('cloud', 'Cloud firewall opened', { target: req.name || resource.split('/').pop(), ports });
  }
  if (method === 'storage.objects.get' || (service === 'secretmanager' && call === 'AccessSecretVersion')) return event('data', 'File accessed', { path: object ? `${bucket}/${object}` : store, ...(method === 'storage.objects.get' ? { storageProject, storageTarget: object ? bucket : undefined, storageAnonymous: who.principalEmail === 'anonymous' || who.principalSubject === 'anonymous' } : {}) });
  return event('cloud', 'Cloud API call');
}

/** Kubernetes API server audit event (audit.k8s.io, one JSON object per line). */
function k8sAudit(o, f, time) {
  const verb = String(f.verb || ''), res = String(f['objectref.resource'] || ''), sub = f['objectref.subresource'] ? String(f['objectref.subresource']) : '';
  const ns = f['objectref.namespace'] ? String(f['objectref.namespace']) : '', name = f['objectref.name'] ? String(f['objectref.name']) : '';
  const code = Number(f['responsestatus.code']) || 0, user = String(f['user.username'] || 'unknown');
  const src = Array.isArray(o.sourceIPs) ? o.sourceIPs[0] : f.sourceips;
  const action = `${verb} ${res}${sub ? '/' + sub : ''}`;
  const path = [ns, res, name].filter(Boolean).join('/');
  const fields = { action, service: 'kubernetes', path, status: code, agent: f.useragent, namespace: ns || undefined };
  const base = { time, src: src && String(src), user, fields, outcome: code >= 400 ? 'failure' : 'success' };
  if (code === 401 || code === 403) return { ...base, category: 'cloud', type: 'Kubernetes API denied' };
  if (res === 'pods' && (sub === 'exec' || sub === 'attach')) {
    const cmd = [...String(f.requesturi || '').matchAll(/[?&]command=([^&]*)/g)].map(m => { try { return decodeURIComponent(m[1].replace(/\+/g, ' ')); } catch { return m[1]; } }).join(' ');
    return { ...base, category: 'priv', type: 'Container exec', fields: { ...fields, command: cmd || sub, pod: path } };
  }
  if (/^(create|update|patch)$/.test(verb) && /^(clusterrolebindings|rolebindings)$/.test(res)) {
    const ro = o.requestObject || {}, subj = (ro.subjects || []).map(s => s.namespace ? `system:serviceaccount:${s.namespace}:${s.name}` : s.name);
    return { ...base, category: 'account', type: 'Role binding created', fields: { ...fields, target: subj[0] || name || user, group: ro.roleRef?.name } };
  }
  if (verb === 'create' && res === 'pods') {
    const spec = o.requestObject?.spec || {}, cs = [...(spec.containers || []), ...(spec.initContainers || [])];
    const risky = [cs.some(c => c.securityContext?.privileged) && 'privileged container', spec.hostPID && 'hostPID', spec.hostNetwork && 'hostNetwork',
      (spec.volumes || []).some(v => v.hostPath) && `hostPath ${(spec.volumes || []).filter(v => v.hostPath).map(v => v.hostPath.path).join(', ')}`].filter(Boolean);
    return { ...base, category: risky.length ? 'priv' : 'cloud', type: risky.length ? 'Privileged pod created' : 'Kubernetes API call', fields: { ...fields, risky, image: cs.map(c => c.image).join(', ') } };
  }
  if (res === 'secrets' && /^(get|list|watch)$/.test(verb)) return { ...base, category: 'data', type: 'File accessed', fields: { ...fields, path: ns ? path : `all namespaces/secrets${name ? '/' + name : ''}` } };
  return { ...base, category: 'cloud', type: 'Kubernetes API call' };
}

/**
 * Microsoft 365 audit record (the AuditData JSON from Purview or Search-UnifiedAuditLog).
 * CreationTime is always UTC, although it's written without a zone.
 */
const EMAIL = /[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+/g;
function microsoft365(o, f, cfg) {
  const action = String(o.Operation).replace(/\.$/, ''), stamp = String(o.CreationTime), failed = /^(false|fail)/i.test(String(o.ResultStatus ?? ''));
  const t = parseTimestamp(/(Z|[+-]\d{2}:?\d{2})$/.test(stamp) ? stamp : stamp + 'Z', cfg);
  // Addresses can carry a port: 203.0.113.9:51234 or [2001:db8::1]:51234.
  const ip = String(o.ClientIP || o.ActorIpAddress || o.ClientIPAddress || '').replace(/^\[(.+)\](?::\d+)?$/, '$1').replace(/^::ffff:(?=\d+\.)/i, '').replace(/^(\d+\.\d+\.\d+\.\d+):\d+$/, '$1');
  const fields = { action, service: 'microsoft365', workload: o.Workload, agent: f.useragent };
  const base = { time: t && { ...t, label: 'Microsoft 365 (UTC)' }, src: ip || undefined, user: o.UserId ? String(o.UserId) : undefined, outcome: failed ? 'failure' : 'success', fields };
  const target = o.ObjectId ? String(o.ObjectId) : undefined;
  if (action === 'UserLoggedIn') return { ...base, category: 'auth', type: failed ? 'Failed login' : 'Successful login' };
  // "Interrupt" means the password was right and Microsoft asked for something more, such as MFA.
  if (action === 'UserLoginFailed') return /interrupt/i.test(String(o.LogonError || '')) ? { ...base, category: 'auth', outcome: null, type: 'Authentication', fields: { ...fields, error: o.LogonError } }
    : { ...base, category: 'auth', outcome: 'failure', type: 'Failed login', fields: { ...fields, error: o.LogonError } };
  const p = {}; for (const x of Array.isArray(o.Parameters) ? o.Parameters : []) if (x?.Name) p[x.Name] = String(x.Value ?? '');
  if (/^(New|Set)-InboxRule$|^Set-Mailbox$/.test(action)) {
    const forwardTo = [...new Set(['ForwardTo', 'ForwardAsAttachmentTo', 'RedirectTo', 'ForwardingSmtpAddress', 'ForwardingAddress'].flatMap(k => (p[k] || '').replace(/smtp:/gi, ' ').match(EMAIL) || []))];
    if (action !== 'Set-Mailbox' || forwardTo.length) return { ...base, category: 'cloud', type: action === 'Set-Mailbox' ? 'Mail forwarding set' : 'Inbox rule set', fields: { ...fields, rule: p.Name || undefined, forwardTo: forwardTo.length ? forwardTo : undefined,
      moveTo: p.MoveToFolder ? p.MoveToFolder.split(/[\\/:]/).pop() : undefined, deletes: /^true$/i.test(p.DeleteMessage || '') || undefined,
      words: [p.SubjectContainsWords, p.SubjectOrBodyContainsWords, p.BodyContainsWords].filter(Boolean).join(';').split(/\s*[;,]\s*/).filter(Boolean).join(', ') || undefined } };
  }
  if (action === 'User registered security info' && !failed) return { ...base, category: 'account', type: 'MFA device registered' };
  if (action === 'Add user') return { ...base, category: 'account', type: 'Cloud user created', fields: { ...fields, target } };
  if (action === 'Set-AdminAuditLogConfig' && /^false$/i.test(p.UnifiedAuditLogIngestionEnabled || '') && !failed) return { ...base, category: 'defense', type: 'Cloud logging disabled' };
  if (/^File(Downloaded|SyncDownloadedFull|Accessed)$/.test(action)) return { ...base, category: 'data', type: 'File accessed', fields: { ...fields, path: [o.SourceRelativeUrl, o.SourceFileName].filter(Boolean).join('/') || target } };
  return { ...base, category: 'cloud', type: 'Microsoft 365 activity', fields: { ...fields, target } };
}

/** Where a sign-in service says an address is: `{ place: 'Lyon, France', at: [lat, lon] }`, leaving out what it doesn't know. */
const countries = new Intl.DisplayNames(['en'], { type: 'region' });
function whereabouts(city, country, lat, lon) {
  const text = v => v == null || typeof v === 'object' ? '' : String(v).trim(), num = v => text(v) === '' ? NaN : Number(v);
  const land = /^[A-Z]{2}$/.test(text(country)) ? countries.of(text(country)) : text(country), at = [num(lat), num(lon)];
  return { place: [text(city), land].filter(Boolean).join(', ') || undefined,
    // 0,0 is open sea: it means "unknown".
    at: Math.abs(at[0]) <= 90 && Math.abs(at[1]) <= 180 && (at[0] || at[1]) ? at : undefined };
}

/**
 * Microsoft Entra sign-in or audit record, from the admin center, Microsoft Graph or Azure Monitor
 * (which wraps the same record in `properties`). Null when it isn't one.
 */
// The password was right and Microsoft asked for something more, such as MFA. Not a wrong password.
const ENTRA_ASKED = new Set([16000, 50058, 50072, 50074, 50076, 50079, 50097, 50125, 50140, 50158, 50203, 65001]);
function entra(o, cfg) {
  const p = o.properties && /^(\w*SignInLogs|AuditLogs)$/i.test(String(o.category)) ? o.properties : o;
  const text = v => v == null || typeof v === 'object' ? undefined : String(v);
  if (p.createdDateTime && p.userPrincipalName && p.status && typeof p.status === 'object') {
    const rawCode = p.status.errorCode, code = typeof rawCode === 'number' || typeof rawCode === 'string' && /^\d+$/.test(rawCode.trim()) ? Number(rawCode) : NaN;
    const why = text(p.status.failureReason);
    const base = { time: parseTimestamp(String(p.createdDateTime), cfg), src: text(p.ipAddress), user: String(p.userPrincipalName), category: 'auth', outcome: null,
      fields: { action: 'Sign-in', service: 'microsoft365', app: text(p.appDisplayName), agent: text(p.userAgent), ...whereabouts(p.location?.city, p.location?.countryOrRegion, p.location?.geoCoordinates?.latitude, p.location?.geoCoordinates?.longitude), people: [text(p.userDisplayName)].filter(Boolean), error: code ? why : undefined } };
    if (!Number.isSafeInteger(code) || code < 0) return { ...base, type: 'Authentication' };
    if (code === 0) return { ...base, outcome: 'success', type: 'Successful login' };
    if (code === 500121) return { ...base, type: /declined|denied/i.test(text(p.status.additionalDetails) || '') ? 'Sign-in prompt refused' : 'Authentication' };
    if (ENTRA_ASKED.has(code)) return { ...base, type: 'Authentication' };
    if (code === 53003) return { ...base, type: 'Sign-in blocked by policy' }; // Conditional Access steps in after the password
    return { ...base, outcome: 'failure', type: code === 50053 ? 'Account locked out' : 'Failed login' };
  }
  if (!p.activityDisplayName || !p.activityDateTime) return null;
  const action = String(p.activityDisplayName), by = p.initiatedBy?.user, failed = /^fail/i.test(String(p.result ?? ''));
  const targets = Array.isArray(p.targetResources) ? p.targetResources.filter(t => t && typeof t === 'object') : [];
  const person = targets.find(t => t.userPrincipalName), app = targets.find(t => t.type === 'ServicePrincipal');
  // Entra writes values as JSON inside a string: "\"Global Administrator\"".
  const changed = name => { for (const t of targets) for (const m of Array.isArray(t.modifiedProperties) ? t.modifiedProperties : []) if (m?.displayName === name) return String(m.newValue ?? '').replace(/^"|"$/g, ''); return ''; };
  const user = text(by?.userPrincipalName) || text(p.initiatedBy?.app?.displayName), target = text(person?.userPrincipalName) || text(targets[0]?.displayName);
  const fields = { action, service: 'microsoft365', workload: 'Microsoft Entra', target, people: [by?.displayName, person?.displayName, person?.userPrincipalName].map(text).filter(Boolean) };
  const base = { time: parseTimestamp(String(p.activityDateTime), cfg), src: text(by?.ipAddress), user, outcome: failed ? 'failure' : 'success', fields };
  if (!failed) {
    if (action === 'Consent to application') {
      const grant = changed('ConsentAction.Permissions').split('=>').pop();
      return { ...base, category: 'cloud', type: 'App given access', fields: { ...fields, app: text(app?.displayName), scopes: [...new Set([...grant.matchAll(/Scope: ([^,\]]*)/g)].flatMap(m => m[1].trim().split(/\s+/)).filter(Boolean))],
        everyone: /ConsentType: AllPrincipals/.test(grant) || /^true$/i.test(changed('ConsentContext.OnBehalfOfAll')) || undefined } };
    }
    if (/registered (all required )?security info$/i.test(action)) return { ...base, category: 'account', type: 'MFA device registered', user: text(person?.userPrincipalName) || user };
    if (action === 'Add user') return { ...base, category: 'account', type: 'Cloud user created' };
    if (/^Add (eligible )?member to role\b/.test(action) && person) return { ...base, category: 'account', type: 'Policy attached', fields: { ...fields, group: changed('Role.DisplayName') || 'administrator' } };
  }
  return { ...base, category: 'cloud', type: 'Microsoft 365 activity' };
}

/** Okta System Log event (one JSON object per line, or the list its API returns). */
const OKTA = {
  'user.mfa.okta_verify.deny_push': ['auth', 'Sign-in prompt refused'], 'system.push.send_factor_verify_push': ['auth', 'Sign-in prompt sent'],
  'user.session.end': ['auth', 'Session closed'], 'user.mfa.factor.activate': ['account', 'MFA device registered'], 'user.lifecycle.create': ['account', 'Cloud user created'],
  'user.account.privilege.grant': ['account', 'Policy attached'], 'system.api_token.create': ['account', 'Access key created'],
  'system.log_stream.lifecycle.deactivate': ['defense', 'Cloud logging disabled'], 'system.log_stream.lifecycle.delete': ['defense', 'Cloud logging disabled']
};
function okta(o, f, time) {
  const action = String(o.eventType), person = x => x && /^user$/i.test(String(x.type)) && x.alternateId && x.alternateId !== 'unknown' ? String(x.alternateId) : undefined;
  const targets = Array.isArray(o.target) ? o.target.filter(t => t && typeof t === 'object') : [], targetUser = targets.map(person).find(Boolean);
  const result = String(f['outcome.result'] ?? ''), failed = /^(failure|deny)$/i.test(result), succeeded = /^success$/i.test(result), src = f['client.ipaddress'] && String(f['client.ipaddress']);
  // Okta itself is the actor in some records. The person is then the target.
  const user = person(o.actor) || targetUser || (f['actor.alternateid'] && String(f['actor.alternateid']));
  const fields = { action, service: 'okta', message: o.displayMessage ? String(o.displayMessage) : undefined, reason: f['outcome.reason'] ? String(f['outcome.reason']) : undefined, factor: f['debugcontext.debugdata.factor'], agent: f['client.useragent.rawuseragent'],
    ...whereabouts(f['client.geographicalcontext.city'], f['client.geographicalcontext.country'], f['client.geographicalcontext.geolocation.lat'], f['client.geographicalcontext.geolocation.lon']),
    app: targets.find(t => t.type === 'AppInstance')?.displayName, people: [o.actor, ...targets].filter(person).flatMap(x => [x.alternateId, x.displayName]).filter(Boolean).map(String) };
  const base = { time, src, user, outcome: failed ? 'failure' : 'success', fields };
  if (action === 'user.session.start') return { ...base, category: 'auth', type: failed ? 'Failed login' : succeeded ? 'Successful login' : 'Authentication', outcome: failed ? 'failure' : succeeded ? 'success' : null };
  if (action === 'user.account.lock') return { ...base, category: 'auth', outcome: 'failure', type: 'Account locked out' };
  if (action === 'user.authentication.auth_via_mfa' && succeeded && /push/i.test(fields.factor || '')) return { ...base, category: 'auth', type: 'Sign-in prompt approved' };
  const [category, type] = (!failed || action.endsWith('deny_push')) && OKTA[action] || [];
  if (category === 'auth') return { ...base, category, type, outcome: null }; // a refused prompt isn't a wrong password
  if (type === 'MFA device registered') return { ...base, category, type, user: targetUser || user };
  if (category === 'account' && !person(o.actor)) return { ...base, category: 'cloud', type: 'Okta activity' }; // set up by a sync, not by a person
  if (category) return { ...base, category, type, fields: { ...fields, target: targetUser || (category === 'account' ? user : undefined), group: type === 'Policy attached' ? String(f['debugcontext.debugdata.privilegegranted'] || 'administrator') : undefined } };
  return { ...base, category: 'cloud', type: 'Okta activity' };
}

/**
 * Google Workspace audit activity, as the Admin SDK Reports API lists it. Null when it isn't one.
 * One activity can hold several events. Intake preparation splits files and pastes into one per line; a raw unprepared line shows the first Signal knows.
 */
const GOOGLE = {
  login_success: ['auth', 'Successful login', 'success'], login_failure: ['auth', 'Failed login', 'failure'], logout: ['auth', 'Session closed', null],
  // Google asked for something more, such as a tap on a phone. Not a wrong password.
  login_challenge: ['auth', 'Authentication', null], login_verification: ['auth', 'Authentication', null],
  '2sv_disable': ['account', 'Two-step sign-in turned off'], TURN_OFF_2_STEP_VERIFICATION: ['account', 'Two-step sign-in turned off'],
  email_forwarding_out_of_domain: ['cloud', 'Mail forwarding set'], authorize: ['cloud', 'App given access'], CREATE_USER: ['account', 'Cloud user created'],
  GRANT_ADMIN_PRIVILEGE: ['account', 'Policy attached'], ASSIGN_ROLE: ['account', 'Policy attached'], download: ['data', 'File accessed'], view: ['data', 'File accessed']
};
// The same event name can mean something else in another Google app.
const GOOGLE_APPS = { login: /^(log|2sv|email_)/, token: /^authorize$/, admin: /^[A-Z]/, drive: /^(download|view)$/ };
function googleWorkspace(o, cfg) {
  const id = o.id, text = v => v == null || v === '' || typeof v === 'object' ? undefined : String(v);
  if (!id || typeof id !== 'object' || !id.applicationName || !id.time || !Array.isArray(o.events)) return null;
  const app = String(id.applicationName), events = o.events.filter(e => e && typeof e === 'object' && text(e.name)); if (!events.length) return null;
  const known = e => Object.hasOwn(GOOGLE_APPS, app) && GOOGLE_APPS[app].test(e.name) && Object.hasOwn(GOOGLE, e.name), event = events.find(known) || events[0], action = String(event.name);
  const params = Array.isArray(event.parameters) ? event.parameters : [], p = Object.create(null);
  for (const x of params) if (x?.name) p[x.name] = x.multiValue ?? x.value ?? x.boolValue;
  // Missing or conflicting account/role values must never turn the administrator into the affected user.
  const oneValue = (names, valid) => {
    const values = params.filter(x => names.includes(x?.name)).map(x => x.multiValue ?? x.value ?? x.boolValue);
    return values.length && values.every(v => typeof v === 'string' && valid(v) && v === values[0]) ? values[0] : undefined;
  };
  const email = v => typeof v === 'string' && /^[^\s@]+@[^\s@]+$/.test(v);
  const accountFields = ['USER_EMAIL', 'affected_email_address'], actor = email(o.actor?.email) ? o.actor.email : undefined, target = oneValue(accountFields, email), region = o.networkInfo?.regionCode;
  const fields = { action, service: 'google', workload: app, target, ...whereabouts(undefined, region), people: [actor, target].filter(Boolean) };
  const base = { time: parseTimestamp(String(id.time), cfg), src: text(o.ipAddress), user: actor, category: 'cloud', outcome: null, type: 'Google Workspace activity', fields };
  if (!known(event)) return base;
  const [category, type, outcome = 'success'] = GOOGLE[action], out = { ...base, category, type, outcome };
  if (type === 'Mail forwarding set') { const to = text(p.email_forwarding_destination_address)?.match(EMAIL); return to ? { ...out, fields: { ...fields, forwardTo: to } } : base; }
  if (type === 'App given access') return { ...out, fields: { ...fields, app: text(p.app_name), scopes: [p.scope].flat().map(text).filter(Boolean).flatMap(s => s.split(/\s+/)) } };
  if (type === 'File accessed') return { ...out, fields: { ...fields, path: text(p.doc_title) } };
  if (app === 'admin' && category === 'account' && !target) return { ...base, fields: { ...fields, accountMissing: true } };
  if (type === 'Policy attached') {
    const group = oneValue(['ROLE_NAME'], v => Boolean(v.trim()))?.replace(/^_SEED_ADMIN_ROLE$/, 'super administrator');
    return { ...out, fields: { ...fields, group: group || (action === 'GRANT_ADMIN_PRIVILEGE' ? 'admin privilege (role not recorded)' : undefined) } };
  }
  // A self-service login event can identify its own account; an admin event must identify the affected account.
  if (type === 'Two-step sign-in turned off') {
    const user = target || (app === 'login' && !params.some(x => accountFields.includes(x?.name)) && actor);
    return user ? { ...out, user, fields: { ...fields, by: target && target !== actor ? actor : undefined } } : { ...base, fields: { ...fields, accountMissing: true } };
  }
  return out;
}

/**
 * GitHub organization audit record, as exported or read through the API. Null when it isn't one.
 * The address is only there if the organization chose to record it.
 */
const GH_GUARD = { 'protected_branch.destroy': 'branch protection', 'repository_ruleset.destroy': 'a rule that protects branches', 'org.disable_two_factor_requirement': 'the two-factor sign-in requirement',
  'repository_secret_scanning.disable': 'the check for leaked passwords and keys', 'repository_secret_scanning_push_protection.disable': 'the block on uploading passwords and keys' };
function github(o, time, cfg) {
  const text = v => v == null || v === '' || typeof v === 'object' ? undefined : String(v), action = text(o.action);
  if (!/^[a-z_]+\.[a-z_]+$/.test(action || '') || !('actor' in o || 'user' in o) || !('created_at' in o || '@timestamp' in o) || !(o.org || o.repo || o._document_id)) return null;
  const at = o['@timestamp'] ?? o.created_at, actor = text(o.actor), repo = text(o.repo) || text(o.repository);
  const fields = { action, service: 'github', target: repo || text(o.org), agent: text(o.user_agent), access: text(o.programmatic_access_type), people: [actor, text(o.user)].filter(Boolean) };
  const base = { time: time ?? (typeof at === 'number' ? { time: at, clock: 'abs', label: 'GitHub time' } : parseTimestamp(String(at), cfg)), src: text(o.actor_ip), user: actor, category: 'cloud', outcome: 'success', type: 'GitHub activity', fields };
  if (action === 'repo.access' && /^public$/i.test(o.visibility)) return { ...base, type: 'Repository made public' };
  if (action === 'repo.access' && /^(private|internal)$/i.test(o.visibility)) return { ...base, type: 'Repository made private' };
  if (action === 'git.clone' || action === 'repo.download_zip') {
    const open = /^public$/i.test(o.visibility ?? o.repository_visibility) || o.repository_public === true || o.public_repo === true;
    const robot = o.actor_is_bot === true || /\[bot\]$/.test(actor || '');
    return { ...base, type: 'Repository copied', fields: { ...fields, open, robot } };
  }
  if (GH_GUARD[action]) return { ...base, category: 'defense', type: 'GitHub protection removed', fields: { ...fields, guard: GH_GUARD[action], branch: text(o.name) } };
  if (action === 'public_key.create' && repo) return { ...base, type: 'Repository key added', fields: { ...fields, key: text(o.title), readOnly: String(o.read_only) === 'true' } };
  if (action === 'org.update_member' && o.permission === 'admin' && o.old_permission !== 'admin') return { ...base, category: 'account', type: 'Organization owner added', fields: { ...fields, target: text(o.user) } };
  return base;
}

/** Linux audit (auditd) records. Raw or enriched format; EXECVE args may be hex-encoded. */
const hexArg = v => /^(?:[0-9A-F]{2})+$/.test(v) && !/^\d+$/.test(v) ? v.match(/../g).map(h => String.fromCharCode(parseInt(h, 16))).join('') : v;
function auditd(line, ctx) {
  const m = line.match(/^(?:node=(\S+) )?type=(\w+) msg=audit\((\d+)(?:\.(\d+))?:(\d+)\):\s?(.*)$/); if (!m) return null;
  const [, node, type, sec, frac, serial, rest] = m;
  const time = { time: Number(sec) * 1000 + Number((frac || '0').padEnd(3, '0').slice(0, 3)), clock: 'abs', label: 'auditd epoch' };
  const f = {}, raw = {};
  for (const x of rest.replace(/\x1d/g, ' ').matchAll(/([\w-]+)=("([^"]*)"|'([^']*)|[^\s']+)/g)) { f[x[1]] = (x[3] ?? x[4] ?? x[2]).replace(/'$/, ''); raw[x[1]] = x[3] === undefined && x[4] === undefined; }
  const sess = ctx.audit ??= new Map();
  // Audit serials are reused after restarts and can collide across hosts.
  // Only inherit account/executable context from the same complete audit ID.
  const eventKey = JSON.stringify([node ?? null, sec, frac || '', serial]);
  const who = v => v && v !== 'unset' && v !== '4294967295' ? v : undefined;
  const base = { time, host: node, fields: { auditType: type, key: f.key && f.key !== '(null)' ? f.key : undefined } };
  if (type === 'SYSCALL') {
    const user = who(f.AUID) || who(f.UID) || who(f.auid); sess.set(eventKey, { user, exe: f.exe });
    return { ...base, type: 'Audit syscall', category: 'system', outcome: f.success === 'no' ? 'failure' : 'success', user, fields: { ...base.fields, exe: f.exe, syscall: f.SYSCALL || f.syscall } };
  }
  if (type === 'EXECVE') {
    const n = Number(f.argc) || 0, args = [];
    for (let i = 0; i < n; i++) if (f['a' + i] !== undefined) args.push(raw['a' + i] ? hexArg(f['a' + i]) : f['a' + i]);
    const s = sess.get(eventKey) || {};
    return { ...base, type: 'Process created', category: 'process', outcome: 'success', user: s.user, fields: { ...base.fields, command: args.join(' '), exe: s.exe } };
  }
  if (/^USER_(LOGIN|AUTH|ERR)$/.test(type) && f.acct) {
    const ok = /^success/.test(f.res || '');
    return { ...base, type: ok ? 'Successful login' : 'Failed login', category: 'auth', outcome: ok ? 'success' : 'failure', user: f.acct, src: f.addr && f.addr !== '?' ? f.addr : undefined, fields: { ...base.fields, exe: f.exe } };
  }
  if (type === 'CONFIG_CHANGE' && /remove_rule|remove|delete/.test(f.op || '') || type === 'DAEMON_END')
    return { ...base, type: 'Audit rules removed', category: 'defense', outcome: 'success', user: who(f.AUID) || who(f.auid), fields: { ...base.fields, op: f.op || type } };
  return { ...base, type: 'Audit record', category: 'system', outcome: null, user: who(f.AUID) || who(f.auid) };
}

/**
 * Email servers: Postfix, and Dovecot through syslog or in its own file. The whole start has to match, as for DNS below.
 * Postfix writes who sent an email and how many people it goes to on different lines, joined by the email's queue ID.
 */
const MAIL = /^\s*(?:([A-Za-z][\w.-]{0,200}) )?(?:postfix(?:-[\w.-]+)?((?:\/[\w-]+)+)\[\d+\]|dovecot(?:\[\d+\])?): (.*)$/, OWN_FILE = /^\s*(?:imap|pop3|submission|managesieve)-login: Info: /;
const MAIL_ID = '([0-9A-Za-z]{5,20})';
const MAIL_REFUSED = new RegExp(String.raw`^warning: [^\s\[]*\[(${ADDR})\](?::\d+)?: SASL [\w-]+ authentication failed:?(?:.*, sasl_username=(\S+))?`);
const MAIL_FROM = new RegExp(String.raw`^${MAIL_ID}: client=[^\s\[]*\[(${ADDR})\](?::\d+)?(?:, sasl_method=[\w-]+, sasl_username=([^\s,]+))?`);
const MAIL_REMOVED = new RegExp(String.raw`^${MAIL_ID}: removed$`);
const MAIL_QUEUED = new RegExp(String.raw`^${MAIL_ID}: from=<[^>]*>, size=(\d+), nrcpt=(\d+) \(queue active\)`);
const MAIL_DONE = new RegExp(String.raw`^${MAIL_ID}: to=<([^>]*)>, .*?\bstatus=(sent|bounced|deferred|expired)\b`);
// A made-up account name can hold anything, so the address is read from the last place Dovecot writes one.
const DOVECOT = new RegExp(String.raw`^(?:imap|pop3|submission|managesieve)-login: (?:Info: )?(Login|Logged in|(?:Disconnected|Aborted login|Login aborted)\b.*?\(auth failed\b.*?\)[^:]*): user=<(.*)>, (?:method=[\w-]*, )?rip=(${ADDR}), lip=`);
function mail(line, ts, cfg, ctx) {
  const text = line.slice(ts?.len || 0), m = OWN_FILE.test(text) ? [text, undefined, undefined, text.trimStart()] : text.match(MAIL); if (!m) return null;
  const [, host, part, says] = m, seen = ctx.mail ??= new Map();
  const clock = clockGroup(ctx.recordTime), time = ctx.recordTime?.time;
  // Queue IDs are local to a server and may be reused. A physical submission line
  // identifies one observed instance; don't infer an association on another clock.
  const key = id => host && clock ? `${host}/${clock}/${id}` : null;
  const active = id => {
    const k = key(id), by = k && seen.get(k);
    return by && time >= by.started ? by : null;
  };
  const event = (type, category, outcome, who, fields) => ({ type, category, outcome, host, ...who, fields });
  let p;
  if (!part) {
    if ((p = says.match(DOVECOT))) {
      const ok = /^Log(?:in|ged in)$/.test(p[1]);
      return event(ok ? 'Successful login' : 'Failed login', 'auth', ok ? 'success' : 'failure', { user: p[2] || undefined, src: p[3] }, { service: 'dovecot' });
    }
  } else if (part.endsWith('/smtpd')) {
    if ((p = says.match(MAIL_REFUSED))) return event('Failed login', 'auth', 'failure', { user: p[2], src: p[1] }, { service: 'postfix' });
    if ((p = says.match(MAIL_FROM))) {
      const k = key(p[1]), prior = k && seen.get(k);
      if (k) seen.delete(k);
      if (p[3]) {
        // Out-of-order reused IDs are ambiguous, so keep the direct login but avoid a link.
        const submission = k && (!prior || time >= prior.started) ? ctx.recordLine : undefined;
        if (submission !== undefined) seen.set(k, { user: p[3], src: p[2], started: time, submission });
        return event('Successful login', 'auth', 'success', { user: p[3], src: p[2] }, { service: 'postfix', queue: p[1], submission });
      }
    }
  } else if (part.endsWith('/qmgr')) {
    if ((p = says.match(MAIL_REMOVED))) {
      const by = active(p[1]);
      if (by && (!by.counted || time >= by.queuedAt)) seen.delete(key(p[1]));
    } else if ((p = says.match(MAIL_QUEUED))) {
      const by = active(p[1]), recipients = Number(p[3]);
      // Postfix writes this line again each time it retries, so only the first one counts.
      if (by && !by.counted && Number.isSafeInteger(recipients)) {
        by.counted = true; by.queuedAt = time;
        return event('Email sent', 'mail', 'success', { user: by.user, src: by.src }, { service: 'postfix', recipients, bytes: Number(p[2]), queue: p[1], submission: by.submission });
      }
    }
  } else if ((p = says.match(MAIL_DONE)) && /^(?:bounced|expired)$/.test(p[3])) {
    const by = active(p[1]);
    if (by?.counted && time >= by.queuedAt)
      return event('Email refused', 'mail', 'failure', { user: by.user, src: by.src }, { service: 'postfix', to: p[2], queue: p[1], submission: by.submission });
  }
  return event('Routine message', 'system', null, {}, { program: part ? 'Postfix' : 'Dovecot', message: says });
}

/**
 * DNS servers: dnsmasq and Pi-hole (query logging on), and BIND's query log, on its own or through syslog.
 * The whole start has to match, so text inside another program's line can't pass as a lookup.
 */
const DNSMASQ = new RegExp(String.raw`^\s*(?:([A-Za-z][\w.-]{0,200}) )?dnsmasq(?:\[\d+\])?: (?:\d+ (?:${ADDR})/\d+ )?(query\[([\w=]+)\]|forwarded|reply|cached(?:-stale)?|config|/\S+|(?:gravity|(?:exactly|regex)(?: \w+)?) (?:blocked|denied|blacklisted)|special domain) (\S+) (from|to|is) (\S+)`);
const BIND = new RegExp(String.raw`^\s*(?:([A-Za-z][\w.-]{0,200}) named(?:\[\d+\])?: |(\d\d)-([A-Z][a-z]{2})-(\d{4}) (\d\d:\d\d:\d\d(?:\.\d+)?) )(?:queries: )?(?:info: )?client (?:@0x[\da-f]+ )?(${ADDR})#\d+(?: \(\S+\))?: (?:view \S+: )?query: (\S+) IN (\w+) `);
function dns(line, ts, cfg) {
  const text = line.slice(ts?.len || 0), looked = (host, src, name, kind) => ({ type: 'Name looked up', category: 'network', host, src, fields: { name, kind } });
  let m = text.match(DNSMASQ);
  if (m) {
    const [, host, did, kind, name, way, to] = m;
    if (kind) return way === 'from' ? looked(host, to, name, kind) : null;
    if (/blocked|denied|blacklisted/.test(did)) return { type: 'Name lookup blocked', category: 'network', outcome: 'failure', host, fields: { name } };
    return { type: 'Routine message', category: 'system', host, fields: { program: 'dnsmasq', message: `${did} ${name} ${way} ${to}` } };
  }
  m = text.match(BIND); if (!m) return null;
  const month = String(MONTHS.indexOf(m[3]) + 1).padStart(2, '0');
  return { ...looked(m[1], m[6], m[7], m[8]), ...(m[2] && { time: parseTimestamp(`${m[4]}-${month}-${m[2]} ${m[5]}`, cfg) }) };
}

/**
 * Network monitors: Suricata's eve.json, and the one-line alerts of Suricata (fast.log) and Snort, on their own or through syslog.
 * The host is left out on purpose: syslog names the monitor, not the computer the traffic belongs to.
 */
const FAST_ALERT = new RegExp(String.raw`^\s*(?:(\d\d)/(\d\d)(?:/(\d{4}))?-(\d\d:\d\d:\d\d(?:\.\d+)?)\s+)?(\[w?Drop\] )?(?:\[\*\*\] )?\[\d+:\d+:\d+\] (.{1,300}?) (?:\[\*\*\] )?(?:\[Classification: ([^\]]{1,120})\] )?\[Priority: (\d+)\] \{([\w:-]+)\} (\S+) -> (\S+)\s*$`);
const SENSOR = /^\s*(?:[A-Za-z][\w.-]{0,200} )?(?:suricata|snort)(?:\[\d+\])?: /;
function networkMonitor(line, ts, cfg) {
  const inside = line.slice(ts?.len || 0), wrapped = inside.match(SENSOR), text = wrapped ? inside.slice(wrapped[0].length) : line;
  const alert = (src, dst, dport, proto, name, kind, priority, blocked) => ({ type: 'Network alert', category: 'network', outcome: blocked ? 'failure' : null, host: undefined, src, fields: { alert: name, kind, priority, dst, dport, proto, blocked } });
  let m = text.match(FAST_ALERT);
  if (m) {
    const [, month, day, year, clock, drop, name, kind, priority, proto, from, to] = m;
    const end = a => /^[\d.]+:\d+$/.test(a) || (/^(?:TCP|UDP)$/i.test(proto) && a.includes(':')) ? [a.replace(/:\d+$/, ''), Number(a.match(/\d+$/)[0])] : [a];
    const [dst, port] = end(to), time = month && parseTimestamp(year ? `${year}-${month}-${day} ${clock}` : `${MONTHS[month - 1]} ${day} ${clock}`, cfg);
    // For pings, Suricata writes a message type where the port goes.
    return { ...alert(end(from)[0], dst, /ICMP/i.test(proto) ? undefined : port, proto, name.replace(/^"(.*)"$/, '$1'), kind, Number(priority), drop?.startsWith('[Drop]') ?? false), ...(time && { time }) };
  }
  if (!/^\s*\{.*"event_type"/.test(text)) return null;
  let o; try { o = JSON.parse(text); } catch { return null; }
  const kind = o.event_type, time = parseTimestamp(String(o.timestamp ?? ''), cfg), str = v => typeof v === 'string' && v ? v : undefined;
  if (typeof kind !== 'string' || !time || !(o.src_ip || kind === 'stats')) return null;
  const src = str(o.src_ip), dst = str(o.dest_ip), dport = Number(o.dest_port) || undefined, proto = str(o.proto), base = { time, host: undefined, src };
  if (kind === 'alert' && o.alert) return { ...base, ...alert(src, dst, dport, proto, str(o.alert.signature) || 'Unnamed alert', str(o.alert.category), Number(o.alert.severity) || undefined, o.alert.action === 'blocked' || o.verdict?.action === 'drop'), time };
  if (kind === 'drop') return { ...base, type: 'Firewall deny', category: 'network', outcome: 'failure', fields: { dst, dport, proto } };
  if (kind === 'dns' && o.dns && /^(?:query|request)$/.test(o.dns.type)) {
    const asked = o.dns.queries?.[0] || o.dns; // Suricata 8 keeps a list
    if (str(asked.rrname)) return { ...base, type: 'Name looked up', category: 'network', fields: { name: asked.rrname, kind: str(asked.rrtype) } };
  }
  if (kind === 'http' && str(o.http?.url)) {
    const w = o.http, status = Number(w.status) || undefined;
    // Only requests to your own servers can be attacks on them. The rest is somebody browsing.
    if (ipContext(src) === 'private' && ipContext(dst) !== 'private') return { ...base, type: 'Website visited', category: 'network', fields: { page: `${str(w.hostname) || dst}${w.url}`, dst, dport } };
    return { ...base, type: 'Web request', category: 'web', outcome: status >= 400 ? 'failure' : 'success', fields: { method: str(w.http_method), path: w.url, status, bytes: Number(w.length) || 0, referrer: str(w.http_refer), agent: str(w.http_user_agent), site: str(w.hostname), dst } };
  }
  return { ...base, type: 'Routine message', category: 'system', fields: { program: 'the network monitor', message: `${kind}${dst ? `, ${src} to ${dst}${dport ? ` port ${dport}` : ''}` : ''}` } };
}

/** Some tools wrap each log line in JSON. Returns the line inside, so the usual parsers can read it, or null. */
function unwrap(raw) {
  // Most JSON lines aren't wrapped, and the JSON parser reads them later, so don't parse those twice.
  if (!/^\s*\{/.test(raw) || !raw.includes('__REALTIME_TIMESTAMP') && !raw.includes('"stream"')) return null;
  let o; try { o = JSON.parse(raw); } catch { return null; }
  const flat = s => s.replace(/\s*[\r\n]+\s*/g, ' ').trimEnd();
  // systemd's journal: journalctl -o json. A message that isn't plain text is stored as a list of bytes.
  if (o.__REALTIME_TIMESTAMP && 'MESSAGE' in o) {
    const at = Number(o.__REALTIME_TIMESTAMP) / 1000, says = Array.isArray(o.MESSAGE) ? new TextDecoder().decode(Uint8Array.from(o.MESSAGE)) : String(o.MESSAGE ?? '');
    const host = String(o._HOSTNAME || 'unknown'), program = String(o.SYSLOG_IDENTIFIER || o._COMM || 'unknown'), pid = o.SYSLOG_PID || o._PID;
    if (!(at > 0 && at < 8.64e15)) return null;
    return { text: `${new Date(at).toISOString()} ${host} ${program}${pid ? `[${pid}]` : ''}: ${flat(says)}`, host: o._HOSTNAME && host };
  }
  // Docker's own log files.
  if (typeof o.log === 'string' && /^std(out|err)$/.test(o.stream) && o.time) return { text: flat(o.log), time: parseTimestamp(String(o.time)) };
  return null;
}

/** Web server access logs written as JSON: Caddy, Traefik, and Nginx with a JSON format. Null for anything else. */
function webJson(o, f, time) {
  const first = v => Array.isArray(v) ? v[0] : v, header = n => first(f[`request.headers.${n}`]);
  let w;
  if (f['request.method'] && f['request.uri']) w = { src: f['request.client_ip'] || f['request.remote_ip'], user: f.user_id, method: f['request.method'], path: f['request.uri'], status: f.status, bytes: f.size, agent: header('user-agent'), referrer: header('referer') };
  else if (f.requestmethod && f.requestpath) w = { src: f.clienthost, user: f.clientusername, method: f.requestmethod, path: f.requestpath, status: f.downstreamstatus, bytes: f.downstreamcontentsize, agent: f['request_user-agent'], referrer: f.request_referer };
  else if (f.remote_addr && (f.request || f.request_uri)) {
    const [method, path] = String(f.request || '').split(' ');
    w = { src: f.remote_addr, user: f.remote_user, method: f.request_method || method, path: f.request_uri || path, status: f.status, bytes: f.body_bytes_sent ?? f.bytes_sent, agent: f.http_user_agent, referrer: f.http_referer };
    time ??= parseTimestamp(String(f.time_iso8601 || '')) || webTime(String(f.time_local || '')) || (Number(f.msec) ? { time: Number(f.msec) * 1000, clock: 'abs', label: 'JSON epoch' } : null);
  }
  const status = Number(w?.status); if (!w?.src || !w.path || !status) return null;
  const text = v => v && v !== '-' ? String(v) : undefined;
  return { time, type: 'Web request', category: 'web', outcome: status >= 400 ? 'failure' : 'success', src: String(w.src), user: text(w.user),
    fields: { method: text(w.method), path: String(w.path), status, bytes: Number(w.bytes) || 0, referrer: text(w.referrer), agent: text(w.agent) } };
}

/**
 * FortiGate firewalls: key="value" pairs, always with a date, a time and a ten-digit logid.
 * eventtime is UTC. Without it, or a tz, the firewall's own time is "local".
 */
const FORTI = /^[^"]{0,200}?\bdate=(\d{4}-\d\d-\d\d) time=(\d\d:\d\d:\d\d)\b(?=.{0,1000}?\blogid="?\d{10}\b)(?=.{0,1000}?\btype="?(?:traffic|event|utm|anomaly)\b)/;
const FORTI_PASSED = /^(?:accept|start|close|timeout|(?:client|server)-rst)$/;
function fortigate(line, cfg, ctx) {
  const m = line.includes('date=') && line.match(FORTI); if (!m) return null;
  const f = {}, twice = new Set();
  // Someone can type quotes into a login box. A field that appears twice with different values can't be trusted, so it's left out.
  for (const [, key, quoted, bare] of line.slice(0, 20000).matchAll(/(?<=^|\s|>)([a-z_]{2,30})=(?:"([^"]*)"|([^\s"]*))/g)) {
    const value = quoted ?? bare;
    if (key in f && f[key] !== value) twice.add(key); else f[key] = value;
  }
  for (const key of twice) delete f[key];
  const has = key => f[key] && f[key] !== 'N/A' ? f[key] : undefined;
  const epoch = /^\d{10}(?:\d{3}|\d{6}|\d{9})?$/.test(f.eventtime || '') && Number(f.eventtime.padEnd(13, '0').slice(0, 13));
  const time = epoch ? { time: epoch, clock: 'abs', label: 'FortiGate (UTC)' } : parseTimestamp(`${m[1]}T${m[2]}${/^[+-]\d{4}$/.test(f.tz || '') ? f.tz : ''}`, cfg);
  const host = has('devname') || has('devid'), user = has('user'), ip = v => v && IP_RE.exec(v)?.[0] === v ? v : undefined;
  // Admin lines name the screen used, such as "https(192.0.2.7)".
  const src = ip(has('remip')) || ip(has('srcip')) || ip(has('ui')?.match(/\(([^()]*)\)$/)?.[1]);
  // An address the VPN gave someone stays theirs until they disconnect.
  const inside = ctx.fortiVpn ??= new Map(), web = ctx.fortiWeb ??= new Set(), who = `${host} ${user} ${src}`;
  const event = (type, category, outcome, fields = {}, more = {}) => ({ time, host, type, category, outcome, user, src, ...more, fields: { action: has('action'), ...(inside.has(src) && { vpn: true }), ...fields } });
  const { type, subtype, action } = f;
  if (type === 'traffic') {
    const to = { dst: has('dstip'), dport: Number(f.dstport) || undefined, proto: { 1: 'icmp', 6: 'tcp', 17: 'udp' }[f.proto], policy: has('policyid') };
    if (action === 'deny') return event('Firewall deny', 'network', 'failure', to);
    if (FORTI_PASSED.test(action)) return event('Firewall allow', 'network', 'success', { ...to, ...(ipContext(src) !== 'private' && { inbound: true }) });
  }
  if (type === 'utm' && subtype === 'ips' && has('attack') && src) return event('Network alert', 'network', /^(?:dropped|reset|blocked|clear_session)/.test(action) ? 'failure' : null,
    { alert: f.attack, severity: has('severity'), dst: has('dstip'), dport: Number(f.dstport) || undefined, blocked: /^(?:dropped|reset|blocked|clear_session)/.test(action) }, { user: undefined });
  if (type === 'event' && subtype === 'vpn' && (user || src)) {
    if (action === 'ssl-login-fail') return event('Failed login', 'auth', 'failure', { method: 'VPN' });
    if (action === 'tunnel-up' && user) {
      const address = ip(has('tunnelip'));
      if (address) inside.set(address, who);
      // Signing in writes one line for the login and another for the connection. That's one login.
      if (f.tunneltype === 'ssl-web') web.add(who);
      else if (web.delete(who) && address) return event('VPN address given', 'system', null, { address });
      return event('Successful login', 'auth', 'success', { method: 'VPN' });
    }
    if (action === 'tunnel-down' && user) { web.delete(who); for (const [address, whose] of inside) if (whose === who) inside.delete(address); return event('Session closed', 'auth', null); }
  }
  if (type === 'event' && subtype === 'system') {
    if (action === 'login' && /^(?:success|failed)$/.test(f.status)) return event(f.status === 'success' ? 'Successful login' : 'Failed login', 'auth', f.status === 'success' ? 'success' : 'failure', { method: 'admin' });
    if (action === 'logout') return event('Session closed', 'auth', null);
    if (has('cfgpath') && /^(?:Add|Edit|Delete)$/i.test(action)) {
      const command = [action, f.cfgpath, has('cfgobj'), has('cfgattr')].filter(Boolean).join(' ').slice(0, 500), target = has('cfgobj'), change = { command, path: f.cfgpath, target, change: has('cfgattr') };
      if (/^(?:system\.admin|user\.local)$/.test(f.cfgpath) && target && !/^delete$/i.test(action))
        return event('Firewall account changed', 'account', null, { ...change, people: [target], ...(/\baccprofile\[(?:[^\]]*->)?super_admin\]/.test(f.cfgattr || '') && { group: 'full admin' }) });
      return event('Firewall setting changed', 'system', null, change);
    }
  }
  return event('Other FortiGate event', 'system', null, { message: has('msg') || has('logdesc') || [type, subtype, action].filter(Boolean).join(' ') });
}

/**
 * pfSense and OPNsense: firewall lines are comma lists whose layout depends on the IP version. The rest are their web page's
 * logins and saved settings. Both write the older syslog style or RFC 5424, whose time comes after "<134>1 ".
 */
const PFSENSE = /\bfilterlog\b|(?:authentication error|Successful (?:webConfigurator )?login|User logged out) for |\bConfiguration Change: | changed configuration to /;
const PF_NEW = /^(?:<\d{1,3}>)?1 (\S{19,35}) ([\w.:-]{1,255}) (filterlog|php-fpm|php|opnsense|audit) \S{1,128} \S{1,32} (?:-|\[[^\]]{0,300}\]) (.*)$/;
const PF_OLD = /^ (?:([\w.-]{1,255}) )?(filterlog|php-fpm|php|opnsense|audit)(?:\[\d{1,10}\])?: (.*)$/;
// filterlog records literal addresses, not hostnames or partial hex strings. URL's IPv6 parser only validates
// the bracketed literal locally; keep the recorded spelling (do not canonicalize the evidence).
const PF_IPV4 = new RegExp(`^${IPV4}$`);
function pfLiteral(value, v6) {
  if (!v6) return PF_IPV4.test(value || '');
  if (!/^[\da-fA-F:.]{2,45}$/.test(value || '') || !value.includes(':')) return false;
  try { return Boolean(new URL(`http://[${value}]/`).hostname); } catch { return false; }
}
const PF_ADDR = String.raw`'?([\da-fA-F.:]{3,39})'?`;
// People type the account name, so the address is always the last one on the line.
const PF_WRONG = new RegExp(String.raw`^(?:webConfigurator|Web GUI) authentication error for (?:user )?'(.*)' from:? ${PF_ADDR}(?: \([^()]*\))?$`);
const PF_RIGHT = new RegExp(String.raw`^(Successful (?:webConfigurator )?login|User logged out) for user '(.*)' from:? ${PF_ADDR}(?: \([^()]*\))?$`);
const PF_SAVED = new RegExp(String.raw`^Configuration Change: (\S+)@${PF_ADDR}(?: \([^()]*\))?: (.*)$`);
const OPN_SAVED = new RegExp(String.raw`^user (\S+)@${PF_ADDR} changed configuration to \S+ in (\S+)`, 'i');
function pfsense(raw, _, cfg) {
  if (raw.length > 4000 || !PFSENSE.test(raw)) return null;
  const line = raw.trimEnd(), fresh = line.match(PF_NEW), old = fresh ? '' : line.replace(/^<\d{1,3}>/, '');
  const ts = fresh ? parseTimestamp(fresh[1], cfg) : parseTimestamp(old, cfg); if (!ts) return null;
  const [host, program, said] = (fresh?.slice(2) || old.slice(ts.len).match(PF_OLD)?.slice(1)) ?? []; if (!said) return null;
  const event = (type, category, outcome, user, src, fields) => ({ time: ts, host, type, category, outcome, user: user || undefined, src, fields });
  if (program === 'filterlog') {
    const f = said.split(','), v6 = f[8] === '6', [proto, src, dst] = v6 ? [f[12], f[15], f[16]] : [f[16], f[18], f[19]];
    if (!/^[46]$/.test(f[8]) || !/^(?:pass|block|reject)$/.test(f[6]) || !pfLiteral(src, v6) || !pfLiteral(dst, v6) || !/^[\w-]{1,24}$/.test(proto || '')) return null;
    const passed = f[6] === 'pass', recordedPort = f[v6 ? 18 : 21];
    // A damaged or missing port is unknown, not a number to coerce into a detection.
    const port = /^(?:tcp|udp)$/i.test(proto) && /^\d{1,5}$/.test(recordedPort || '') && Number(recordedPort) <= 65535 ? Number(recordedPort) : undefined;
    return event(passed ? 'Firewall allow' : 'Firewall deny', 'network', passed ? 'success' : 'failure', undefined, src,
      { dst, dport: port, proto: proto.toLowerCase(),
        ...(/^\d{1,20}$/.test(f[0]) && { pfRule: f[0] }),
        ...(/^[\w-]{1,80}$/.test(f[3]) && { pfTracker: f[3] }),
        ...(/^[\w.:-]{1,64}$/.test(f[4]) && { pfInterface: f[4] }),
        ...(/^(?:in|out)$/.test(f[7]) && { pfDirection: f[7] }),
        ...(passed && f[7] === 'in' && ipContext(src) !== 'private' && { inbound: true }) });
  }
  const says = said.replace(/^\/\S{0,200}: /, ''), pf = { product: 'pfSense' };
  let m = says.match(PF_WRONG);
  if (m) return event('Failed login', 'auth', 'failure', m[1], m[2], { method: 'admin', ...(/^webC/.test(says) && pf) });
  if ((m = says.match(PF_RIGHT))) return /^User/.test(m[1]) ? event('Session closed', 'auth', null, m[2], m[3], {}) : event('Successful login', 'auth', 'success', m[2], m[3], { method: 'admin' });
  if ((m = says.match(PF_SAVED))) {
    const change = m[3].slice(0, 500), target = change.match(/\bSuccessfully (?:created|edited) user:? (\S+?)\.?$/)?.[1];
    return target ? event('Firewall account changed', 'account', null, m[1], m[2], { ...pf, change, target, people: [target] }) : event('Firewall setting changed', 'system', null, m[1], m[2], { ...pf, change });
  }
  if ((m = says.match(OPN_SAVED))) return event('Firewall setting changed', 'system', null, m[1], m[2], { change: m[3].slice(0, 500) });
  return null;
}

/**
 * MikroTik routers: topics such as "system,error,critical", then a sentence. In the BSD style a log server gets, the topics
 * are left out, so there only sentences no other program writes are read. A firewall line never says whether the connection
 * was let through, unless the owner put a word like "drop" in the rule's log prefix.
 */
const MT_TOPICS = /^(?:([\w.:-]{1,255}) )?(?:<\d{1,3}>)?((?:system|firewall|ppp|pptp|l2tp|sstp|ovpn|pppoe|ipsec|wireguard|wireless|interface|dhcp|dns|script|route|hotspot|radius|certificate|bridge|ntp)(?:,[a-z\d-]{1,24}){0,6},(?:info|warning|error|critical|debug)(?:,[a-z\d-]{1,24}){0,4}):? (.*)$/;
const MT_BARE = /^([\w.:-]{1,255}) (.*)$/;
const MT_WIRE = /^(?:(.{0,100}) )?([\w.-]{1,64}):? in:(\S{1,64}) out:(?:\([a-z]+(?: \d+)?\)|\S{1,64}), /;
const MT_ENDS = new RegExp(String.raw`\bproto ([\w-]{1,24})(?: \([^()]{0,60}\))?, (?:(${IPV4})(?::\d{1,5})?->(${IPV4})(?::(\d{1,5}))?|\[?([\da-fA-F:.]{2,45})(?:\]:\d{1,5})?->\[?([\da-fA-F:.]{2,45})(?:\]:(\d{1,5}))?)(?=, )`);
// The extra details repeat the address at the very end.
const MT_EXTRA = / app=\S{1,32} duser=.* outcome=\w{1,16} src=(\S{1,45})$/;
const MT_CHANGE = /^(.{1,200}) (added|changed|removed|moved|scheduled) by (\S{1,200})(?: \((.*)\))?$/;
function mikrotik(raw, _, cfg) {
  if (raw.length > 4000 || !/,(?:info|warning|error|critical|debug)\b| via [\w.-]{1,32}(?: app=|\s*$)| in:\S{1,64} out:/.test(raw)) return null;
  let line = raw.trim().replace(/^<\d{1,3}>/, '');
  // A log file on the router writes Oct/02/2026. Its screen may show only the time, which is no date to compare.
  const slashed = line.match(/^([A-Za-z]{3})\/(\d\d)\/(\d{4}) (\d\d:\d\d:\d\d) /), month = slashed && MONTHS.findIndex(x => x.toLowerCase() === slashed[1].toLowerCase());
  if (slashed && month < 0) return null;
  const ts = parseTimestamp(slashed ? `${slashed[3]}-${String(month + 1).padStart(2, '0')}-${slashed[2]} ${slashed[4]}` : line, cfg);
  line = line.slice(slashed ? slashed[0].length : ts ? ts.len : line.match(/^\d\d:\d\d:\d\d /)?.[0].length ?? 0).trimStart();
  const full = line.match(MT_TOPICS), bare = full || !ts ? null : line.match(MT_BARE); if (!full && !bare) return null;
  const host = (full || bare)[1], topics = full ? full[2].split(',') : [], said = full ? full[3] : bare[2];
  const ip = v => v && pfLiteral(v, v.includes(':')) ? v : undefined;
  const event = (type, category, outcome, user, src, fields = {}) => ({ time: ts || undefined, host, type, category, outcome, user: user || undefined, src, fields });
  const wire = (!full || topics[0] === 'firewall') && said.match(MT_WIRE);
  if (wire) {
    const ends = said.slice(wire[0].length - 2).match(MT_ENDS), src = ip(ends?.[2] || ends?.[5]), dst = ip(ends?.[3] || ends?.[6]); if (!src || !dst) return full ? { unread: true } : null;
    const word = w => new RegExp(`(?:^|[^a-z])(?:${w})(?![a-z])`, 'i').test(wire[1] || ''), no = word('drop(?:ped)?|block(?:ed)?|reject(?:ed)?|deny|denied'), yes = word('accept(?:ed)?|allow(?:ed)?|permit(?:ted)?');
    const port = ends[4] || ends[7], known = no !== yes;
    return event(!known ? 'Connection noted' : no ? 'Firewall deny' : 'Firewall allow', 'network', !known ? null : no ? 'failure' : 'success', undefined, src,
      { dst, dport: port && Number(port) <= 65535 ? Number(port) : undefined, proto: ends[1].toLowerCase(), ...(yes && !no && ipContext(src) !== 'private' && { inbound: true }) });
  }
  const extra = said.match(MT_EXTRA), text = extra ? said.slice(0, extra.index) : said;
  let m = mtLogin(text);
  if (m) {
    // Typed text can hold a copy of the extra details. If the two addresses differ, only the last one is the router's own.
    const agrees = !extra || extra[1] === m.from, src = ip(extra ? extra[1] : m.from), fields = { method: 'admin', through: m.through };
    if (m.what === 'logged out') return event('Session closed', 'auth', null, agrees ? m.user : undefined, src, fields);
    return event(m.what ? 'Successful login' : 'Failed login', 'auth', m.what ? 'success' : 'failure', agrees ? m.user : undefined, src, fields);
  }
  if (!full) return null;
  if (topics.includes('account') && topics.includes('ppp') && (m = said.match(/^(.{1,128}) logged (?:in, (\S{1,45})(?: from (\S{1,45}))?|(out), [\d ]{1,120})$/))) {
    if (m[4]) return event('Session closed', 'auth', null, m[1]);
    return event('Successful login', 'auth', 'success', m[1], ip(m[3]), { method: 'vpn', ...(ip(m[2]) && m[2] !== '0.0.0.0' && { address: m[2] }) });
  }
  if (topics[0] === 'system' && (m = said.match(MT_CHANGE))) {
    // Newer versions write how it was done: "winbox:admin@10.0.4.10" or "scheduler:nightly", which is a job, not a person.
    const by = m[3].match(/^(?:([^@]{1,120}):)?([^:@/]{1,64})(?:@([\da-fA-F.:]{3,45}))?(?:\/\S*)?$/), job = /^(?:scheduler|script)$/.test(by?.[1] || '');
    const done = (m[4] || '').replace(/^\S{1,24} = /, ''), change = `${m[1]} ${m[2]}${done ? `: ${done}` : ''}`.slice(0, 500), who = job ? undefined : by?.[2], src = ip(by?.[3]);
    // RouterOS records ordinary edits (including disabled accounts) as changes,
    // not proof of account creation or increased privileges.
    const made = m[2] === 'added' ? done.match(/^\/(user|ppp secret) add (?:.* )?name="?([^\s"]{1,64})/) : null;
    const target = made?.[2] || (m[2] === 'added' ? m[1].match(/^user (\S{1,64})$/)?.[1] : undefined);
    if (target) return event('Router account changed', 'account', null, who, src, { change, target, people: [target], path: made?.[1] || 'user', ...(made?.[1] === 'user' && /(?:^| )group="?full\b/.test(done) && { group: 'full admin' }) });
    return event('Router setting changed', 'system', null, who, src, { change });
  }
  return event('Other MikroTik event', 'system', null, undefined, undefined, { message: said.slice(0, 500) });
}
/** Reads a login sentence from its end, so a typed name like "x from 10.0.0.1 via ssh" can't stand in for the real address. */
function mtLogin(text) {
  const failed = text.startsWith('login failure for user '), m = failed || text.startsWith('user ') ? text.match(/ via ([\w.-]{1,32})$/) : null; if (!m) return null;
  let rest = text.slice(failed ? 23 : 5, m.index);
  const from = rest.match(/(?:^|.* )from (\S{1,45})$/); if (from) rest = rest.slice(0, rest.lastIndexOf('from ')).trimEnd();
  const what = failed ? '' : rest.match(/ (logged in|logged out)$/)?.[1]; if (!failed && !what) return null;
  return { user: what ? rest.slice(0, -what.length - 1) : rest, what, from: from?.[1], through: m[1] };
}

/**
 * Palo Alto Networks firewalls: comma lists in the default syslog order, where the fourth value names the kind of log.
 * Their time has no zone. Newer versions add a second copy that does, used only when it shows the same clock time.
 */
const PALO = /^(?:<\d{1,3}>)?(.{0,200}?)\b(\d{0,3},\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d,\w{0,32},(?:TRAFFIC|THREAT|SYSTEM|CONFIG|GLOBALPROTECT|HIP-?MATCH|USERID|IPTAG|DECRYPTION|TUNNEL|SCTP|GTP|AUTHENTICATION|CORRELATION|AUDIT),.*)$/;
const PALO_HOST = /^(?:1 \S{19,35}|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\S{15,30}) ([\w.:-]{1,255}) /;
const PALO_LOGIN = { 'portal-auth': 1, 'gateway-auth': 2, 'gateway-connected': 3 };
/** Splits a comma list. A value in quotes may hold commas, and two quotes inside it mean one. */
function commaList(text) {
  const out = []; let value = '', quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) { if (c !== '"') value += c; else if (text[i + 1] === '"') { value += c; i++; } else quoted = false; }
    else if (c === '"' && !value) quoted = true;
    else if (c === ',') { out.push(value); value = ''; } else value += c;
  }
  if (quoted) return null;
  out.push(value); return out;
}
// Date.parse can normalize impossible dates (for example Feb 30). Check the wall clock literally.
function paloClock(value) {
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)?$/.test(value)) return null;
  const wall = parseTimestamp(value.slice(0, 19)), parsed = parseTimestamp(value);
  return wall && parsed && new Date(wall.time).toISOString().slice(0, 19) === value.slice(0, 19) ? { wall, parsed } : null;
}
function paloalto(line, cfg, ctx) {
  const m = line.includes(',') && line.slice(0, 20000).match(PALO); if (!m) return null;
  // A recognized but oversized or cut record must not be interpreted by a different parser.
  if (line.length > 20000) return { unread: true };
  const f = commaList(m[2]); if (!f || f.length < 7) return { unread: true };
  const kind = f[3], sub = f[4], ip = v => v && pfLiteral(v, v.includes(':')) ? v : undefined;
  const recorded = v => v && v !== '-' ? v : undefined;
  const serial = recorded(f[2]);
  // The unused address-family fields are often zero. Never choose one as a VPN endpoint.
  const vpnIp = (v, v6) => pfLiteral(v, v6) && v !== '0.0.0.0' && !(v6 && new URL(`http://[${v}]/`).hostname === '[::]') ? v : undefined;
  const wrote = (f[6] || f[1]).replaceAll('/', '-').replace(' ', 'T'), local = paloClock(wrote)?.parsed;
  if (!local || local.clock !== 'local') return { unread: true };
  // Extra columns can hold arbitrary text. Upgrade only an unambiguous valid high-resolution
  // timestamp near the recorded wall time; malformed candidates must not throw or assign a zone.
  const exact = f.slice(20).map(paloClock).filter(v => v?.parsed.clock === 'abs' && Math.abs(v.wall.time - local.time) <= 2000);
  const time = exact.length && exact.every(t => t.parsed.time === exact[0].parsed.time) ? exact[0].parsed : local, host = m[1].match(PALO_HOST)?.[1] || f[2] || undefined;
  const event = (type, category, outcome, user, src, fields = {}) => ({ time, host, type, category, outcome, user: user || undefined, src, fields });
  const other = (message, user, src) => event('Other Palo Alto event', 'system', null, user, src, { message: message.trim().slice(0, 500) });
  const routine = (message, user, src) => event('Routine message', 'system', null, user, src, { program: 'the firewall', message });
  // A wrong VPN password is written twice, by the VPN and by the system log. That's one try.
  const failed = (user, src, method, from) => {
    const seen = ctx.paloFailed ??= new Map(), key = JSON.stringify([host, user, src]), before = seen.get(key);
    if (before && before.from !== from && before.clock === time.clock && Math.abs(before.time - time.time) <= 5000) { seen.delete(key); return routine('the same wrong password again', user, src); }
    seen.set(key, { from, time: time.time, clock: time.clock });
    return event('Failed login', 'auth', 'failure', user, src, { method });
  };
  if (kind === 'TRAFFIC' || kind === 'THREAT') {
    const src = ip(f[7]), dst = ip(f[8]), action = f[30], port = /^\d{1,5}$/.test(f[25] || '') && Number(f[25]) <= 65535 ? Number(f[25]) || undefined : undefined;
    const to = { action, dst, dport: port, proto: f[29], policy: recorded(f[11]), app: recorded(f[14]),
      paloSerial: serial, paloVsys: recorded(f[15]), paloFromZone: recorded(f[16]), paloToZone: recorded(f[17]) };
    const stopped = /^(?:deny|drop|reset|block|sinkhole)/.test(action);
    if (src && dst && kind === 'TRAFFIC' && (stopped || action === 'allow'))
      return event(stopped ? 'Firewall deny' : 'Firewall allow', 'network', stopped ? 'failure' : 'success', f[12], src, { ...to, ...(!stopped && ipContext(src) !== 'private' && { inbound: true }) });
    if (src && dst && kind === 'THREAT' && /^(?:vulnerability|spyware)$/.test(sub)) {
      const severity = f[34], sick = sub === 'spyware' && /^(?:medium|high|critical)$/.test(severity);
      // The host is left out, as for network monitors: it's the firewall, not the computer the traffic belongs to.
      return { ...event('Network alert', 'network', stopped ? 'failure' : null, undefined, src, { ...to, alert: f[32] || 'Unnamed alert', kind: sick ? 'Spyware or command and control' : sub, severity, blocked: stopped }), host: undefined };
    }
    return other([kind, sub, action, f[31]].filter(Boolean).join(' '), f[12], src);
  }
  if (kind === 'GLOBALPROTECT') {
    const id = f[8], user = recorded(f[12]), src = vpnIp(f[15], false) || vpnIp(f[16], true), rank = PALO_LOGIN[id], vsys = recorded(f[7]), clock = clockGroup(time);
    const scope = serial && !/^0+$/.test(serial) && vsys && !/^0+$/.test(vsys) && clock ? JSON.stringify([serial, vsys, clock]) : null, key = scope && user && src ? JSON.stringify([scope, user, src]) : null;
    const stages = ctx.paloStages ??= new Map(), scopeFields = { paloSerial: serial, paloVsys: vsys };
    const addresses = [...new Set([vpnIp(f[17], false), vpnIp(f[18], true)].filter(Boolean))];
    if (rank && user && src && f[28] === 'failure' && rank < 3) return failed(user, src, 'VPN', 'vpn');
    if (rank && user && src && f[28] === 'success') {
      // A portal, gateway and connected row may describe one login on the same recorded device,
      // virtual system, clock, user and public address. No scope means no inferred match.
      const before = key && stages.get(key), fresh = before && time.time >= before.time && time.time - before.authAt <= 600000;
      const same = fresh && before.rank < rank;
      const address = rank === 3 ? addresses[0] : undefined, authLine = same ? before.authLine : ctx.recordLine, authAt = same ? before.authAt : time.time;
      // A second incomplete login sequence with identical visible identity is ambiguous.
      const ambiguous = same ? before.ambiguous : Boolean(fresh && before.rank < 3);
      if (key) stages.set(key, { rank, time: time.time, authLine, authAt, ambiguous });
      const fields = { ...scopeFields, address, ...(rank === 3 && addresses[1] && { paloTunnelIPv6: addresses[1] }) };
      const connection = !same ? event('Successful login', 'auth', 'success', user, src, { ...fields, method: 'VPN' })
        : address ? event('VPN address given', 'system', null, user, src, fields) : routine('the next step of the same login', user, src);
      // Keep the physical assignment line separately from the login lead; a portal-only success
      // or a connection without a recorded tunnel address cannot associate later traffic.
      if (rank === 3 && scope && address) Object.assign(connection, { paloVpnChange: 'connect', paloVpnAuth: ambiguous ? undefined : authLine, paloTunnelIps: addresses });
      return connection;
    }
    if (id === 'gateway-logout' && user) {
      if (key) stages.delete(key);
      const closed = event(f[28] === 'success' ? 'Session closed' : 'VPN logout recorded', 'auth', f[28] === 'failure' ? 'failure' : null, user, src, { ...scopeFields, address: addresses[0], ...(addresses[1] && { paloTunnelIPv6: addresses[1] }), paloVpnResult: recorded(f[28]) });
      // Even an unconfirmed logout is a boundary beyond which the old assignment is uncertain.
      if (scope) Object.assign(closed, { paloVpnChange: 'close', paloTunnelIps: addresses });
      return closed;
    }
    return other(['VPN', id, f[28], f[27]].filter(Boolean).join(' '), user, src);
  }
  if (kind === 'SYSTEM') {
    const says = f[14] || ''; let p;
    // People type the account name, so the address is always the last one.
    if ((p = says.match(/^failed authentication for user '(.{0,256})'\..{0,1000} From: ([\da-fA-F.:]{3,45}?)\.?$/)) && ip(p[2])) return failed(p[1], p[2], undefined, 'system');
    if ((p = says.match(/^User (\S{1,256}) logged (in|out) via .{1,40} from (\S{1,45})(?: using \S{1,40})?\s*$/))) return p[2] === 'in' ? event('Successful login', 'auth', 'success', p[1], ip(p[3]), { method: 'admin' }) : event('Session closed', 'auth', null, p[1], ip(p[3]));
    return other(says || [sub, f[8]].filter(Boolean).join(' '));
  }
  if (kind === 'CONFIG') {
    const [src, , did, user, , result] = f.slice(7), path = (f[13] || '').replace(/\/?entry\[@name='([^']*)'\]/g, ' $1').replaceAll('/', ' ').replace(/\s+/g, ' ').trim().replace(/^config /, '');
    const command = `${did || ''} ${path}`.trim().slice(0, 500), config = { paloConfigCommand: command, path, paloConfigResult: result || undefined };
    // PAN-OS writes edits to the candidate configuration. Even Succeeded does not identify
    // which edits are active; a commit record alone cannot establish its scope.
    if (result !== 'Succeeded' || !/^(?:add|clone|delete|edit|move|rename|set)$/.test(did))
      return event('Firewall configuration action', 'system', result === 'Failed' || result === 'Unauthorized' ? 'failure' : null, user, ip(src), config);
    const target = /^(?:set|edit|add|clone)$/.test(did) && path.match(/^mgt-config users (\S+)|\blocal-user-database user (\S+)/), name = target && (target[1] || target[2]);
    return name ? event('Firewall account change saved', 'system', null, user, ip(src), { ...config, target: name, people: [name], ...(/ role-based superuser\b/.test(path) && { group: 'full admin' }) })
      : event('Firewall setting change saved', 'system', null, user, ip(src), config);
  }
  return other([kind, sub].filter(Boolean).join(' '));
}

/**
 * OpenVPN servers, from their own log file or through syslog. A line about someone starts with their address, and their
 * certificate or account name once it's known. OpenVPN writes "Peer Connection Initiated" even when the password was wrong,
 * so a login only counts once that connection is given an address inside the network.
 */
const OPENVPN = /\b(?:openvpn|ovpn-[\w@.-]{1,64})\[\d{1,10}\]: |^(?:\S{3} )?[\w -]{0,12}[\d:. -]{8,24} (?:[^\/\s]{1,64}\/)?(?:(?:udp|tcp)[46]?(?:-server)?:)?[\da-fA-F.:]{4,45}:\d{1,5} (?:\[|MULTI|TLS|VERIFY|SIG|peer info|PUSH|SENT|Control Channel|Data Channel|Outgoing|Incoming|Delayed)|\b(?:OpenVPN \d|MULTI: |MULTI_sva: |Initialization Sequence Completed)/;
const OV_SYSLOG = /^ (?:([\w.-]{1,255}) )?((?:openvpn|ovpn-[\w@.-]{1,64})\[\d{1,10}\]): (.*)$/;
const OV_OLD_TIME = /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (\S{3}) ([ \d]\d) (\d\d:\d\d:\d\d) (\d{4}) /;
const OV_PEER = /^(?:([^\/\s]{1,64})\/)?(?:(?:udp|tcp)[46]?(?:-server)?:)?(?:::ffff:)?([\d.]{7,15}|[\da-fA-F:]{2,39}):(\d{1,5}) (.*)$/;
function openvpn(raw, ts, cfg, ctx) {
  if (raw.length > 4000 || !OPENVPN.test(raw)) return null;
  const line = raw.trimEnd().replace(/^<\d{1,3}>/, ''), old = line.match(OV_OLD_TIME), month = old ? MONTHS.indexOf(old[1]) + 1 : 0;
  const time = old ? month && parseTimestamp(`${old[4]}-${String(month).padStart(2, '0')}-${old[2].replace(' ', '0')}T${old[3]}`, cfg) : ts ?? parseTimestamp(line, cfg);
  if (!time) return null;
  const rest = line.slice(old ? old[0].length - 1 : time.len), [, host, instance, said = rest.trimStart()] = rest.match(OV_SYSLOG) ?? [];
  const [, name, address, port, text = said] = said.match(OV_PEER) ?? [], src = address && pfLiteral(address, address.includes(':')) ? address : undefined;
  const peers = ctx.openvpn ??= new Map(), clock = clockGroup(time), key = JSON.stringify([host, instance, clock, src, port]), peer = peers.get(key) ?? {};
  const event = (type, category, outcome, user, fields = {}) => ({ time, host, type, category, outcome, user: user || undefined, src, fields: { app: 'OpenVPN', ...fields } });
  let m;
  if (src) {
    if (/^TLS Auth Error: Auth Username\/Password verification failed for peer/.test(text)) return event('Failed login', 'auth', 'failure', undefined, { method: 'VPN' });
    // The server checks a certificate from the top down. Only the last one, depth 0, belongs to the person.
    if ((m = text.match(/^VERIFY ERROR: depth=0, error=([^:]{1,80}): (.*)$/))) return event('Failed login', 'auth', 'failure', m[2].match(/(?:^|[,\/] ?)CN=([^,\/]{1,64})/)?.[1], { method: 'certificate', reason: m[1] });
    if ((m = text.match(/^TLS: Username\/Password authentication succeeded for username '(.{1,128}?)'/))) peers.set(key, { ...peer, user: m[1] });
    else if ((m = text.match(/^(?:MULTI: primary virtual IP for \S+: |MULTI: Learn: |MULTI_sva: pool returned IPv4=)([\da-fA-F.:]{3,45})(?=,| ->|$)/)) && pfLiteral(m[1], m[1].includes(':'))) {
      const user = peer.user || name, fields = { address: m[1] }, joined = Boolean(peer.lease);
      if (!peer.lease) {
        const leases = ctx.vpnLeases ??= [];
        peer.lease = { n: ctx.recordLine, address: m[1], clock, start: time.time, end: Infinity };
        leases.push(peer.lease);
      }
      peers.set(key, peer);
      return joined ? event('VPN address given', 'system', null, user, fields) : event('Successful login', 'auth', 'success', user, { ...fields, method: 'VPN' });
    }
    else if (/^SIG\w+\[[^\]]{1,80}\] received, client-instance /.test(text)) { peers.delete(key); if (peer.lease) peer.lease.end = time.time; return event('Session closed', 'auth', null, peer.user || name); }
  }
  return event('Other app message', 'system', null, peer.user || name, { message: text.slice(0, 500) });
}

/**
 * Apps people run at home: Home Assistant, Nextcloud, Jellyfin, Vaultwarden, Synology and Proxmox. Each writes its own
 * login lines. People type the names in them, so every pattern is fixed at both ends and none takes an address from a typed name.
 */
const SELF_HOSTED = /homeassistant|"reqId"|\] (?:Jellyfin|MediaBrowser|Emby)\.|vaultwarden::|\bUser \[|\bpve(?:daemon|proxy)\[/;
const SYNOLOGY = /^(?:(?:info|warn(?:ing)?|err(?:or)?)\t(\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d)\t[^\t]{1,80}:\t|"?(?:Info|Warning|Error)"?,"?Connection"?,"?(\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d)"?,[^,]{0,80},"?|(?:<\d{1,3}>)?\S{3} [ \d]\d \d\d:\d\d:\d\d [\w.-]{1,80} Connection: )User \[([^\]]*)\] from \[([^\]()]*)(?:\([^\]]*\))?\] (?:(failed to (?:sign|log) in )|(?:signed|logged) in )/;
function selfHosted(raw, ts, cfg) {
  if (raw.length > 4000 || !SELF_HOSTED.test(raw)) return null;
  const line = raw.trimEnd(), ip = v => { const a = String(v ?? '').replace(/^::ffff:(?=\d+\.)/i, ''); return IP_RE.exec(a)?.[0] === a || /^(?=(?:[^:]*:){2})[\da-f:]{3,39}$/i.test(a) ? a : undefined; };
  const login = (app, worked, user, src, more = {}) => ({ type: worked ? 'Successful login' : 'Failed login', category: 'auth', outcome: worked ? 'success' : 'failure', user: user || undefined, src: ip(src), ...more, fields: { app } });
  const other = (app, message, more = {}) => ({ type: 'Other app message', category: 'system', outcome: null, ...more, fields: { app, message: message.slice(0, 500) } });
  let m;

  if (ts && (m = line.slice(ts.len).match(/^ [A-Z]+ \([^)]{1,80}\) \[(homeassistant[\w.]*)\] (.*)$/))) {
    const bad = m[1] === 'homeassistant.components.http.ban' && m[2].match(/^Login attempt or request with invalid authentication from (?:\S+ \(([^\s)]+)\)|(\S+?))\.(?: |$)/);
    // It never names the account. The word after the time is a level, not a computer.
    return bad ? login('Home Assistant', false, undefined, bad[1] || bad[2], { host: undefined }) : other('Home Assistant', m[2], { host: undefined });
  }
  if (/^\s*\{/.test(line)) {
    let o; try { o = JSON.parse(line); } catch { return null; }
    if (!o.reqId || typeof o.message !== 'string' || typeof o.app !== 'string' || !('remoteAddr' in o)) return null;
    const time = parseTimestamp(String(o.time || ''), cfg);
    if ((m = o.message.match(/^Login failed: ([\s\S]*) \(Remote IP: [^()]*\)$/))) return login('Nextcloud', false, m[1], o.remoteAddr, { time });
    // Only its auditing app records logins that worked.
    if (o.app === 'admin_audit' && (m = o.message.match(/^Login successful: "([\s\S]*)"$/))) return login('Nextcloud', true, m[1], o.remoteAddr, { time });
    if (o.app === 'admin_audit' && (m = o.message.match(/^File (?:with id "[^"]{0,40}" )?accessed: "([\s\S]*)"$/))) return { type: 'File accessed', category: 'data', outcome: 'success', time, src: ip(o.remoteAddr), user: o.user && o.user !== '--' ? String(o.user) : undefined, fields: { app: 'Nextcloud', path: m[1].slice(0, 500) } };
    return other('Nextcloud', o.message, { time, src: ip(o.remoteAddr), user: o.user && o.user !== '--' ? String(o.user) : undefined });
  }
  if ((m = line.match(/^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?) ([+-]\d\d:\d\d)\] \[[A-Z]{3}\] \[\d+\] ((?:Jellyfin|MediaBrowser|Emby)\.[\w.]{1,200}): (.*)$/))) {
    const time = parseTimestamp(m[1] + m[2], cfg), full = m[4], says = /\.UserManager$/.test(m[3]) ? full : '';
    if ((m = says.match(/^Authentication request for "?(.*?)"? has been denied \(IP: "?([^\s"()]+)"?\)\.?$/)) && !/has been denied/.test(m[1])) return login('Jellyfin', false, m[1], m[2], { time });
    if ((m = says.match(/^Authentication request for "?([^"]*?)"? has succeeded\.?$/))) return login('Jellyfin', true, m[1], undefined, { time });
    return other('Jellyfin', full, { time });
  }
  if ((m = line.match(/^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?)\]\[(vaultwarden::[\w:]{1,100})\]\[[A-Z]+\] (.*)$/))) {
    const time = parseTimestamp(m[1], cfg), says = m[3];
    if ((m = says.match(/^Username or password is incorrect\. Try again\. IP: ([0-9A-Fa-f.:]+)\. Username: (.*?)\.?$/))) return login('Vaultwarden', false, m[2], m[1], { time });
    if ((m = says.match(/^User (\S+) logged in successfully\. IP: ([0-9A-Fa-f.:]+?)\.?$/))) return login('Vaultwarden', true, m[1], m[2], { time });
    return other('Vaultwarden', says, { time });
  }
  if ((m = line.match(SYNOLOGY))) {
    const at = m[1] || m[2];
    return login('Synology', !m[5], m[3], m[4], at ? { time: parseTimestamp(at.replaceAll('/', '-'), cfg) } : {});
  }
  if (ts && (m = line.slice(ts.len).match(/^ [\w.-]{1,80} pve(?:daemon|proxy)\[\d+\]: (.*)$/))) {
    const bad = m[1].match(/^authentication failure; rhost=(\S*) user=(.*?) msg=/), good = m[1].match(/^<([^<>\s]+)> successful auth for user '\1'$/);
    return bad ? login('Proxmox', false, bad[2], bad[1]) : good ? login('Proxmox', true, good[1]) : other('Proxmox', m[1]);
  }
  return null;
}

/**
 * fail2ban's own log, straight from its file or through syslog. "Found" is one failed try it saw in another log,
 * so it isn't counted as a failed login too. It never records logins that worked.
 */
const FAIL2BAN = /^(?:[,.]\d{1,6})?\s+(?:([A-Za-z][\w.-]*)\s+)?fail2ban\.(\w+)\s*\[\d+\]:\s+[A-Z]+\s+(?:\[([\w.@-]{1,80})\]\s+)?(.*)$/;
function fail2ban(raw, ts, cfg, ctx) {
  if (!raw.includes('fail2ban.')) return null;
  // Its file format uses a comma before the milliseconds. Interpret it only
  // for this known parser, not an arbitrary CSV-looking timestamp prefix.
  if (!ts) {
    const comma = raw.match(/^\s*\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d,\d{1,6}(?=\s)/)?.[0];
    if (comma) ts = parseTimestamp(comma.replace(',', '.'), cfg);
  }
  const m = ts?.len && raw.slice(ts.len).match(FAIL2BAN); if (!m) return null;
  const [, host, part, jail, text] = m, says = text.trimEnd(), time = ctx.recordTime ?? ts;
  const hit = jail && says.match(part === 'filter' ? /^(Found) (\S+)(?: - .*)?$/ : part === 'actions' ? /^((?:Restore )?Ban|Unban) (\S+)$/ : /$^/), src = hit?.[2];
  if (!hit || IP_RE.exec(src)?.[0] !== src && !/^(?=(?:[^:]*:){2})[\da-f:]{3,39}$/i.test(src)) return { type: 'Other fail2ban message', category: 'system', outcome: null, time, host, fields: { jail, message: says.slice(0, 500) } };
  const type = hit[1] === 'Found' ? 'Failed try noticed' : hit[1] === 'Unban' ? 'Address unblocked' : 'Address blocked';
  return { type, category: 'network', outcome: type === 'Address unblocked' ? null : 'failure', time, src, host, fields: { jail, ...(hit[1] === 'Restore Ban' && { again: true }) } };
}

/**
 * Apache's and Nginx's error logs. They record wrong passwords for pages the web server protects itself, never the right ones.
 * Neither writes a time zone. Nginx puts the visitor's address after text the visitor can type, so if it could be read two ways it's left out.
 */
const NGINX_ERROR = /^(\d{4})\/(\d\d)\/(\d\d) (\d\d:\d\d:\d\d) \[[a-z]+\] \d+#\d+: (?:\*\d+ )?(.*)$/;
const APACHE_ERROR = /^\[\w{3} (\w{3}) +(\d{1,2}) (\d\d:\d\d:\d\d(?:\.\d{1,6})?) (\d{4})\] \[(?:\w+:)?[a-z]+\d?\] (\[pid \d+(?::tid \w+)?\] )?(.*)$/;
function webError(raw, ts, cfg, ctx) {
  if (raw.length > 20000) return null;
  // Through syslog, the web server's own line follows "web-01 nginx: ".
  const line = (ts?.len ? raw.slice(ts.len).replace(/^ (?:[\w.-]+ )?(?:nginx|apache2|httpd)(?:\[\d+\])?: /, '') : raw).trimEnd();
  const nginx = line.match(NGINX_ERROR), m = nginx || line.match(APACHE_ERROR); if (!m) return null;
  const stamp = nginx ? `${m[1]}-${m[2]}-${m[3]} ${m[4]}` : `${m[4]}-${String(MONTHS.indexOf(m[1]) + 1).padStart(2, '0')}-${m[2].padStart(2, '0')} ${m[3]}`;
  const own = parseTimestamp(stamp); if (!own) return null;
  const time = ctx.recordTime?.clock === 'abs' ? ctx.recordTime : own, app = nginx ? 'Nginx' : 'Apache';
  let text = nginx ? m[5] : m[6], src, bad, path;
  if (nginx) {
    const from = text.split(', client: ');
    if (from.length === 2) {
      src = from[1].match(/^[^\s,]+/)?.[0];
      // The message before the recorded client can contain visitor text.
      // Only take a complete, uniquely marked request from the server suffix.
      if (isAddress(src) && from[1].split(', request: ').length === 2)
        path = from[1].match(/^[^\s,]+, server: [^,]*, request: "[A-Z]+ ([^"\s]+) HTTP\/\d+(?:\.\d+)?"(?:, |$)/)?.[1];
    }
    bad = text.match(/^user "(.*?)"(?:: password mismatch|( was not found in ".*?")), client: /);
  } else {
    // Apache adds the port, without brackets even for IPv6. Before 2.4 there was neither a port nor a [pid].
    const client = text.match(/^(?:\(\w+\)[^[\]]{1,200}: )?\[client ([\da-fA-F:.]+)\] /);
    if (client) { src = m[5] ? client[1].replace(/:\d+$/, '') : client[1]; text = text.slice(client[0].length); }
    bad = text.match(/^(?:AH01617: )?user (.*?): authentication failure for "(.*?)": Password Mismatch(?:, referer: .*)?$/) || text.match(/^(?:AH01618: )?user (.*?)( not found): (\S+)(?:, referer: .*)?$/);
    path = bad?.[3] ?? bad?.[2];
  }
  if (!isAddress(src)) src = undefined;
  if (bad) return { type: 'Failed login', category: 'auth', outcome: 'failure', time, src, user: bad[1] || undefined, fields: { app, path, ...(/ not found/.test(bad[2] || '') && { invalidUser: true }) } };
  return { type: 'Other app message', category: 'system', outcome: null, time, src, fields: { app, message: text.slice(0, 500) } };
}

/**
 * PostgreSQL's own log. Only the "connection received" line has the address, so the process number links it to the login
 * and the commands that follow. Reads the usual start of a line (alone or with user@database), pgBadger's and Amazon RDS's.
 */
const PG_LEVEL = String.raw`(LOG|FATAL|ERROR|PANIC|WARNING|NOTICE|INFO|DEBUG[1-5]?|DETAIL|HINT|CONTEXT|STATEMENT|QUERY|LOCATION):  (.*)$`;
const PG_TIME = String.raw`^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d{1,6})?) ([A-Z]{2,5}|[+-]\d\d(?::?\d\d)?)`;
const PG_STARTS = [
  [new RegExp(String.raw`${PG_TIME} \[(\d+)\] (?:([^\s@]*)@(\S*) )?${PG_LEVEL}`), ['date', 'zone', 'pid', 'user', 'db', 'level', 'text']],
  [new RegExp(String.raw`${PG_TIME} \[(\d+)\]: (?:\[\d+-\d+\] )?(?:user=([^,]*),db=([^,]*),app=(.*?),client=(\S*) )?${PG_LEVEL}`), ['date', 'zone', 'pid', 'user', 'db', 'program', 'from', 'level', 'text']],
  [new RegExp(String.raw`${PG_TIME}:([^\s@]*?)(?:\(\d+\))?:([^\s@]*)@(\S*?):\[(\d+)\]:${PG_LEVEL}`), ['date', 'zone', 'from', 'user', 'db', 'pid', 'level', 'text']]
];
function postgres(line, ctx) {
  const log = ctx.postgres ??= { sessions: new Map(), open: false };
  // A long command goes on over the next lines, which start with a tab.
  if (log.open && line.startsWith('\t')) return { ...log.open, type: 'Other PostgreSQL event', category: 'system', outcome: null, fields: { message: line.trim().slice(0, 500) } };
  log.open = false;
  if (!/^\d{4}-\d\d-\d\d \d\d:/.test(line) || !line.includes(':  ')) return null;
  let p; for (const [re, names] of PG_STARTS) { const m = line.match(re); if (m) { p = Object.fromEntries(names.map((name, i) => [name, m[i + 1]])); break; } }
  if (!p) return null;
  const known = v => v && v !== '[unknown]' ? v : undefined, ip = v => IP_RE.exec(v || '')?.[0] === v ? v : undefined;
  const utc = /^(?:UTC|GMT)$/.test(p.zone), time = parseTimestamp(p.date + (utc ? 'Z' : /^[+-]/.test(p.zone) ? p.zone.padEnd(5, '0') : ''));
  const clock = clockGroup(time), zone = clock === 'abs' ? undefined : p.zone;
  const { level, text } = p, prefixUser = known(p.user), prefixDb = known(p.db), prefixSource = known(p.from);
  let session = log.sessions.get(p.pid);
  // A process number can be reused. A new connection, a second authorization,
  // contradictory prefix, or different clock cannot inherit the old login.
  const boundary = level === 'LOG' && (/^connection received: /.test(text) ||
    (session?.dbSession && /^connection authorized: /.test(text)));
  if (session && (boundary || !clock || session.clock !== clock || session.zone !== zone ||
    time.time < session.at || (prefixUser && session.user && prefixUser !== session.user) ||
    (prefixDb && session.db && prefixDb !== session.db) ||
    (prefixSource && session.source && prefixSource !== session.source))) {
    log.sessions.delete(p.pid); session = undefined;
  }
  session ??= {};
  if (log.sessions.has(p.pid)) session.at = time.time;
  const base = { host: undefined, time: time && { ...time, label: `PostgreSQL (${p.zone})` }, user: prefixUser || session.user,
    src: prefixSource ? ip(prefixSource) : session.src };
  const event = (type, category, outcome, fields = {}, more = {}) => ({ ...base, ...more, type, category, outcome, fields: {
    app: 'PostgreSQL', database: prefixDb || session.db, ...(session.dbSession && { dbSession: session.dbSession }), ...fields } });
  const other = () => event('Other PostgreSQL event', 'system', null, { message: `${level}: ${text}`.slice(0, 500) });
  // FATAL terminates this connection. Retain the current line's proof, not
  // the address or command context for any later use of its process number.
  if (level === 'FATAL' || level === 'PANIC') log.sessions.delete(p.pid);
  log.open = { host: undefined, time: base.time, user: base.user, src: base.src };
  // A login name can hold anything, even the start of another message. A line with two starts can't be trusted.
  if (/(?:LOG|FATAL):  \S/.test(text)) return /FATAL:  .*authentication failed for user/.test(text) ? event('Failed login', 'auth', 'failure', {}, { user: undefined, src: session.src }) : other();
  let m;
  if (level === 'LOG' && (m = text.match(/^connection received: host=(\S+)(?: port=\d+)?$/))) {
    if (clock) log.sessions.set(p.pid, { src: ip(m[1]), source: m[1], clock, zone, at: time.time });
    return event('Database connection opened', 'system', null, { database: prefixDb }, { src: ip(m[1]), user: undefined });
  }
  if (level === 'LOG' && (m = text.match(/^connection authorized: user=(\S+)(?: database=(\S+))?(?: .*)?$/))) {
    const db = m[2] || prefixDb;
    const dbSession = clock ? ctx.recordLine : undefined;
    if (clock) log.sessions.set(p.pid, { src: base.src, source: prefixSource || session.source, user: m[1], db, dbSession, clock, zone, at: time.time });
    return event('Successful login', 'auth', 'success', { database: db, dbSession }, { user: m[1] });
  }
  if (level === 'LOG' && text.startsWith('disconnection: ')) { log.sessions.delete(p.pid); return event('Session closed', 'auth', null); }
  if (level === 'FATAL' && (m = text.match(/^(?:[\w-]+ ){1,2}authentication failed for user "(.*)"$/) || text.match(/^role "(.*)" does not exist$/)))
    return event('Failed login', 'auth', 'failure', {}, { user: m[1] || undefined });
  if (level === 'FATAL' && (m = text.match(/^(?:no pg_hba\.conf entry|pg_hba\.conf rejects connection) for host "([^"\s]+)", user "([^"]*)"/)))
    return event('Database connection refused', 'network', 'failure', {}, { src: ip(m[1]), user: m[2] });
  if (level === 'LOG' && (m = text.match(/^(?:duration: [\d.]+ ms  )?(?:statement|execute [^:]{1,80}): (.*)$/))) {
    const query = m[1], fields = { query, ...databaseAction(query) }, ev = event('Database command', 'database', null, fields);
    if (log.sessions.has(p.pid)) Object.assign(session, { last: ev.fields });
    return ev;
  }
  // PostgreSQL logs a command before running it, then repeats it if it failed.
  if (level === 'STATEMENT' && session.last?.query === text) { session.last.refused = true; delete session.last.command; delete session.last.does; }
  return other();
}

/**
 * MySQL's and MariaDB's general log, which lists each command by connection number, and wrong passwords from the error log.
 * "Connect" can be written before the password is checked, so it only counts as a login once that connection runs something.
 */
const MYSQL_LINE = /^(?:(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d))|(\d\d)(\d\d)(\d\d) {1,2}(\d{1,2}:\d\d:\d\d))?\s{1,12}(\d{1,20}) (Connect|Query|Execute|Prepare|Init DB|Quit|Change user|Field List|Statistics|Processlist|Ping|Close stmt|Reset stmt|Fetch|Set option|Create DB|Drop DB|Refresh|Shutdown|Kill|Binlog Dump(?: GTID)?|Register Slave|Reset Connection)(?:\s(.*))?$/;
const MYSQL_ERROR = /^(\d{4}-\d\d-\d\d(?:T\d\d| {1,2}\d{1,2}):\d\d:\d\d(?:\.\d{1,6}(?:Z|[+-]\d\d:\d\d))?) \d+ \[(?:Note|Warning)\] (?:\[MY-\d+\] \[Server\] )?(Access denied for user .*)$/;
const MYSQL_DENIED = /^Access denied for user '(.*)'@'([^'\s]*)' \(using password: (?:YES|NO)\)$/;
const MYSQL_START = /^(?:\S+, Version: .+ started with:|Tcp port: \d+ +Unix socket: .*|Time +Id +Command +Argument)$/;
function mysql(raw, ctx) {
  const log = ctx.mysql ??= { sessions: new Map(), time: undefined }, line = raw.trimEnd();
  const ip = v => IP_RE.exec(v || '')?.[0] === v ? v : undefined;
  const event = (type, category, outcome, fields = {}, more = {}) => ({ host: undefined, user: undefined, time: log.time, ...more, type, category, outcome, fields: { app: 'MySQL', ...fields } });
  const other = (message, more) => event('Other MySQL event', 'system', null, { message: message.slice(0, 500) }, more);
  let m;
  if ((m = line.match(MYSQL_ERROR))) {
    const denied = m[2].match(MYSQL_DENIED), time = parseTimestamp(m[1].replace(/ +(\d):/, ' 0$1:').replace(/ {2}/, ' '));
    return denied ? event('Failed login', 'auth', 'failure', {}, { time: time && { ...time, label: 'MySQL' }, user: denied[1] || undefined, src: ip(denied[2]) }) : null;
  }
  // The server started again, so connection numbers do too.
  if (MYSQL_START.test(line)) { log.sessions.clear(); log.time = undefined; log.open = true; return other(line.replace(/\s+/g, ' ')); }
  if (!(m = line.match(MYSQL_LINE))) return null;
  const [, iso, yy, mo, day, clock6, id, command, arg = ''] = m;
  // MariaDB writes the time only when the second changes. The lines after it start with tabs.
  if (iso || yy) { const t = parseTimestamp(iso || `20${yy}-${mo}-${day} ${clock6.padStart(8, '0')}`); log.time = t && { ...t, label: 'MySQL' }; log.open = true; }
  else if (!log.open) return null;
  const clock = clockGroup(log.time), at = log.time?.time;
  let session = log.sessions.get(id);
  if (session && (command === 'Connect' || !clock || session.clock !== clock || at < session.at)) { log.sessions.delete(id); session = undefined; }
  if (command === 'Connect') {
    const denied = arg.match(MYSQL_DENIED);
    if (denied) return event('Failed login', 'auth', 'failure', {}, { user: denied[1] || undefined, src: ip(denied[2]) });
    // Visitors choose the names here. A second "@" could be a made-up address, so such a line isn't trusted.
    const p = arg.match(/^([^@]{0,100})@([^@\s]+)(?: as [^@\s]*)? on ([^@]*?)(?: using (?:TCP\/IP|SSL\/TLS|Socket|Named Pipe|Shared Memory))?$/);
    if (!p) return other(`Connect ${arg}`);
    if (clock) log.sessions.set(id, { user: p[1] || undefined, src: ip(p[2]), database: p[3].trim() || undefined, line: ctx.recordLine, clock, at });
    return event('Database connection opened', 'system', null, { database: p[3].trim() || undefined }, { user: p[1] || undefined, src: ip(p[2]) });
  }
  const who = session ? { user: session.user, src: session.src } : {};
  if (session) session.at = at;
  if (command === 'Quit' || command === 'Change user') { log.sessions.delete(id); return command === 'Quit' ? event('Session closed', 'auth', null, {}, who) : other(`${command} ${arg}`); }
  // Only a login that worked can run anything.
  if (session) (ctx.loggedIn ??= new Set()).add(session.line);
  if (session && command === 'Init DB') session.database = arg || undefined;
  const fields = { database: session?.database, ...(session && { dbSession: session.line }) };
  if (command === 'Query' || command === 'Execute') return event('Database command', 'database', null, { ...fields, query: arg, ...databaseAction(arg, true) }, who);
  return event('Other MySQL event', 'system', null, { ...fields, message: `${command} ${arg}`.trim().slice(0, 500) }, who);
}

const MYSQL_QUOTED = /'(?:[^'\\]|\\.|'')*'|"(?:[^"\\]|\\.|"")*"|`(?:[^`]|``)*`|--(?:\s.*)?$|#.*$|\/\*.*?\*\/|[\x01\x02]/g;
const PG_QUOTED = /'(?:[^']|'')*'|"(?:[^"]|"")*"|--.*$|\/\*.*?\*\/|[\x01\x02]/g;

/** What a database statement requests: runs a program, deletes data or reads a table. */
export function databaseAction(sql, isMysql = false) {
  // Quoted identifiers can themselves contain words like FROM, semicolons,
  // or commas. Hide their contents during recognition, then restore their
  // exact names, including escaped quotes. Never treat them as SQL commands.
  const start = sql.slice(0, 20000), identifiers = [], quote = isMysql ? '`' : '"';
  const token = m => `\x01${identifiers.push(m.slice(1, -1).replaceAll(quote + quote, quote)) - 1}\x02`;
  const mask = m => m[0] === quote ? token(m) : /['"]/.test(m[0]) ? "''" : ' ';
  const bare = start.replace(isMysql ? MYSQL_QUOTED : PG_QUOTED, m =>
    isMysql && m.startsWith('/*!') ? ` ${m.slice(3, -2).replace(/^\d+/, '').replace(MYSQL_QUOTED, mask)} ` : mask(m));
  const part = String.raw`(?:\x01\d+\x02|[\w$]+)`, fullName = String.raw`${part}(?:\.${part})*`, name = `(${fullName})`;
  const tidy = s => {
    const parts = s.split('.').map(p => p.replace(/\x01(\d+)\x02/g, (_, i) => identifiers[Number(i)]));
    if (parts.length > 1 && parts[0] === 'public') parts.shift();
    return parts.join('.');
  };
  if (/^\s*COPY\b.*\b(?:FROM|TO)\s+PROGRAM\s+''/i.test(bare)) return { does: 'program', command: sql.match(/\bPROGRAM\s+'((?:[^']|'')*)'/i)?.[1].replace(/''/g, "'") };
  const gone = [...bare.matchAll(new RegExp(String.raw`(?:^|;)\s*(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)\s+(?:IF\s+EXISTS\s+)?|TRUNCATE\s+(?:TABLE\s+)?(?:ONLY\s+)?|DELETE\s+FROM\s+(?=\S+\s*(?:;|$)))${name}((?:\s*,\s*${fullName})*)`, 'gi'))].flatMap(m => (m[1] + m[2]).split(',').map(s => tidy(s.trim())));
  if (gone.length) return { does: 'delete', tables: gone };
  const read = bare.match(new RegExp(String.raw`^\s*COPY\s+${name}(?:\s*\([^)]*\))?\s+TO\s+STDOUT`, 'i')) || bare.match(new RegExp(String.raw`^\s*(?:COPY\s*\(\s*)?SELECT\b.*?\bFROM\s+(?:ONLY\s+)?${name}`, 'i'));
  return read && !/^(?:pg_|(?:information_schema|performance_schema)\b)/i.test(tidy(read[1])) ? { does: 'read', tables: [tidy(read[1])] } : {};
}

// Programs that belong to Linux itself, right after the time and computer name, so a name inside a message doesn't count.
// Ones that check passwords or change accounts are left out: a line of theirs that Signal can't follow must stay unread.
/**
 * AWS network logs. A load balancer writes one line per web request, and names the server that answered it.
 * VPC Flow Logs write one line per direction, so each connection's answers get their own type: an answer isn't a new connection.
 */
const AWS_LB = /^(?:(?:https?|h2|grpcs?|wss?) )?(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z) (\S{1,200}) \[?([\da-fA-F.:]{2,45}?)\]?:\d{1,5} (?:-|\[?([\da-fA-F.:]{2,45}?)\]?:\d{1,5}) (?:-?\d[\d.]{0,20} ){3}(\d{3}|-) (\d{3}|-) \d{1,20} (\d{1,20}) "(\S{1,20}) (\S+) [^"\s]{1,20} ?"(?: "((?:[^"\\]|\\.)*)")?/;
const FLOW_USUAL = 'version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status'.split(' ');
const FLOW_HEADING = /^(?=.*\bsrcaddr\b)(?=.*\bdstaddr\b)[a-z][a-z\d-]*(?: [a-z][a-z\d-]*){3,40}\s*$/;
const FLOW_LINE = /^\d{1,2} (?:\d{12}|unknown) eni-\w+ /;
const FLOW_PROTO = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6' };
export const isAddress = v => typeof v === 'string' && pfLiteral(v, v.includes(':'));
function aws(raw, ctx) {
  const lb = raw.match(AWS_LB);
  if (lb) {
    const [, at, balancer, src, dst, code, targetCode, bytes, method, url, agent] = lb, time = parseTimestamp(at), status = Number(code), targetStatus = /^\d{3}$/.test(targetCode) ? Number(targetCode) : undefined;
    // "-" means the visitor left before any answer.
    if (!time || !isAddress(src) || dst && !isAddress(dst)) return { unread: true };
    const [, site, path] = url.match(/^[a-z]{2,5}:\/\/([^/?]*)(.*)$/i) || [, undefined, url];
    return { time, host: undefined, type: 'Web request', category: 'web', outcome: !status ? null : status >= 400 ? 'failure' : 'success', src,
      fields: { method, path: path || '/', status: status || undefined, bytes: Number(bytes), agent: agent === '-' ? undefined : agent, site: site?.replace(/:(?:80|443)$/, '') || undefined, dst, balancer, targetStatus } };
  }
  if (!ctx.flow && !raw.includes(' eni-')) return null;
  // "aws logs tail" puts a time and the stream's name first.
  const cells = raw.replace(/^\d{4}-\d\d-\d\dT\S{8,30} \S{1,512} (?=\d{1,2} (?:\d{12}|unknown) )/, '').trimEnd().split(' ');
  const names = ctx.flow?.length === cells.length ? ctx.flow : cells.length === FLOW_USUAL.length && FLOW_LINE.test(cells.join(' ')) ? FLOW_USUAL : null;
  if (!names) return null;
  const f = Object.fromEntries(names.map((name, i) => [name, cells[i] === '-' ? undefined : cells[i]])), at = /^\d{9,11}$/.test(f.start || '') ? Number(f.start) * 1000 : null;
  if (!at) return null;
  const event = (type, category, outcome, src, fields) => ({ time: { time: at, clock: 'abs', label: 'VPC Flow Logs (UTC)' }, host: undefined, type, category, outcome, src, fields });
  const flowStatus = /^(?:OK|NODATA|SKIPDATA)$/.test(f['log-status'] || '') ? f['log-status'] : undefined;
  const endTime = /^\d{9,11}$/.test(f.end || '') && Number(f.end) * 1000 >= at ? new Date(Number(f.end) * 1000).toISOString() : undefined;
  if (flowStatus === 'NODATA' || flowStatus === 'SKIPDATA') return event(flowStatus === 'SKIPDATA' ? 'Flow log gap' : 'Routine message', 'system', null, undefined, { program: 'VPC Flow Logs', message: flowStatus === 'NODATA' ? 'no traffic in this period' : 'AWS missed some traffic in this period', flowStatus, interface: f['interface-id'], flowEnd: endTime });
  if (!isAddress(f.srcaddr) || !isAddress(f.dstaddr) || !/^(?:ACCEPT|REJECT)$/.test(f.action || '')) return { unread: true };
  const number = k => /^\d{1,15}$/.test(f[k] || '') ? Number(f[k]) : undefined, sport = number('srcport'), dport = number('dstport'), denied = f.action === 'REJECT';
  // A '-' or an omitted custom column is unavailable, not a bogus port. Reject a present
  // but invalid endpoint instead of allowing it to drive port or transfer findings.
  const badPort = (key, value) => f[key] !== undefined && !(Number.isInteger(value) && value >= 0 && value <= 65535);
  const packetSrc = f['pkt-srcaddr'], packetDst = f['pkt-dstaddr'], flowDirection = f['flow-direction'];
  if (badPort('srcport', sport) || badPort('dstport', dport) || [packetSrc, packetDst].some(v => v !== undefined && !isAddress(v)) || flowDirection !== undefined && !/^(?:ingress|egress)$/.test(flowDirection)) return { unread: true };
  // The log doesn't say who spoke first. Answers go from a service's low port back to a high one, or carry the SYN-ACK flags.
  const answer = number('tcp-flags') === 18 || sport > 0 && (sport < 32768 && dport >= 32768 || !denied && sport < 1024 && dport >= 1024);
  // Packet-level addresses can differ from the interface record. Keep both exactly as supplied;
  // neither proves which device or person sent the traffic.
  const fields = { dst: f.dstaddr, dport, proto: FLOW_PROTO[f.protocol] || f.protocol, bytes: number('bytes'), interface: f['interface-id'], flowStatus, flowEnd: endTime,
    awsSourcePort: sport, awsPacketSrc: packetSrc, awsPacketDst: packetDst, awsDirection: flowDirection };
  // The same private IP can appear in unrelated accounts, and a flow can be logged by multiple interfaces.
  // Keep a stable scope and deduplication key only when the required recorded fields are present.
  const account = /^\d{12}$/.test(f['account-id'] || '') ? f['account-id'] : null, iface = /^eni-\w+$/.test(f['interface-id'] || '') ? f['interface-id'] : null;
  const end = number('end'), packets = number('packets'), protocol = number('protocol');
  const scope = account && iface ? JSON.stringify([account, iface, f['vpc-id'] || null]) : null;
  const identity = scope && Number.isSafeInteger(sport) && sport <= 65535 && Number.isSafeInteger(dport) && dport <= 65535 && Number.isSafeInteger(protocol) && protocol <= 255 && Number.isSafeInteger(packets) && Number.isSafeInteger(fields.bytes) && Number.isSafeInteger(end) && end >= at / 1000 && f['log-status'] === 'OK'
    ? JSON.stringify([scope, f.srcaddr, f.dstaddr, sport, dport, protocol, packets, fields.bytes, at, end, f.action]) : null;
  const flow = (type, extra) => ({ ...event(type, 'network', denied ? 'failure' : 'success', f.srcaddr, { ...fields, ...extra }), flowScope: identity ? scope : null, flowIdentity: identity });
  if (answer) return flow('Network answer', { sport });
  return flow(denied ? 'Firewall deny' : 'Firewall allow', !denied && ipContext(f.srcaddr) !== 'private' ? { inbound: true } : {});
}

const SYSTEM = /^\s+[\w.:-]{1,255}\s+(systemd(?:-[a-z-]+)?|kernel|dbus-daemon|NetworkManager|nm-dispatcher|wpa_supplicant|dhclient|dhcpcd|rsyslogd|chronyd|ntpd|snapd|udisksd|avahi-daemon|ModemManager|irqbalance|thermald|smartd|anacron|multipathd|auditd|firewalld)(?:\[(\d+)\])?:\s+(\S.*)/;

const parsers = [
  { id: 'aws', name: 'AWS load balancers and VPC Flow Logs', parse: (line, ts, cfg, ctx) => aws(line, ctx) },
  { id: 'postgres', name: 'PostgreSQL', parse: (line, ts, cfg, ctx) => postgres(line, ctx) },
  { id: 'mysql', name: 'MySQL and MariaDB', parse: (line, ts, cfg, ctx) => mysql(line, ctx) },
  { id: 'home', name: 'Home servers (Home Assistant, Nextcloud, Jellyfin, Vaultwarden, Synology, Proxmox)', parse: selfHosted },
  { id: 'auditd', name: 'Linux auditd', parse: (line, ts, cfg, ctx) => auditd(line, ctx) },
  { id: 'ids', name: 'Network monitors (Suricata, Snort)', parse: networkMonitor },
  {
    id: 'json', name: 'JSON lines (incl. CloudTrail, Google Cloud, Microsoft 365, Microsoft Entra, Google Workspace, Okta, GitHub, Kubernetes audit)',
    parse(line, ts, cfg) {
      const t = line.trim(); if (!t.startsWith('{')) return null;
      let o; try { o = JSON.parse(t); } catch { return null; }
      const flat = {}; const walk = (v, p) => { if (v && typeof v === 'object' && !Array.isArray(v)) for (const k in v) walk(v[k], p ? `${p}.${k}` : k); else flat[p.toLowerCase()] = v; }; walk(o, '');
      const tsv = pick(flat, 'timestamp', '@timestamp', 'time', 'ts', 'eventtime', 'date');
      let time = null;
      if (typeof tsv === 'number') time = { time: tsv > 1e12 ? tsv : tsv * 1000, clock: 'abs', label: 'JSON epoch' };
      else if (typeof tsv === 'string') time = parseTimestamp(tsv, cfg);
      const action = String(pick(flat, 'event.action', 'action', 'event', 'eventname', 'type', 'message', 'msg') ?? '').toLowerCase();
      const outcomeRaw = String(pick(flat, 'event.outcome', 'outcome', 'result', 'status') ?? '').toLowerCase();
      const outcome = /fail|deny|denied|error|reject|invalid/.test(outcomeRaw + ' ' + action) ? 'failure' : /success|ok|accept|allow|pass/.test(outcomeRaw + ' ' + action) ? 'success' : null;
      const src = pick(flat, 'source.ip', 'src_ip', 'srcip', 'src', 'client_ip', 'clientip', 'ip', 'remote_addr', 'sourceipaddress');
      const user = pick(flat, 'user.name', 'user', 'username', 'usr', 'account', 'useridentity.username');
      if (o.Workload && o.Operation && o.CreationTime) return microsoft365(o, flat, cfg);
      const azure = entra(o, cfg); if (azure) return azure;
      const hub = github(o, time, cfg); if (hub) return hub;
      const workspace = googleWorkspace(o, cfg); if (workspace) return workspace;
      if (o.eventType && o.published && o.actor) return okta(o, flat, parseTimestamp(String(o.published), cfg));
      if (flat.eventsource && flat.eventname) return cloudTrail(o, flat, time);
      if (o.protoPayload?.serviceName && o.protoPayload.methodName) return googleCloud(o, time);
      if (String(flat.apiversion || '').startsWith('audit.k8s.io')) return k8sAudit(o, flat, time ?? parseTimestamp(String(flat.requestreceivedtimestamp || flat.stagetimestamp || ''), cfg));
      const web = webJson(o, flat, time); if (web) return web;
      let type = 'Other', category = 'system';
      if (/login|logon|auth|signin|sign-in|ssh/.test(action)) { category = 'auth'; type = outcome === 'failure' ? 'Failed login' : outcome === 'success' ? 'Successful login' : 'Authentication'; }
      else if (/request|http|get|post/.test(action) || pick(flat, 'http.request.method', 'method')) { category = 'web'; type = 'Web request'; }
      else if (/deny|drop|block|firewall/.test(action)) { category = 'network'; type = 'Firewall deny'; }
      else if (/sudo|privilege|elevat/.test(action)) { category = 'priv'; type = 'Privileged command'; }
      else if (/user.?creat|account.?creat|useradd/.test(action)) { category = 'account'; type = 'Account created'; }
      else if (/mfa|2fa|authenticator|device.?regist|security.?key/.test(action)) { category = 'account'; type = 'MFA device registered'; }
      else if (/download|export|file.?read|object.?get|exfil/.test(action)) { category = 'data'; type = 'File accessed'; }
      return { time, type, category, outcome, src: src && String(src), user: user && String(user), fields: { action, ...whereabouts(flat['source.geo.city_name'], flat['source.geo.country_name'] || flat['source.geo.country_iso_code'], flat['source.geo.location.lat'], flat['source.geo.location.lon']), path: pick(flat, 'url.path', 'path', 'uri', 'url'), status: Number(pick(flat, 'http.response.status_code', 'status_code', 'status')) || undefined, method: pick(flat, 'http.request.method', 'method'), dport: Number(pick(flat, 'destination.port', 'dst_port', 'dpt', 'dport')) || undefined } };
    }
  },
  {
    id: 'web', name: 'Web access (Common/Combined)',
    parse(line) {
      // A server with several sites can put the site's name first: "shop.example:443 203.0.113.5 - - [...".
      const site = line.match(/^([\w.-]+(?::\d+)?) (?=[\da-fA-F.:]+ \S+ \S+ \[)/)?.[1];
      const m = (site ? line.slice(site.length + 1) : line).match(/^(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) (\S+)(?: (HTTP\/[\d.]+))?" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?/);
      if (!m) return null;
      return { time: webTime(m[3]), type: 'Web request', category: 'web', outcome: Number(m[7]) >= 400 ? 'failure' : 'success', src: m[1], user: m[2] !== '-' ? m[2] : undefined,
        fields: { method: m[4], path: m[5], status: Number(m[7]), bytes: m[8] === '-' ? 0 : Number(m[8]), referrer: m[9], agent: m[10], ...(site && { site }) } };
    }
  },
  { id: 'weberror', name: 'Web server errors (Apache, Nginx)', parse: webError },
  {
    id: 'w3c', name: 'IIS, Windows Firewall and CloudFront',
    parse(line, ts, cfg, ctx) { return w3c(line, ctx); }
  },
  {
    id: 'sysmon', name: 'Sysmon (Windows)',
    parse(line) {
      if (!/\bChannel="Microsoft-Windows-Sysmon\/Operational"/.test(line)) return null;
      const f = kv(line), id = Number(f.eventid);
      if (!id || f.channel !== 'Microsoft-Windows-Sysmon/Operational') return null;
      // Written as COMPANY\name. Windows' own accounts aren't people, so they are kept apart.
      const account = pick(f, 'user', 'sourceuser')?.replace(/^.*\\/, ''), own = /^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|(DWM|UMFD)-\d+)$/i.test(account || '');
      const base = { user: own ? undefined : account, fields: { eventId: id, runAs: own ? account : undefined, process: pick(f, 'image', 'sourceimage') } };
      const made = (type, category, more, extra = {}) => ({ ...base, ...extra, type, category, outcome: null, fields: { ...base.fields, ...more } });
      if (id === 1) return made('Process created', 'process', { command: pick(f, 'commandline', 'image'), parent: pick(f, 'parentimage') });
      if (id === 3) return made(f.initiated === 'false' ? 'Program was connected to' : 'Program connected out', 'network', { dst: pick(f, 'destinationip'), dport: Number(f.destinationport) || undefined, proto: pick(f, 'protocol') }, { src: pick(f, 'sourceip') });
      if (id === 10) return made('Program opened another', 'process', { target: pick(f, 'targetimage'), access: pick(f, 'grantedaccess') });
      if (id === 11) return made('File created', 'system', { path: pick(f, 'targetfilename') });
      if (id === 13) return made('Registry changed', 'system', { path: pick(f, 'targetobject'), value: pick(f, 'details') });
      if (id === 22) return made('Name looked up', 'network', { name: pick(f, 'queryname') });
      return made('Other Windows event', 'system', {});
    }
  },
  {
    id: 'defender', name: 'Microsoft Defender Antivirus',
    parse(line) {
      if (!/\bChannel="Microsoft-Windows-Windows Defender\/Operational"/.test(line)) return null;
      const f = kv(line), id = Number(f.eventid);
      if (!id || f.channel !== 'Microsoft-Windows-Windows Defender/Operational') return null;
      const account = pick(f, 'detectionuser', 'user')?.replace(/^.*\\/, ''), action = pick(f, 'actionname');
      const user = /^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE)$/i.test(account || '') ? undefined : account;
      // Paths are written as "file:_C:\\a.exe; file:_C:\\b.exe".
      const path = pick(f, 'path')?.split(/;\s*(?=\w+:_)/)[0].replace(/^\w+:_/, '').replace(/->.*$/, '');
      const made = (type, more) => ({ type, category: 'defense', outcome: null, user, fields: { eventId: id, ...more } });
      const threat = { threat: pick(f, 'threatname') || 'something harmful', path, process: pick(f, 'processname') };
      if (id === 1006 || id === 1116) return made('Malware found', threat);
      if (id === 1007 || id === 1117) return made(/^(?:clean|quarantine|remove|block)/i.test(action || '') ? 'Malware stopped' : 'Malware left in place', { ...threat, action });
      if (id === 1008 || id === 1118 || id === 1119) return made('Malware left in place', { ...threat, action, problem: pick(f, 'errordescription') });
      if (id === 5001 || id === 5010 || id === 5012) return made('Antivirus switched off', {});
      if (id === 5007) return made('Antivirus settings changed', { value: pick(f, 'newvalue') });
      if (id === 5013) return made('Antivirus change refused', {});
      return { ...made('Other Windows event', {}), category: 'system' };
    }
  },
  {
    id: 'windows', name: 'Windows Security (key=value)',
    parse(line) {
      if (!/\bEvent(?:ID|Code)\s*[=:]\s*\d{4}\b/i.test(line)) return null;
      const f = kv(line.replace(/\bEvent(?:ID|Code)\s*:\s*/i, 'EventID='));
      const id = Number(pick(f, 'eventid', 'eventcode'));
      let user = pick(f, 'targetusername', 'account_name', 'accountname', 'user', 'subjectusername');
      let domain; if (id === 4769) [user, domain] = (user || '').split('@'); // written as name@DOMAIN, unlike other events
      // Here AccountName is who the service runs as, not who installed it. Event 7045 doesn't say who did.
      if (id === 4697 || id === 7045) user = id === 4697 ? pick(f, 'subjectusername')?.replace(/^.*\$$/, '') || undefined : undefined;
      const src = pick(f, 'ipaddress', 'source_network_address', 'sourcenetworkaddress', 'src')?.replace(/^::ffff:(?=\d+\.)/i, '');
      const map = {
        4624: ['Successful login', 'auth', 'success'], 4625: ['Failed login', 'auth', 'failure'],
        4672: ['Special privileges assigned', 'priv', null], 4720: ['Account created', 'account', null],
        4728: ['Added to privileged group', 'account', null], 4732: ['Added to privileged group', 'account', null],
        4634: ['Session closed', 'auth', null], 4647: ['Session closed', 'auth', null],
        4740: ['Account locked out', 'auth', 'failure'], 1102: ['Audit log cleared', 'defense', null], 4688: ['Process created', 'process', null],
        4769: ['Service ticket requested', 'auth', null], 4697: ['Service installed', 'system', null], 7045: ['Service installed', 'system', null]
      }[id];
      const other = { user, fields: { eventId: id } };
      if (!map) return { ...other, type: 'Other Windows event', category: 'system', outcome: null };
      // Windows logs itself in all day long. Those aren't people, so they don't count as logins.
      if ((id === 4624 || id === 4672 || id === 4634) && (/^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|(DWM|UMFD)-\d+)$/i.test(user || '') || /\$$/.test(user || '') || /^[05]$/.test(pick(f, 'logontype') || '')))
        return { ...other, type: 'Windows background activity', category: 'system', outcome: null, fields: { eventId: id, logonType: pick(f, 'logontype') } };
      return { type: map[0], category: map[1], outcome: map[2], src: src && !/^(::1|127\.0\.0\.1|-)$/.test(src) ? src : undefined, user, fields: { eventId: id, logonType: pick(f, 'logontype'), process: pick(f, 'newprocessname', 'processname'), parent: pick(f, 'parentprocessname'), command: pick(f, 'commandline'), group: pick(f, 'groupname', 'targetgroup'),
        ...((id === 4697 || id === 7045) && { service: pick(f, 'servicename'), command: pick(f, 'servicefilename', 'imagepath') }),
        ...(id === 4769 && { service: pick(f, 'servicename'), domain, encryption: pick(f, 'ticketencryptiontype'), status: pick(f, 'status') }) } };
    }
  },
  {
    id: 'cisco', name: 'Cisco routers and switches (IOS)',
    parse(line, ts, cfg) { return cisco(line, cfg); }
  },
  {
    id: 'fortigate', name: 'FortiGate firewalls',
    parse: (line, ts, cfg, ctx) => fortigate(line, cfg, ctx)
  },
  { id: 'paloalto', name: 'Palo Alto firewalls', parse: (line, ts, cfg, ctx) => paloalto(line, cfg, ctx) },
  { id: 'pfsense', name: 'pfSense and OPNsense firewalls', parse: pfsense },
  { id: 'mikrotik', name: 'MikroTik routers', parse: mikrotik },
  { id: 'openvpn', name: 'OpenVPN servers', parse: openvpn },
  { id: 'fail2ban', name: 'fail2ban', parse: fail2ban },
  {
    id: 'asa', name: 'Cisco firewalls (ASA)',
    parse(line, ts, cfg, ctx) { return asa(line, cfg, ctx); }
  },
  { id: 'mail', name: 'Email servers (Postfix, Dovecot)', parse: mail },
  { id: 'dns', name: 'DNS lookups (dnsmasq, Pi-hole, BIND)', parse: dns },
  {
    id: 'firewall', name: 'Firewall (iptables / key=value)',
    parse(line) {
      if (!/\bSRC=\S+/.test(line)) return null;
      const f = kv(line);
      const denied = /\b(DROP|REJECT|DENY|BLOCK)(ED)?\b/i.test(line);
      const allowed = /\b(ACCEPT|ALLOW)(ED)?\b/i.test(line);
      if (!denied && !allowed) return null;
      return { type: denied ? 'Firewall deny' : 'Firewall allow', category: 'network', outcome: denied ? 'failure' : 'success', src: f.src,
        fields: { dst: f.dst, dport: Number(f.dpt) || undefined, proto: f.proto } };
    }
  },
  {
    id: 'sshd', name: 'OpenSSH (sshd)',
    parse(line) {
      // Newer OpenSSH splits the server up, so logins come from "sshd-session".
      if (!/\bsshd(?:-session|-auth)?(?:\[\d+\])?:/.test(line)) return null;
      let m = line.match(/Failed (password|publickey|keyboard-interactive\S*) for (invalid user )?(\S+) from (\S+)/);
      if (m) return { type: 'Failed login', category: 'auth', outcome: 'failure', src: m[4], user: m[3], fields: { method: m[1], invalidUser: Boolean(m[2]) } };
      m = line.match(/Accepted (password|publickey|keyboard-interactive\S*) for (\S+) from (\S+)/);
      if (m) return { type: 'Successful login', category: 'auth', outcome: 'success', src: m[3], user: m[2], fields: { method: m[1] } };
      m = line.match(/Invalid user (\S*) from (\S+)/);
      if (m) return { type: 'Invalid user', category: 'auth', outcome: 'failure', src: m[2], user: m[1] || undefined, fields: { invalidUser: true } };
      m = line.match(/Disconnected from (?:authenticating |invalid )?user (\S+) (\S+)/) || line.match(/Connection closed by (?:authenticating |invalid )?user (\S+) (\S+)/);
      if (m) return { type: 'Session closed', category: 'auth', outcome: null, src: m[2], user: m[1], fields: {} };
      return null;
    }
  },
  {
    id: 'sudo', name: 'sudo',
    parse(line) {
      if (!/\bsudo(?:\[\d+\])?:/.test(line)) return null;
      const m = line.match(/sudo(?:\[\d+\])?:\s*(\S+)\s*:/);
      if (!m || !/COMMAND=|incorrect password|NOT in sudoers/.test(line)) return null;
      const failed = /incorrect password|not allowed|NOT in sudoers/i.test(line);
      return { type: failed ? 'Privilege denied' : 'Privileged command', category: 'priv', outcome: failed ? 'failure' : 'success', user: m[1],
        fields: { runAs: line.match(/USER=(\S+)/)?.[1], command: line.match(/COMMAND=(.*)$/)?.[1]?.trim() } };
    }
  },
  {
    id: 'mac', name: 'Mac approvals and screen sharing',
    parse(line) {
      let m = line.match(/\bscreensharingd(?:\[\d+\])?:.*?Authentication: (\w+) :: User Name: (.*?) :: Viewer Address: (\S+)/);
      if (m) { const ok = /^SUCC/i.test(m[1]); return { type: ok ? 'Successful login' : 'Failed login', category: 'auth', outcome: ok ? 'success' : 'failure', user: m[2] || undefined, src: m[3], fields: { method: 'screen sharing' } }; }
      m = line.match(/\bauthd(?:\[\d+\])?:.*?(Succeeded|Failed) (?:authorizing|to authorize) right '([^']+)' by client '([^']+)'/);
      if (!m) return null;
      const ok = m[1] === 'Succeeded', unlock = m[2] === 'system.login.screensaver';
      return { type: unlock ? (ok ? 'Screen unlocked' : 'Screen unlock failed') : ok ? 'System change approved' : 'System change refused', category: 'system', outcome: ok ? 'success' : 'failure', fields: { right: m[2], program: m[3] } };
    }
  },
  {
    id: 'routine', name: 'Routine Linux login messages',
    parse(line) {
      const m = line.match(/\b(sshd(?:-session|-auth)?|sudo|su|CRON|systemd-logind|passwd)(?:\[\d+\])?:\s*(pam_unix\([^)]*\): session (?:opened|closed) for user (\S+?)(?:\(|\s|$).*|Server listening on .*|Received disconnect from .*|Connection (?:closed|reset) by .*)/);
      return m ? { type: 'Routine message', category: 'system', outcome: null, user: m[3], fields: { program: m[1], message: m[2] } } : null;
    }
  },
  {
    id: 'accounts', name: 'Linux account changes',
    parse(line) {
      let m = line.match(/\buseradd(?:\[\d+\])?:\s*new user: name=([^,\s]+)/);
      if (m) return { type: 'Account created', category: 'account', user: m[1], fields: {} };
      m = line.match(/\busermod(?:\[\d+\])?:\s*add '([^']+)' to (?:shadow )?group '([^']+)'/);
      if (m) return { type: 'Added to privileged group', category: 'account', user: m[1], fields: { group: m[2] } };
      m = line.match(/\bpasswd(?:\[\d+\])?:.*password changed for (\S+)/);
      if (m) return { type: 'Password changed', category: 'account', user: m[1], fields: {} };
      m = line.match(/\bCRON(?:\[\d+\])?:\s*\((\S+)\) CMD \((.*)\)/);
      if (m) return { type: 'Scheduled task ran', category: 'process', user: m[1], fields: { command: m[2] } };
      m = line.match(/\bcrontab(?:\[\d+\])?:\s*\((\S+)\) (REPLACE|DELETE|LIST|BEGIN EDIT|END EDIT) \(([^)\s]+)\)/);
      if (m) return { type: /^(REPLACE|DELETE)$/.test(m[2]) ? 'Timed jobs changed' : 'Routine message', category: 'system', user: m[3], fields: { program: 'crontab', by: m[1], message: m[2] } };
      return null;
    }
  },
  {
    id: 'system', name: 'Linux services and system messages',
    parse(line, ts) {
      const m = ts?.len && line.slice(ts.len).match(SYSTEM); if (!m) return null;
      const [, program, pid, text] = m, message = text.slice(0, 500).trimEnd(), event = (type, more) => ({ type, category: 'system', outcome: null, fields: { program, message, ...(program === 'systemd' && pid && pid !== '1' && { scope: 'user instance' }), ...more } });
      // A cut firewall line stays unread, so nobody takes it for ordinary chatter.
      if (program === 'kernel' && /\b(?:SRC|DST|IN|OUT)=|\b(?:UFW|IPTABLES)\b/i.test(text)) return null;
      if (program === 'kernel' && /^(?:\[ *[\d.]+\] )?usb-storage \S+ USB Mass Storage device detected/.test(text)) return event('USB drive plugged in');
      const s = program === 'systemd' && (!pid || pid === '1') && (message.match(/^(Started|Stopped|Finished) (?:([\w@.\\:-]+)\.service - .*|(?!target |[\w@.\\:-]+\.(?!service\b)[a-z]+ - )(.+?)\.?)$/) || message.match(/^()([\w@.\\:-]+)\.service: Failed with result /));
      return s ? event(`Service ${s[1].toLowerCase() || 'failed'}`, { service: s[2] || s[3].replace(/\.service$/, '') }) : event('Other system message');
    }
  }
];

export const PARSERS = parsers.map(({ id, name }) => ({ id, name }));

/** Access-log status records a response, not an authentication result. */
function wordpressLogin(ev) {
  const { method, path, status } = ev.fields || {};
  if (ev.type !== 'Web request' || method !== 'POST' || !/^[^?]*\/wp-login\.php(?:\?|$)/i.test(path) || /[?&]action=(?!login(?:&|$))/i.test(path)) return ev;
  return [200, 302, 401, 403, 429].includes(status) ? { ...ev, fields: { ...ev.fields, app: 'WordPress', wpLogin: true } } : ev;
}

/** Assign traffic only to one earlier, still-unambiguous GlobalProtect record. */
function paloVpnProof(events) {
  if (!events.some(e => e.paloVpnChange === 'connect')) return;
  const scopes = new Map(), clocks = new Map(), sessionClocks = new Map(), userCloseClocks = new Map();
  const session = e => JSON.stringify([e.user, e.src]);
  const noteClock = (map, key, clock) => { const set = map.get(key) ?? new Set(); set.add(clock); map.set(key, set); };
  for (const e of events) {
    if (e.parser !== 'paloalto' || !e.time || !e.fields?.paloSerial || /^0+$/.test(e.fields.paloSerial) || !e.fields?.paloVsys || /^0+$/.test(e.fields.paloVsys)) continue;
    const clock = clockGroup(e.time); if (!clock) continue;
    const base = JSON.stringify([e.fields.paloSerial, e.fields.paloVsys]), scope = JSON.stringify([base, clock]);
    const flow = ['Firewall allow', 'Firewall deny', 'Network alert'].includes(e.type);
    if (!e.paloVpnChange && !flow) continue;
    const group = scopes.get(scope) ?? { base, rows: [] }; group.rows.push(e); scopes.set(scope, group);
    if (e.paloVpnChange) {
      for (const address of e.paloTunnelIps) noteClock(clocks, JSON.stringify([base, address]), clock);
      if (!e.paloTunnelIps.length || e.paloVpnChange === 'connect') noteClock(sessionClocks, JSON.stringify([base, session(e)]), clock);
      if (e.paloVpnChange === 'close' && !e.paloTunnelIps.length) noteClock(userCloseClocks, JSON.stringify([base, e.user]), clock);
    }
  }
  const order = e => e.paloVpnChange === 'close' ? 0 : e.paloVpnChange === 'connect' ? 1 : 2;
  for (const { base, rows } of scopes.values()) {
    const active = new Map(), sessions = new Map(), byPair = new Map(), users = new Map(), closeAt = new Map(), sessionCloseAt = new Map(), userCloseAt = new Map();
    const add = (map, key, lease) => { const set = map.get(key) ?? new Set(); set.add(lease); map.set(key, set); };
    const pair = (e, address) => JSON.stringify([session(e), address]);
    const remove = lease => { active.get(lease.address)?.delete(lease); sessions.get(session(lease.event))?.delete(lease); byPair.get(pair(lease.event, lease.address))?.delete(lease); users.get(lease.event.user)?.delete(lease); };
    // Compare the recorded clocks, not import order. Close and connect boundaries precede
    // traffic at the same timestamp, but equal-time connections cannot prove who came first.
    rows.sort((a,b) => a.time.time - b.time.time || order(a) - order(b) || a.n - b.n);
    for (const e of rows) {
      if (e.paloVpnChange === 'connect') {
        for (const address of e.paloTunnelIps) {
          const uncertain = closeAt.get(address) === e.time.time || sessionCloseAt.get(session(e)) === e.time.time || userCloseAt.get(e.user) === e.time.time;
          const lease = { address, event: e, uncertain }; add(active, address, lease); add(sessions, session(e), lease); add(byPair, pair(e, address), lease); add(users, e.user, lease);
        }
      } else if (e.paloVpnChange === 'close') {
        for (const address of e.paloTunnelIps) closeAt.set(address, e.time.time);
        if (!e.paloTunnelIps.length) { sessionCloseAt.set(session(e), e.time.time); userCloseAt.set(e.user, e.time.time); }
        const matches = e.paloTunnelIps.length ? e.paloTunnelIps.flatMap(address => [...(byPair.get(pair(e,address)) ?? [])]) : [...(sessions.get(session(e)) ?? [])];
        for (const lease of matches) remove(lease);
        // An address-only close with no matching session makes any existing association uncertain.
        if (!matches.length) {
          for (const address of e.paloTunnelIps) for (const lease of [...(active.get(address) ?? [])]) remove(lease);
          if (!e.paloTunnelIps.length) for (const lease of [...(users.get(e.user) ?? [])]) remove(lease);
        }
      } else {
        const candidates = active.get(e.src);
        if (candidates?.size !== 1 || clocks.get(JSON.stringify([base, e.src]))?.size > 1) continue;
        const { event: lease, uncertain } = candidates.values().next().value;
        const closeClocks = userCloseClocks.get(JSON.stringify([base, lease.user]));
        if (uncertain || closeAt.get(e.src) === e.time.time || userCloseAt.get(lease.user) === e.time.time || lease.time.time >= e.time.time || e.user && e.user !== lease.user || sessionClocks.get(JSON.stringify([base, session(lease)]))?.size > 1 || closeClocks && [...closeClocks].some(clock => clock !== clockGroup(e.time))) continue;
        e.fields = { ...e.fields, paloVpnLease: lease.n };
      }
    }
  }
}

// App-created metadata between separately imported inputs. It contains no file name and is never log evidence.
export const INPUT_BOUNDARY = '# Signal: separate log input';
export const UNREAD_AUDIT = '# Signal: unread audit CSV record ';
export const joinLogInputs = parts => parts.map(text => text.trimEnd()).filter(Boolean).join(`\n${INPUT_BOUNDARY}\n`);

// Same nonblank, non-heading line limit as parseLogs, without parsing a large scan.
const flowHeading = raw => raw.includes('srcaddr') && FLOW_HEADING.test(raw);
export function countLogLines(text, limit = Infinity) {
  let n = 0;
  for (const raw of text.split(/\r?\n/)) if (raw.trim() && raw !== INPUT_BOUNDARY && !W3C_HEADING.test(raw) && !flowHeading(raw) && ++n > limit) break;
  return n;
}

// Repeat-heavy logs (replayed events, rotation overlap, retry noise) often
// contain exactly the same raw line. Only memoize the context-free parsers;
// earlier context-sensitive parsers must still run in their original order,
// including those that update a connection or column state without a match.
const PURE_PARSERS = new Set(['home', 'ids', 'json', 'web', 'sysmon', 'defender', 'windows', 'cisco',
  'pfsense', 'dns', 'firewall', 'sshd', 'sudo', 'mac', 'routine', 'accounts', 'system']);
const BEFORE_CONTEXT = new Map(parsers.map((p, i) => [p, parsers.slice(0, i).filter(prior => !PURE_PARSERS.has(prior.id))]));
const REPEAT_LIMIT = 2048, REPEAT_CHARS = 2048, REPEAT_PROBE = 4096, MIN_REPEATS = 32;
function repeatCache(lines) {
  const seen = new Set(); let hits = 0;
  for (let i = 0; i < Math.min(lines.length, REPEAT_PROBE); i++) {
    const raw = lines[i].raw;
    if (raw.length > REPEAT_CHARS || raw === INPUT_BOUNDARY || W3C_HEADING.test(raw) || flowHeading(raw)) continue;
    if (seen.has(raw)) { if (++hits >= MIN_REPEATS) return new Map(); }
    else seen.add(raw);
  }
  return null;
}
// Most fields contain scalars. Copy them directly, and clone any nested
// object/array independently rather than sharing mutable values between rows.
function copyPureEvent(ev) {
  const copy = { ...ev };
  for (const key of Object.keys(ev)) {
    const v = ev[key];
    if (key === 'time' || !v || typeof v !== 'object') continue; // time is rebuilt per row below
    if (key === 'fields') {
      const fields = { ...v };
      for (const field of Object.keys(v)) if (v[field] && typeof v[field] === 'object') fields[field] = structuredClone(v[field]);
      copy.fields = fields;
    } else copy[key] = structuredClone(v);
  }
  return copy;
}

/** Parse all text. Returns { events, unparsed, lines } — nothing is dropped silently. Blank lines and column headings aren't log lines. */
export function parseLogs(text, cfg = {}) {
  const lines = text.split(/\r?\n/).map((raw, i) => ({ n: i + 1, raw })).filter(l => l.raw.trim()), headings = new Set();
  const events = [], unparsed = [], ctx = {}, repeat = repeatCache(lines);
  let inputPart = 0;
  for (const l of lines) {
    if (l.raw === INPUT_BOUNDARY) {
      headings.add(l); inputPart++;
      // DB connection/process numbers are local to a server, and positional column layouts belong to their own file.
      // Keep already confirmed login records and named network/host evidence, but never carry these local contexts forward.
      delete ctx.postgres; delete ctx.mysql; delete ctx.w3c; delete ctx.flow;
      continue;
    }
    if (W3C_HEADING.test(l.raw)) { headings.add(l); if (l.raw.startsWith('#Fields')) ctx.w3c = l.raw.slice(8).trim().toLowerCase().split(/\s+/); continue; }
    if (flowHeading(l.raw)) { headings.add(l); ctx.flow = l.raw.trim().split(' '); continue; }
    // Keep the anonymous input ordinal on unread lines and physical evidence too.
    if (inputPart) l.inputPart = inputPart;
    // Invalid audit CSV records are evidence of a gap, never standalone logs.
    if (l.raw.startsWith(UNREAD_AUDIT)) { unparsed.push(l); continue; }
    let prepared = repeat?.get(l.raw);
    let inside, text, ts;
    if (prepared) ({ inside, text, ts } = prepared);
    else {
      inside = unwrap(l.raw); text = inside ? inside.text : l.raw; ts = parseTimestamp(text, cfg);
      if (repeat && repeat.size < REPEAT_LIMIT && l.raw.length <= REPEAT_CHARS) {
        prepared = { inside, text, ts }; repeat.set(l.raw, prepared);
      }
    }
    // The wrapper's time has a zone, so it beats a local timestamp inside it.
    ctx.recordLine = l.n;
    ctx.recordTime = ts?.clock === 'local' && inside?.time || ts || inside?.time;
    let ev = null, parser = null;
    if (prepared?.parser) {
      for (const p of BEFORE_CONTEXT.get(prepared.parser)) { ev = p.parse(text, ts, cfg, ctx); if (ev) { parser = p; break; } }
      if (!ev) {
        // The template has no line-specific IDs; all mutable fields must be
        // independent, even when two records have identical text.
        ev = copyPureEvent(prepared.event); parser = prepared.parser;
      }
    } else {
      for (const p of parsers) { ev = p.parse(text, ts, cfg, ctx); if (ev) { parser = p; break; } }
      if (ev && prepared && PURE_PARSERS.has(parser.id)) {
        prepared.event = ev; prepared.parser = parser;
      }
    }
    if (!ev || ev.unread) { unparsed.push(l); continue; }
    ev = wordpressLogin(ev);
    // The wrapper's time has a zone, so it beats a line that only says "Nov 30 08:12:04".
    const time = ev.time ?? ctx.recordTime;
    const host = inside?.host || (ts?.len ? (text.slice(ts.len).trim().match(/^([A-Za-z][\w.-]*)\s/)?.[1]) : undefined);
    events.push({ n: l.n, raw: l.raw, parser: parser.id, host, ...ev, ...(inputPart ? { inputPart } : {}), time: time ? { time: time.time, clock: time.clock, label: time.label } : null, id: `e${l.n}` });
  }
  if (ctx.loggedIn) for (const e of events) if (e.type === 'Database connection opened' && ctx.loggedIn.has(e.n)) Object.assign(e, { type: 'Successful login', category: 'auth', outcome: 'success', fields: { ...e.fields, dbSession: e.n } });
  // An address can be reused or shared by different VPN servers. Link only one matching lease,
  // on the same kind of clock, and keep the exact assignment line instead of a loose true/false.
  if (ctx.vpnLeases) {
    const groups = new Map(), byLine = new Map(events.map(e => [e.n, e]));
    const key = (address, clock) => JSON.stringify([address, clock]);
    for (const lease of ctx.vpnLeases) {
      if (!lease.clock || lease.start >= lease.end) continue;
      const k = key(lease.address, lease.clock), group = groups.get(k) ?? { leases: [], rows: [] };
      group.leases.push(lease); groups.set(k, group);
    }
    for (const e of events) if (e.time && e.fields && e.parser !== 'openvpn' && e.src)
      groups.get(key(e.src, clockGroup(e.time)))?.rows.push(e);
    for (const { leases, rows } of groups.values()) {
      // Sort once, then sweep active leases; large logs of reused addresses need no quadratic scans.
      leases.sort((a, b) => a.start - b.start);
      let priorEnd = -Infinity;
      for (let i = 0; i < leases.length; i++) {
        const l = leases[i], e = byLine.get(l.n);
        // Stop following source-less activity once a competing lease could belong to the address.
        const end = priorEnd > l.start ? l.start : Math.min(l.end, leases[i + 1]?.start ?? Infinity);
        if (e && Number.isFinite(end)) e.vpnEnd = end;
        priorEnd = Math.max(priorEnd, l.end);
      }
      const points = leases.flatMap(l => [[l.start, 1, l], ...(Number.isFinite(l.end) ? [[l.end, 0, l]] : [])])
        .concat(rows.map(e => [e.time.time, 2, e])).sort((a, b) => a[0] - b[0] || a[1] - b[1]);
      const active = new Set();
      for (const [, kind, x] of points) {
        if (kind === 0) active.delete(x);
        else if (kind === 1) active.add(x);
        else if (active.size === 1) x.fields = { ...x.fields, vpn: true, vpnLease: active.values().next().value.n };
      }
    }
  }
  paloVpnProof(events);
  return { events, unparsed, lines: headings.size ? lines.filter(l => !headings.has(l)) : lines };
}

// ---------- address context ----------
export function ipContext(ip) {
  if (!ip || !/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return ip && ip.includes(':') ? (ip === '::1' ? 'loopback' : /^f[cd]/i.test(ip) ? 'private' : /^fe80/i.test(ip) ? 'link-local' : 'public') : 'unknown';
  const [a, b, c] = ip.split('.').map(Number);
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return 'private';
  if (a === 127) return 'loopback';
  if (a === 169 && b === 254) return 'link-local';
  if (a === 100 && b >= 64 && b <= 127) return 'CGNAT';
  if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) return 'documentation';
  return 'public';
}
