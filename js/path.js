// The attack path: which addresses, accounts and computers the attacker used, in order, and what they did at each.
// Built from evidence lines behind the findings. Failed attempts reached nothing; recorded database requests are labeled as requests.
import { attackSteps, storyClock } from './narrative.js';
import { fmtSpan, maxOf, minOf, onWordPress, recordedLogin, storageOpenings } from './rules.js';

/** What a step did, in two or three words. A rule without words here still adds its places to the path. */
const DID = {
  'success-after-fail': 'Login worked', 'login-after-block': 'Login worked', 'mfa-worn-down': 'Login after refusals', 'impossible-travel': 'Signed in from far away', 'mfa-registered': 'New sign-in device', 'mfa-off': 'Two-step turned off', 'ssh-key-added': 'Key added', 'ssh-key-used': 'Used the new key', 'root-login': 'Owner signed in',
  'web-exploit': 'Exploit request', 'web-shell': 'Shell request', 'site-changed': 'Code requested', 'account-change': 'Created or changed', kerberoast: 'Tickets collected',
  'credential-dump': 'Passwords copied', 'risky-sudo': 'Admin commands', 'hidden-powershell': 'Hidden command', 'document-script': 'Opened a bad file', 'malware-found': 'Malware found', 'new-task': 'Task scheduled', 'win-service': 'Service installed', 'startup-entry': 'Set to start at sign-in', 'cron-job': 'Timed job added',
  'defender-off': 'Antivirus weakened', 'guard-off': 'Protection switched off', 'recovery-off': 'Backups deleted', 'log-cleared': 'Logs cleared', 'traces-erased': 'Logs erased', 'router-guard-off': 'Protection removed', 'audit-disabled': 'Audit switched off',
  'cloud-logging-off': 'Logging switched off', cryptominer: 'Miner started', 'archive-staging': 'Files packed', 'exfil-tool': 'Files sent out',
  'exfil-web': 'Large download', 'data-out': 'Data sent out', 'files-after-guess': 'Files opened', 'db-read': 'Data requested', 'db-deleted': 'Deletion requested', 'db-program': 'Program requested', 'sensitive-data': 'Sensitive data opened', 'mail-blast': 'Bulk email sent', 'mail-forward': 'Email sent on', 'app-consent': 'App given access', 'mail-hide': 'Email hidden',
  'repo-copied': 'Code copied', 'repo-public': 'Code made public', 'repo-guard-off': 'Protection removed', 'repo-key': 'Key added',
  'storage-public': 'Broad grant recorded', 'cloud-firewall': 'Firewall opened', 'remote-opened': 'Remote access opened',
  'k8s-exec': 'Commands run', 'k8s-priv-pod': 'Risky pod started', 'c2-port': 'Called out', 'dns-tunnel': 'Data hidden in lookups', 'ids-attack': 'Attacked', 'ids-infected': 'Malware called out'
};
/** What happened to the account itself, even when the log names a computer. */
const TO_ACCOUNT = new Set(['success-after-fail', 'login-after-block', 'account-change', 'ssh-key-added', 'kerberoast', 'app-consent', 'mail-blast']);
/** Attempts. What worked, if anything, has a finding of its own. */
const TRIES = new Set(['brute-force', 'spray', 'distributed', 'port-sweep', 'web-scan', 'web-burst', 'mfa-prompts', 'priv-denied', 'cloud-enum']);
const same = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();

/**
 * Stops in order, each { kind: 'src' | 'user' | 'host' | 'web', items: [{ name, did: [{ text, id }] }] }.
 * Computers reached one after another by the same account share a stop. Empty when there is nothing to draw:
 * nothing got in, or the times come from clocks that can't be compared.
 */
export function attackPath(story) {
  if (!storyClock(story)) return [];
  const seen = [];
  for (const f of attackSteps(story)) {
    if (TRIES.has(f.rule.id)) continue;
    const lines = LOGIN.has(f.rule.id) ? [recordedLogin(f)].filter(Boolean) : f.rule.id==='storage-public' ? storageOpenings(f) : f.evidence;
    for (const e of lines) if (e.time && e.outcome !== 'failure' && e.type !== 'Repository made private') seen.push({ e, f });
  }
  seen.sort((a, b) => a.e.time.time - b.e.time.time);

  const stops = [{ kind: 'src', items: [{ name: story.src, did: [] }] }];
  const visit = (kind, name) => {
    for (const s of stops) if (s.kind === kind) { const known = s.items.find(i => same(i.name, name)); if (known) return known; }
    const item = { name, did: [] }, last = stops.at(-1);
    if (kind === 'host' && last.kind === 'host') last.items.push(item); else stops.push({ kind, items: [item] });
    return item;
  };
  for (const { e, f } of seen) {
    const from = e.src && !e.fields?.vpn && (story.also.includes(e.src) || f.rule.id === 'ssh-key-used') ? visit('src', e.src) : null;
    // A network monitor or a load balancer knows which computer a request went to.
    const seenAt = (e.parser === 'ids' || e.parser === 'aws') && (['ids-infected', 'c2-port', 'data-out'].includes(f.rule.id) ? f.key : e.fields.dst || e.src), web = (e.category === 'web' || onWordPress(e)) && !e.user && !seenAt ? visit('web', 'Website') : null;
    const user = e.user ? visit('user', e.user) : null, host = seenAt || e.host ? visit('host', seenAt || e.host) : null;
    const subject = f.rule.entity === 'user' && f.key && !same(f.key, e.user) ? visit('user', f.key) : user;
    const at = web || (f.rule.id === 'ssh-key-used' && from) || (TO_ACCOUNT.has(f.rule.id) ? subject || host : host || subject), text = DID[f.rule.id];
    if (at && text && !at.did.some(d => d.text === text)) at.did.push({ text, id: f.id, severity: f.severity });
  }
  for (const s of stops) for (const i of s.items) i.did.sort((a, b) => b.severity - a.severity);
  return stops.length > 1 ? stops : [];
}

/** Long service names lose the part they all share. */
export const shortName = name => String(name).replace(/^system:serviceaccount:|\.iam\.gserviceaccount\.com$/g, '');

const LOGIN = new Set(['success-after-fail', 'login-after-block', 'mfa-worn-down']);
const span = ms => ms < 48 * 3600000 ? fmtSpan(ms) : `${Math.round(ms / 86400000)} days`;
/**
 * How long the login took and how long the attack went on after it: [{ time, text }], or empty when no login
 * was seen, something had already happened inside before it, or the times can't be compared.
 */
export function attackPace(story) {
  const steps = attackSteps(story), timed = steps.flatMap(f => (f.rule.id==='storage-public'?storageOpenings(f):f.evidence).map(e => ({ f, e, at: e.time?.time })));
  if (!storyClock(story)) return [];
  const login = Math.min(...steps.filter(f => LOGIN.has(f.rule.id)).map(f => recordedLogin(f)?.time?.time ?? Infinity));
  if (login === Infinity || timed.some(x => x.at < login && x.e.outcome !== 'failure' && !TRIES.has(x.f.rule.id) && !LOGIN.has(x.f.rule.id) && !['web-exploit', 'ids-attack'].includes(x.f.rule.id))) return [];
  const first = minOf(timed.map(x => x.at)), last = maxOf(timed.map(x => x.at));
  return [{ ms: login - first, text: 'from first try to login' }, { ms: last - login, text: 'from login to last activity seen' }]
    .filter(p => p.ms >= 1000).map(p => ({ time: span(p.ms), text: p.text }));
}

/** Keep the old compact preview; every other recorded stop stays available in original order. */
export function pathStopPreview(items) {
  if (items.length <= 5) return { shown: items, rest: [] };
  const shown = items.slice().sort((a, b) => b.did.length - a.did.length).slice(0, 4);
  const selected = new Set(shown);
  return { shown, rest: items.filter(i => !selected.has(i)) };
}
export function pagePathItems(items, requested = 0) {
  const size = 15, count = Math.max(1, Math.ceil(items.length / size));
  const index = Math.max(0, Math.min(count - 1, Number.isInteger(requested) ? requested : 0));
  const start = index * size, end = Math.min(items.length, start + size);
  return { index, count, start, end, rows: items.slice(start, end) };
}
