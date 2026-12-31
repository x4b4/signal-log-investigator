// "Stop it next time": the few safeguards that would have made this attack harder.
// Each one names the finding it answers. Pure functions, no DOM.
import { commandsFor, isSshAuth, isS3Opening } from './commands.js';
import { stepTime } from './narrative.js';
import { byFirewall, dumpsDomain, onDatabase, sshOtherMethods, storageOpenings } from './rules.js';

const LIMIT = 3;
const uniq = a => [...new Set(a.filter(Boolean))];
const hosts = f => uniq(f.evidence.map(e => e.host));
/** Oldest first. Findings without a known time go last. */
const byTime = (a, b) => stepTime(a) === stepTime(b) ? 0 : stepTime(a) - stepTime(b);
const at = f => hosts(f).length === 1 ? ` on ${hosts(f)[0]}` : '';
const WEB_ACCOUNT = /^(www-data|apache|httpd|nginx|tomcat|nobody)$/;
const isSsh = f => f.evidence.length > 0 && f.evidence.every(isSshAuth);
const isMail = f => f.evidence.every(e => e.parser === 'mail');
const isWebPassword = f => f.evidence.every(e => e.parser === 'weberror');
const isDatabase = f => f.evidence.every(onDatabase);
const isRouter = f => f.evidence.every(e => e.parser === 'cisco' || e.parser === 'mikrotik' && e.fields?.method === 'admin');
const publicEvents = storageOpenings;
const allPublic = (f, matches) => publicEvents(f).length > 0 && publicEvents(f).every(matches);
const s3Only = f => allPublic(f, isS3Opening);
const snapshotOnly = f => allPublic(f, e => e.parser === 'json' && ['ModifySnapshotAttribute','ModifyDBSnapshotAttribute'].includes(e.fields?.action));
const googleOnly = f => allPublic(f, e => e.parser === 'json' && e.fields?.cloud === 'Google Cloud' && e.fields?.service === 'storage');

/** Rules one safeguard answers, what it says for the worst of them, and the command that does it if there is one. */
const SAFEGUARDS = [
  { rules: ['mfa-prompts', 'mfa-worn-down', 'impossible-travel'], say: () => 'Use passkeys or security keys instead of push approvals.' },
  { rules: ['success-after-fail', 'login-after-block', 'brute-force', 'spray', 'distributed'], unless: ['mfa-prompts', 'mfa-worn-down'], say: f => isMail(f) || isWebPassword(f) ? 'Block an address after a few wrong passwords. The free tool fail2ban does this.' : isDatabase(f) ? 'Let only the computers that need the database reach it, never the whole internet.' : isRouter(f) ? 'Allow router logins only from the computers your admins use.' : isSsh(f) ? (sshOtherMethods(f.evidence) ? `Review allowed SSH keys and sign-in methods${at(f)} with the owner.` : `Turn off SSH password logins${at(f)} only after testing key access.`) : 'Ask for a second step at sign-in, so a guessed password isn\'t enough.',
    run: f => !isMail(f) && !isDatabase(f) && !isRouter(f) && isSsh(f) && !sshOtherMethods(f.evidence) && 'keysonly' },
  { rules: ['web-shell', 'web-exploit'], say: f => f.rule.id === 'web-shell' ? 'Stop the website from running files that people upload.' : 'Keep the website\'s software up to date, and filter attacks with a web application firewall.' },
  { rules: ['site-changed'], say: () => 'Keep one administrator on the website. Editors can write posts, but can\'t add plugins.' },
  { rules: ['db-program'], say: () => 'Give apps only the database rights they need. Do not grant server program execution.' },
  { rules: ['db-deleted'], say: () => 'Back up the database every day, to a place its server can\'t delete from.' },
  { rules: ['mfa-registered'], say: () => 'Ask for the old second step before a new one can be added.' },
  { rules: ['risky-sudo'], say: f => f.key === 'root' ? 'Turn off direct logins as root.' : WEB_ACCOUNT.test(f.key) ? `Take admin rights away from ${f.key}. A website doesn't need them.` : `Let ${f.key} run only the admin commands it needs.`, run: f => f.key === 'root' && 'noroot' },
  { rules: ['lateral'], say: f => `Limit which computers ${f.key} can sign in to.` },
  { rules: ['credential-dump'], say: f => f.evidence.some(dumpsDomain) ? 'Sign in to domain controllers only from computers kept for that job.' : 'Turn on LSA protection in Windows, which guards stored passwords.', run: f => !f.evidence.some(dumpsDomain) && 'lsa' },
  { rules: ['kerberoast'], say: () => 'Use managed service accounts, which change their own long passwords.' },
  { rules: ['recovery-off'], say: () => 'Keep one backup that this network can\'t reach.' },
  { rules: ['guard-off'], say: f => `Get an alert whenever a protection stops${at(f)}.` },
  { rules: ['defender-off'], say: () => 'Turn on tamper protection in Microsoft Defender.' },
  { rules: ['malware-found'], say: () => 'Let people install programs only from a list you approve.' },
  { rules: ['document-script'], say: () => 'Block Office files from the internet from running macros or starting other programs.' },
  { rules: ['hidden-powershell', 'win-service', 'startup-entry', 'new-task'], say: () => 'Let Windows run only approved programs and scripts.' },
  { rules: ['c2-port', 'data-out', 'exfil-tool', 'cryptominer'], say: f => `Block outgoing connections that ${hosts(f).length === 1 ? hosts(f)[0] : 'your servers'} ${hosts(f).length === 1 ? 'doesn\'t' : 'don\'t'} need.` },
  { rules: ['ids-attack'], say: () => 'Update everything the internet can reach, and take off the internet what doesn\'t need to be there.' },
  { rules: ['ids-infected'], say: f => `Let ${f.key} connect only to the addresses it needs.` },
  { rules: ['dns-tunnel'], say: () => 'Let computers use only your own DNS server, and have it block new domains.' },
  { rules: ['log-cleared', 'traces-erased', 'audit-disabled'], say: () => 'Copy logs to a separate protected computer as they are written.' },
  { rules: ['router-guard-off'], say: f => `Get an alert whenever a ${f.evidence.every(byFirewall) ? 'firewall' : 'router'}\'s settings change.` },
  { rules: ['remote-opened'], say: () => 'Reach computers through the VPN, never straight from the internet.' },
  { rules: ['mail-blast'], say: () => 'Limit how many people one mailbox can email in an hour.' },
  { rules: ['mfa-off'], say: () => 'Require two-step sign-in, so nobody can turn it off for themselves.' },
  { rules: ['mail-forward'], say: () => 'Block automatic email forwarding to outside addresses.', run: () => 'noforward' },
  { rules: ['app-consent'], say: () => 'Let only an administrator approve apps that ask for access.' },
  { rules: ['root-login'], say: () => 'Protect the main cloud account with a security key, and don\'t use it day to day.' },
  { rules: ['storage-public'], say: f => s3Only(f) ? 'Review S3 Block Public Access; keep approved public services in mind.' :
    snapshotOnly(f) ? 'Restrict public snapshot sharing; S3 Block Public Access does not protect snapshots.' :
    googleOnly(f) ? 'Review public access prevention for the affected Cloud Storage buckets.' : 'Review public access controls for each affected bucket or snapshot.',
    run: f => s3Only(f) && 'nopublic', evidence: publicEvents },
  { rules: ['cloud-logging-off'], say: () => 'Don\'t let everyday accounts change cloud logging.' },
  { rules: ['cloud-firewall'], say: () => 'Don\'t let everyday accounts open cloud ports to everyone.' },
  { rules: ['cloud-enum'], say: f => `Give ${f.key} only the permissions it uses.` },
  { rules: ['k8s-priv-pod'], say: () => 'Refuse privileged pods across the cluster.' },
  { rules: ['repo-copied', 'repo-key'], say: () => 'Give each GitHub token a short life and only the repositories it needs.' },
  { rules: ['repo-public'], say: () => 'Stop members from making private code public.' }
];

/** Three priority safeguards, followed by any other applicable curated guidance.
 *  Each group is oldest first; findings marked harmless don't count. */
export function preventionGroups(story, verdicts = {}) {
  const found = story.findings.filter(f => verdicts[f.id] !== 'benign'), has = id => found.some(f => f.rule.id === id);
  const ranked = SAFEGUARDS.flatMap(({ rules, unless = [], say, run, evidence }) => {
    const f = found.filter(x => rules.includes(x.rule.id)).sort((a, b) => b.severity - a.severity || byTime(a, b))[0];
    if (!f || unless.some(has)) return [];
    const action = run?.(f);
    return [{ text: say(f), finding: f, commands: action ? commandsFor(action, null, evidence ? evidence(f) : f.evidence) : [] }];
  }).sort((a, b) => b.finding.severity - a.finding.severity || byTime(a.finding, b.finding));
  const oldest = (a, b) => byTime(a.finding, b.finding);
  return { top: ranked.slice(0, LIMIT).sort(oldest), more: ranked.slice(LIMIT).sort(oldest) };
}

// The short recommendations and exported reports keep their original limit.
export function prevention(story, verdicts = {}) {
  return preventionGroups(story, verdicts).top;
}

/** The matching safeguard for one finding, including those outside a storyline.
 *  A harmless decision must never suggest changes. */
export function findingSafeguard(finding, verdict) {
  return prevention({ findings: [finding] }, { [finding.id]: verdict })[0]?.text ?? null;
}
