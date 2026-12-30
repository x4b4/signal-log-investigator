// Plain-English account of a storyline, and a response plan built from its evidence.
// Both are drafts for the analyst: every sentence and step names the findings it rests on.
import { TACTIC_ORDER, jobEvery, isPrivate, fmtSpan, decodePowerShell, outsideMail, dumpsDomain, newService, openedPorts, portWords, erases, guardOf, appPowers, routerWeakened, letsAnyoneIn, fastTrips, placeOf, kmWords, lookupDomains, malware, alertNames, homes, targets, runsCommands, onDatabase, tablesOf, webResponseOK, recordedLogin, sshOtherMethods, storageDetails, storageLabel, storageReads, storageOpenings } from './rules.js';
import { commandsFor } from './commands.js';
import { ipContext } from './parse.js';
import { readBadList } from './badlist.js';
import { clockGroup } from './query.js';

const uniq = a => [...new Set(a.filter(Boolean))];
const list = (a, w = 'and') => a.length <= 1 ? (a[0] || '') : a.length === 2 ? `${a[0]} ${w} ${a[1]}` : `${a.slice(0, -1).join(', ')} ${w} ${a.at(-1)}`;
const guardNames = f => uniq(f.evidence.map(e => guardOf(e)?.name));
const CONTEXT = new Set(['off-hours', 'new-source', 'baseline-login', 'blocked-by-fail2ban', 'palo-account-saved', 'palo-logging-saved']);
// Keep the priority order and absolute indexes for replay and response-plan
// actions. Only three stories need to be rendered at any time.
export function storylinePage(stories, requested = 0) {
  const size = 3, count = Math.max(1, Math.ceil(stories.length / size));
  const index = Math.max(0, Math.min(count - 1, Number.isInteger(requested) ? requested : 0));
  const start = index * size, end = Math.min(stories.length, start + size);
  return { count, index, start, end, rows: stories.slice(start, end) };
}

/** The findings that are steps of the attack (not context such as off-hours activity). */
export const attackSteps = story => { const s = story.findings.filter(f => !CONTEXT.has(f.rule.id)); return s.length ? s : story.findings; };
/** A storyline is comparable only when every supporting line uses one known clock.
 * A shared address is not proof of sequence across incomplete or mixed timestamps. */
export function storyClock(story) {
  let known = null;
  for (const f of story.findings) for (const e of f.evidence) {
    const group = clockGroup(e.time);
    if (!group || known && group !== known) return null;
    known = group;
  }
  return known;
}
/** Show unrelated-clock evidence by priority, never by a synthetic time order. */
export const storyFindingOrder = (story, time = stepTime) => story.findings.slice().sort(storyClock(story)
  ? (a, b) => time(a) === time(b) ? 0 : time(a) - time(b)
  : (a, b) => b.severity - a.severity || (a.evidence[0]?.n ?? 0) - (b.evidence[0]?.n ?? 0));

const clip = (a, n = 4) => a.length > n ? [...a.slice(0, n), `${a.length - n} more`] : a;
const users = f => uniq(f.evidence.map(e => e.user));
const hosts = f => uniq(f.evidence.map(e => e.host));
const cmds = f => uniq(f.evidence.map(e => e.fields?.command)).map(c => `\`${c.length > 90 ? c.slice(0, 87) + '…' : c}\``);

const taskNames = f => uniq(f.evidence.map(e => String(e.fields?.command || '').match(/\/tn\s+["']?([\w.-]+)/i)?.[1]));

const startupNames = f => uniq(f.evidence.map(e => e.type === 'Registry changed' || e.type === 'File created' ? e.fields.path.split('\\').pop() : String(e.fields?.command || '').match(/(?:\s\/v|-Name)\s+["']?([\w.-]+)/i)?.[1]));
const installed = f => uniq(f.evidence.map(e => newService(e)?.name));

const appNames = f => uniq(f.evidence.map(e => e.fields?.app)).map(a => `"${a}"`);

/** The scripts that ran commands, not the page they were uploaded through. */
const shellPages = f => uniq(f.evidence.filter(runsCommands).map(e => String(e.fields.path).split('?')[0]));

const repos = f => uniq(f.evidence.map(e => e.fields?.target));
const onGoogle = f => f.evidence.length > 0 && f.evidence.every(e => e.fields?.service === 'google');
const onGitHub = f => f.evidence.length > 0 && f.evidence.every(e => e.fields?.service === 'github');
/** Repositories nobody made private again in these logs. */
const stillPublic = f => uniq(f.evidence.filter(e => e.type === 'Repository made public').map(e => e.fields.target)).filter(r => !f.evidence.some(e => e.type === 'Repository made private' && e.fields.target === r));

const services = f => uniq(f.evidence.map(e => e.fields?.service));

/** When a step happened. A guessed login happened when the login worked, not when the guessing began. */
export const stepTime = f => ['success-after-fail', 'login-after-block'].includes(f.rule.id) && Number.isFinite(f.last) ? f.last : f.first;

function when(ms, multiDay) {
  if (!Number.isFinite(ms)) return 'At an unknown time';
  const d = new Date(ms).toISOString();
  return `At ${multiDay ? d.slice(5, 10) + ' ' : ''}${d.slice(11, 16)}`;
}

const SENTENCE = {
  'brute-force': f => `${f.key} ${sshOtherMethods(f.evidence) ? 'had repeated SSH sign-in failures' : 'started guessing passwords'}: ${f.evidence.length} failed logins${users(f).length ? ` against ${list(clip(users(f)))}` : ''}.`,
  spray: f => sshOtherMethods(f.evidence) ? `${f.key} had SSH sign-in failures across accounts (${list(clip(users(f)))}).` : `${f.key} tried a few passwords against many accounts (${list(clip(users(f)))}), a password spray.`,
  distributed: f => sshOtherMethods(f.evidence) ? `Several addresses had SSH sign-in failures for ${list(clip(users(f))) || f.key}.` : `Several addresses took turns guessing the password${users(f).length === 1 ? '' : 's'} for ${list(clip(users(f))) || f.key}.`,
  'success-after-fail': f => {
    const win = recordedLogin(f); if (!win) return null;
    const who = win.user || 'Someone', where = win.host ? ` on ${win.host}` : '';
    if (onDatabase(win)) return `The guessing worked: ${who} logged in to the database from ${f.key}.`;
    return win.parser === 'home' ? `After failed logins to ${win.fields.app}, ${who} logged in from ${f.key}${where}.` :
      `The guessing worked: ${who} logged in from ${f.key}${where}.`;
  },
  'ssh-login-review': f => `${f.title}. Password guessing is unproven.`,
  'blocked-by-fail2ban': f => `${f.title}.`,
  'login-after-block': f => { const win = f.evidence.find(e => e.parser === 'sshd' && e.type === 'Successful login'); return `fail2ban had blocked ${f.key}, but ${win.user || 'someone'} logged in from it later${win.host ? ` on ${win.host}` : ''}.`; },
  'mfa-prompts': f => `The sign-in service recorded ${f.evidence.filter(e => e.type === 'Sign-in prompt refused').length} refused prompts for ${f.key}.`,
  'mfa-worn-down': f => { const win=recordedLogin(f); return win ? `A successful sign-in as ${f.key} from ${win.src} was recorded after the refusals.${f.evidence.some(e=>e.type==='Sign-in prompt approved')?' A prompt approval was also recorded.':''} The person is not identified.` : null; },
  'impossible-travel': f => { const trip = fastTrips(f.evidence)[0]; if (!trip) return null; const { from, to, km } = trip; if (from.time.time === to.time.time) return `${f.key} has sign-ins from ${placeOf(from)} and ${placeOf(to)} at the same recorded time, ${kmWords(km)} apart. The order is unknown.`; return `${f.key} signed in from ${placeOf(from)}, then from ${placeOf(to)} ${fmtSpan(to.time.time - from.time.time)} later. They are ${kmWords(km)} apart, too far to travel in that time.`; },
  'port-sweep': f => `${f.key} tried ${uniq(f.evidence.map(e => e.fields?.dport)).length} different ports to see what was open, and the firewall blocked it.`,
  'web-burst': f => `${f.key} sent a burst of requests to the web server.`,
  'priv-denied': f => `${f.key} tried to use admin rights and was refused.`,
  'root-login': f => `Someone signed in as the main owner account for the cloud.`,
  'baseline-command': f => `${f.key} ran admin programs it had never used before (${list(clip(uniq(f.evidence.map(e => String(e.fields?.command || '').split(' ')[0])).map(c => c.split('/').pop())))}).`,
  'baseline-egress': f => `${f.key} connected to somewhere it had never contacted before.`,
  'web-scan': f => `${f.key} scanned the web server for weak spots.`,
  'web-exploit': f => `${f.key} sent exploit attempts to the web server${f.evidence.some(webResponseOK) ? ', and a non-error response was recorded (not proof it worked)' : ''}.`,
  'web-shell': f => `Command-like requests targeted a web script (${list(clip(shellPages(f), 2))}); execution is not confirmed.`,
  'wp-login-review': f => `${f.key} repeatedly submitted the WordPress login form; the login result is unknown.`,
  'site-changed': f => `${f.key} requested WordPress plugin or theme changes. Login or installation is not confirmed.`,
  'risky-sudo': f => `${f.key} ran high-risk commands as an administrator, including ${list(clip(cmds(f), 2))}.`,
  'account-change': f => `The account ${f.key} was created or given more rights${users(f).filter(u => u !== f.key).length ? ` by ${list(users(f).filter(u => u !== f.key))}` : ''}, a way back in later.`,
  'ssh-key-added': f => `${users(f).length ? list(users(f)) : 'Someone'} added an SSH key to ${f.key}. Whoever holds it can log in without a password.`,
  'ssh-key-used': f => `Someone used a newly added key to log in to ${f.key} from ${list(clip(f.srcs))}.`,
  'cron-job': f => { const runs = f.evidence.filter(e => e.type === 'Scheduled task ran'), c = runs[0].fields.command, often = jobEvery(runs.filter(e => e.fields.command === c)); return `A timed job ${runs.length < f.evidence.length ? 'was set up for' : 'started running as'} ${f.key}${often ? `, ${often}` : ''}: \`${c.length > 90 ? c.slice(0, 87) + '…' : c}\`.`; },
  'mfa-registered': f => `A new MFA device was registered for ${f.key}, which lets whoever added it pass future sign-in checks.`,
  'files-after-guess': f => { const paths = uniq(f.evidence.map(e => e.fields?.path)); return `${f.key} then opened ${paths.length ? list(clip(paths, 3)) : 'files'}.`; },
  'db-program': f => `${f.key} requested ${list(clip(cmds(f), 2))} on the database server; completion is not confirmed.`,
  'db-deleted': f => `${f.key} requested deletion of ${list(clip(tablesOf(f), 3))}; lasting deletion is not confirmed.`,
  'db-read': f => `${f.key} requested data from ${list(clip(tablesOf(f), 3))}; returned rows are not confirmed.`,
  'sensitive-data': f => `${f.key} opened or downloaded sensitive data.`,
  lateral: f => `Using ${f.key}, the attacker moved across the network: ${f.summary.replace(/\.$/, '')}.`,
  'archive-staging': f => `${f.key} packed data into an archive: ${list(clip(cmds(f), 1))}.`,
  'exfil-tool': f => `Data was sent out: ${f.title.replace(/^Upload by \S+ /, `${f.key} uploaded files `)}.`,
  'exfil-web': f => `${f.title}, mostly from ${f.summary.match(/Most bytes: ([^ (]+)/)?.[1] || 'the web server'}: data leaving through the website.`,
  'data-out': f => `${f.title}.`,
  'dns-tunnel': f => `${f.key} looked up many long names under ${list(lookupDomains(f))}, which can carry data out.`,
  'ids-attack': f => `${f.key} attacked ${list(clip(targets(f)))}${f.evidence.every(e => e.fields.blocked) ? ', and was blocked' : ''}. The network monitor called it: ${list(clip(alertNames(f), 2))}.`,
  'ids-infected': f => `${f.key} was in touch with ${list(clip(homes(f)))}, in traffic the network monitor knows as malware.`,
  'c2-port': f => `${f.key} kept connecting out on a port used by remote-control tools.`,
  'log-cleared': f => `Logs were cleared${hosts(f).length ? ` on ${list(hosts(f))}` : ''}, hiding what came before.`,
  'palo-account-saved': f => `A firewall account edit for ${f.key} was saved. It may not be active.`,
  'palo-logging-saved': f => `${f.key} saved a firewall logging deletion. Whether live logging stopped is unknown.`,
  'router-guard-off': f => `${f.key} removed ${list(uniq(f.evidence.map(e => routerWeakened(e) || 'logging')))}${hosts(f).length ? ` on ${list(clip(hosts(f)))}` : ''}.`,
  'traces-erased': f => { const did = f.evidence.map(erases).filter(Boolean), wiped = uniq(did.flatMap(x => x.wiped)), off = did.some(x => x.stopped); return `${f.key} ${[wiped.length && `erased the ${list(wiped)}`, off && 'stopped the log service'].filter(Boolean).join(' and ')}${hosts(f).length ? ` on ${list(clip(hosts(f)))}` : ''}, to hide what happened.`; },
  'audit-disabled': f => `${f.key} switched off the audit system, so later activity may not be recorded.`,
  'cloud-logging-off': f => `Cloud logging was switched off by ${f.key}.`,
  cryptominer: f => `A cryptocurrency miner was started by ${f.key}.`,
  'recovery-off': f => `${f.key} deleted backups or turned off recovery${hosts(f).length ? ` on ${list(hosts(f))}` : ''}, which ransomware does just before it locks files.`,
  'malware-found': f => { const all = malware(f.evidence), left = all.filter(m => m.left); return `Microsoft Defender found ${list(clip(uniq((left.length ? left : all).map(m => m.threat)), 2))}${hosts(f).length ? ` on ${list(clip(hosts(f)))}` : ''}${left.length ? ', and no line says it was removed' : ' and stopped it'}.`; },
  'guard-off': f => `${list(guardNames(f))} stopped${hosts(f).length ? ` on ${list(clip(hosts(f)))}` : ''}${f.evidence.some(e => e.user) ? ` after a recorded request by ${f.key}` : ''}; no restart was recorded nearby.`,
  'defender-off': f => `${f.evidence.some(e => e.user) ? f.key : 'Someone'} weakened the antivirus${hosts(f).length ? ` on ${list(hosts(f))}` : ''}.`,
  'hidden-powershell': f => { const c = f.evidence.map(e => decodePowerShell(e.fields?.command)).find(Boolean); return c ? `${f.key} ran a disguised command. Decoded, it says: \`${c.length > 90 ? c.slice(0, 87) + '…' : c}\`.` : `${f.key} ran a disguised command, or one that downloads and runs code.`; },
  'document-script': f => `${f.key} opened a file that started a command${hosts(f).length ? ` on ${list(hosts(f))}` : ''}${f.srcs?.length ? `, and it contacted ${list(clip(f.srcs, 2))}` : ''}.`,
  'new-task': f => `${f.key} scheduled a program to keep running${taskNames(f).length ? `, named ${list(clip(taskNames(f), 2))}` : ''}.`,
  'win-service': f => `${f.evidence[0].user ? f.key : 'Someone'} installed a service${installed(f).length ? ` named ${list(clip(installed(f), 2))}` : ''}${hosts(f).length ? ` on ${list(clip(hosts(f)))}` : ''}, so it runs again after every restart.`,
  'startup-entry': f => `${f.key} set a program to start at sign-in${startupNames(f).length ? `, named ${list(clip(startupNames(f), 2))}` : ''}.`,
  'credential-dump': f => `${f.key} ${f.evidence.every(e => e.type === 'Program opened another') ? 'read' : 'copied'} ${f.evidence.some(dumpsDomain) ? 'the password database for the whole company' : 'stored passwords'}${hosts(f).length ? ` from ${list(hosts(f))}` : ''}.`,
  kerberoast: f => `${f.key} collected sign-in tickets for service accounts (${list(clip(services(f)))}). Their passwords can be guessed from those tickets without any failed logins.`,
  'mfa-off': f => `The second sign-in step was turned off for ${f.key}, so a password alone may be enough.`,
  'app-consent': f => `${f.key} let the app ${list(appNames(f))} ${list(uniq(f.evidence.flatMap(appPowers)))}. It keeps that access after a password change.`,
  'mail-blast': f => { const back = f.evidence.filter(e => e.type === 'Email refused').length; return `${f.title}${back ? `, and ${back} of them couldn't be reached` : ''}.`; },
  'mail-forward': f => `${f.key} was set to send email on to ${list(clip(uniq(f.evidence.flatMap(outsideMail)), 2))}, outside the company.`,
  'mail-hide': f => { const w = uniq(f.evidence.map(e => e.fields?.words)); return `A rule on ${f.key} started hiding email${w.length ? ` that mentions ${w.join(', ')}` : ''}, so the owner wouldn't see it.`; },
  'k8s-exec': f => `${f.key} ran commands inside running containers.`,
  'k8s-priv-pod': f => `${f.key} started a privileged pod that can reach the host machine.`,
  'storage-public': f => { const details=storageDetails(f),reads=storageReads(details);return `${f.key} recorded broad access grants on ${list(clip(details.map(storageLabel),2))||'cloud files'}.${reads.length?` ${reads.length} successful anonymous object-read records followed matching grants.`:''} Current access is not established.`; },
  'repo-copied': f => `${f.key} copied ${repos(f).length} private repositories: ${list(clip(repos(f)))}.`,
  'repo-public': f => `${f.key} made ${list(clip(repos(f)))} public, so anyone could copy the code.`,
  'repo-guard-off': f => `${f.key} turned off ${list(clip(uniq(f.evidence.map(e => `${e.fields.guard} on ${e.fields.target}`))))}.`,
  'repo-key': f => `${f.key} added a key to ${list(clip(repos(f)))}, which opens it without an account.`,
  'remote-opened': f => `${f.key} let any address reach ${list(uniq(f.evidence.map(e => { const o = letsAnyoneIn(e); return `port ${o.port} on ${o.to}`; })))}${hosts(f).length ? ` through ${list(clip(hosts(f)))}` : ''}.`,
  'cloud-firewall': f => `${f.key} opened ${portWords(uniq(f.evidence.flatMap(openedPorts)))} to the whole internet.`,
  'cloud-enum': f => `${f.key} probed which cloud or cluster permissions it had.`,
};

/** The same steps when they stand alone, not as part of a story, and findings that are never steps. */
const sources = f => list(clip(uniq(f.srcs || []), 3));
const ALONE = {
  'risky-sudo': f => `${f.key} ran ${f.evidence.length === 1 ? 'a high-risk command' : `${f.evidence.length} high-risk commands`} as an administrator.`,
  'success-after-fail': f => { const win = recordedLogin(f), tries = f.evidence.length - 1; if (!win) return null; return `${win.user || 'Someone'} logged in${onDatabase(win) ? ' to the database' : win.parser === 'home' ? ` to ${win.fields.app}` : ''} from ${f.key} after ${tries} failed ${tries === 1 ? 'try' : 'tries'}.`; },
  'account-change': f => SENTENCE['account-change'](f).replace(/, a way back in later\.$/, '.'),
  'files-after-guess': f => `After a guessed password, ${f.key}${SENTENCE['files-after-guess'](f).slice(f.key.length + ' then'.length)}`,
  lateral: f => `${f.key} moved between computers: ${f.summary.replace(/\.$/, '')}.`,
  'baseline-login': f => `${f.key} logged in from ${sources(f)}, which isn't in your logs from a normal day.`,
  'new-source': f => `${f.evidence.find(e => e.src === f.srcs[0]).user} logged in from ${f.srcs[0]}, a new address for that account in these logs.`,
  'off-hours': f => `${f.key} logged in or used admin rights outside working hours.`,
};
/** One finding in a plain sentence, for a list. Null if there is none, or its lines' times can't be compared. */
export const says = f => (storyClock({ findings: [f] }) && (ALONE[f.rule.id] || SENTENCE[f.rule.id])?.(f)) || null;

/** Stages these logs show. ATT&CK files forwarded email under Collection and a connected app under Credential Access, but one has left the company and the other is a way back in. */
const ALSO = { 'mail-forward': 'Exfiltration', 'app-consent': 'Persistence' };
export const stagesSeen = story => new Set([...story.stages, ...story.findings.map(f => f.rule.id === 'document-script' && f.srcs?.length ? 'Command and Control' : ALSO[f.rule.id]).filter(Boolean)]);

/** A few paragraphs, oldest first, with the finding ids each sentence rests on. */
export function narrate(story) {
  const fs = story.findings, steps = fs.filter(f => !CONTEXT.has(f.rule.id)), core = steps.length ? steps : fs;
  const start = Math.min(...core.map(f => f.first).filter(Number.isFinite)), end = Math.max(...core.map(f => f.last).filter(Number.isFinite));
  const multiDay = Number.isFinite(start) && new Date(start).toISOString().slice(0, 10) !== new Date(end).toISOString().slice(0, 10);
  const sources = [story.src, ...story.also], ordered = storyClock(story);
  const out = [{ text: ordered ? `Activity from ${list(sources)} ${Number.isFinite(start) ? `over ${fmtSpan(end - start)} ` : ''}moved through ${story.stages.length} attack stages: ${story.stages.join(' → ')}.` : `Activity from ${list(sources)} matched ${story.stages.length} attack stages: ${story.stages.join(', ')}. Times cannot be put in one order.`, ids: [] }];
  for (const f of storyFindingOrder(story)) {
    if (CONTEXT.has(f.rule.id) && steps.length) continue; // context, not steps
    const s = (ordered || storyClock({ findings: [f] }) ? SENTENCE[f.rule.id]?.(f) : null) ?? `${f.title}. ${f.summary}`;
    out.push({ text: ordered ? `${when(stepTime(f), multiDay)}: ${s}` : s, ids: [f.id] });
  }
  for (const h of ordered ? story.handoffs || [] : []) out.push({ text: `Signal followed the attacker from ${story.src} to ${h.to} ${h.kind === 'key' ? `because the key added to ${h.via} was used from there` : `because both used the account ${h.via}`}.`, ids: [] });
  const seen = stagesSeen(story);
  const missing = ['Persistence', 'Defense Evasion', 'Command and Control', 'Exfiltration'].filter(t => !seen.has(t) && TACTIC_ORDER.indexOf(t) > TACTIC_ORDER.indexOf(story.stages[0]));
  if (missing.length) out.push({ text: `No sign of ${list(missing, 'or')} was found in these logs. That is not proof there was none: check sources these logs don't cover.`, ids: [], caveat: true });
  return out;
}

/** Findings that aren't a step in any of these storylines, so nothing is left unsaid beside them. */
export function untold(findings, stories) {
  const told = new Set(stories.flatMap(s => narrate(s).flatMap(p => p.ids)));
  return findings.filter(f => !told.has(f.id));
}

/** Ordered response steps: preserve → contain → eradicate → recover. */
export function responsePlan(story) {
  const steps = [], fs = story.findings;
  /** `run` is [action, target]: what a command for this step would do, and to which address or account. */
  const add = (phase, text, ids, run, exactEvents = null) => {
    if (steps.some(s => s.text === text)) return;
    const commands = run ? commandsFor(...run, exactEvents || fs.filter(f => ids.includes(f.id)).flatMap(f => f.evidence)) : [];
    steps.push({ phase, text, ids: uniq(ids), commands });
  };
  const by = id => fs.filter(f => f.rule.id === id);
  add('preserve', 'Export this case (JSON) and keep copies of the original logs before changing any system.', []);
  for (const f of [...by('recovery-off'), ...by('document-script').filter(d => d.srcs?.length)]) add('contain', `Disconnect ${hosts(f).length ? list(hosts(f)) : 'the computer'} from the network now, but leave it on.`, [f.id]);
  for (const src of [story.src, ...story.also]) {
    const ids = fs.filter(f => f.key === src || (f.rule.id==='storage-public'?storageOpenings(f):f.evidence).some(e => e.src === src)).map(f => f.id);
    if (ids.length && fs.filter(f => ids.includes(f.id)).every(f => onGitHub(f) || onGoogle(f) || ['palo-account-saved', 'palo-logging-saved', 'storage-public'].includes(f.rule.id))) continue; // the access is what to stop there, not the address
    const promptLogin = fs.find(f => f.rule.id === 'mfa-worn-down' && recordedLogin(f)?.src === src);
    if (promptLogin) {
      const login = recordedLogin(promptLogin);
      add('contain', `If the account owner did not recognize the sign-in or later activity, restrict ${src} with ${login.fields?.service === 'okta' ? 'an Okta network zone' : 'Microsoft Entra Conditional Access'}.`, ids);
      continue;
    }
    const opened = by('document-script').filter(f => f.srcs.includes(src)).map(f => f.id);
    if (opened.length) { add('contain', `Stop your computers from reaching ${src}.`, opened, ['blockout', src]); continue; }
    const paloTraffic = fs.flatMap(f => f.evidence.filter(e => e.src === src && e.parser === 'paloalto' && e.category === 'network'));
    if (paloTraffic.some(e => e.fields?.paloVpnLease)) {
      const exact = paloTraffic.every(e => e.fields?.paloVpnLease) && new Set(paloTraffic.map(e => e.fields.paloVpnLease)).size === 1;
      add('contain', exact ? `End the VPN session that used ${src} only if the recorded assignment and unauthorized use are confirmed.` : `Review the recorded VPN assignments for ${src} before taking action; the session is uncertain.`, ids); continue;
    }
    if (fs.some(f => f.evidence.some(e => e.src === src && e.parser !== 'paloalto' && e.fields?.vpn))) { add('contain', `End the VPN session that used ${src}. It was the attacker's address inside the network.`, ids); continue; }
    add('contain', isPrivate(src) ? `Find and isolate the internal machine at ${src}: the attacker worked from it.` : fs.filter(f => ids.includes(f.id)).every(f => f.evidence.every(e => e.fields?.service === 'microsoft365')) ? `Block ${src} in Microsoft Entra Conditional Access.` : fs.filter(f => ids.includes(f.id)).every(f => f.evidence.every(e => e.fields?.service === 'okta')) ? `Block ${src} with an Okta network zone.` : `Block ${src} at the firewall or web application firewall.`, ids, isPrivate(src) ? null : ['block', src]);
  }
  for (const f of by('malware-found').filter(x => x.severity >= 3)) add('contain', `Disconnect ${hosts(f).length ? list(hosts(f)) : 'the computer'} from the network now, but leave it on.`, [f.id]);
  for (const f of by('dns-tunnel')) add('contain', `Block ${list(lookupDomains(f))} on your DNS server.`, [f.id]);
  for (const f of by('ids-infected')) {
    add('contain', `Disconnect ${f.key} from the network now, but leave it on.`, [f.id]);
    for (const ip of homes(f).slice(0, 4)) add('contain', `Stop your computers from reaching ${ip}.`, [f.id], ['blockout', ip]);
    add('eradicate', `Reinstall ${f.key}, or reset it if it's a device. Update it and change its passwords before it goes back online.`, [f.id]);
  }
  for (const f of by('data-out')) {
    add('contain', `Disconnect ${f.key} from the network now, but leave it on.`, [f.id]);
    for (const ip of uniq(f.evidence.map(e => e.fields.dst)).slice(0, 4)) add('contain', `Stop your computers from reaching ${ip}.`, [f.id], ['blockout', ip]);
  }
  for (const f of by('ssh-key-added')) add(by('ssh-key-used').some(u => u.key === f.key) ? 'contain' : 'eradicate', `Remove the SSH key added to ${f.key}. Changing the password doesn't stop it.`, [f.id], ['keys', f.key]);
  for (const f of by('credential-dump')) add('contain', f.evidence.some(dumpsDomain) ? 'Treat every company password as stolen. Plan to reset them all, and the krbtgt account twice.' : `Reset the password of everyone who has signed in to ${hosts(f).length ? list(hosts(f)) : 'this computer'}.`, [f.id]);
  for (const f of by('kerberoast')) add('contain', `Give ${list(clip(services(f), 6))} long, random new passwords.`, [f.id]);
  for (const f of by('storage-public')) {
    const details=storageDetails(f), labels=new Map();
    for(const o of details){const label=storageLabel(o);labels.set(label,(labels.get(label)||0)+1);}
    for(const o of details) {
      const label=storageLabel(o), unique=labels.get(label)===1;
      const canCommand=unique&&o.name&&Number.isFinite(o.from)&&['s3-bucket','gcs-bucket'].includes(o.kind), check=canCommand?['storage-review',o.name]:null;
      if(o.block&&!o.blockChanged) add('preserve', `Verify current permissions on ${label}; a full public-access block was recorded.`,[f.id],check,[o.opening]);
      else add('contain',`If sharing was not intended, verify the correct account or project and restrict broad access on ${label}.`,[f.id],check,[o.opening]);
    }
  }
  for (const f of by('remote-opened')) add('contain', `Close ${portWords(uniq(f.evidence.map(e => letsAnyoneIn(e).port)))}${hosts(f).length ? ` on ${list(hosts(f))}` : ''} to everyone who doesn't need it.`, [f.id], ['acl', null]);
  for (const f of by('cloud-firewall')) for (const g of uniq(f.evidence.map(e => e.fields.target))) add('contain', `Close ${portWords(uniq(f.evidence.filter(e => e.fields.target === g).flatMap(openedPorts)))} on ${g} to everyone who doesn't need it.`, [f.id], ['firewall', g]);
  for (const u of uniq(fs.filter(onGitHub).map(f => f.evidence.find(e => e.user)?.user))) add('contain', `On GitHub, remove every token, SSH key and session ${u} has, then reset the password.`, fs.filter(f => onGitHub(f) && users(f).includes(u)).map(f => f.id));
  for (const f of by('repo-key')) add('contain', `Delete ${list(uniq(f.evidence.map(e => e.fields.key)).map(k => `the key "${k}"`)) || 'the new key'} from ${list(repos(f))}.`, [f.id]);
  for (const f of by('repo-public')) for (const r of stillPublic(f)) add('contain', `Make ${r} private again.`, [f.id]);
  const accounts = uniq([...by('success-after-fail').map(f => recordedLogin(f)?.user), ...by('login-after-block').map(f => f.evidence.find(e => e.type === 'Successful login')?.user), ...by('impossible-travel').map(f => f.key), ...by('lateral').map(f => f.key), ...by('cloud-enum').map(f => f.key), ...by('k8s-exec').map(f => f.key), ...by('mfa-registered').map(f => f.key), ...by('mfa-off').map(f => f.key), ...by('kerberoast').map(f => f.key), ...by('credential-dump').map(f => f.key), ...by('document-script').map(f => f.key), ...by('mail-blast').map(f => f.key), ...by('mail-forward').map(f => f.key), ...by('mail-hide').map(f => f.key), ...by('app-consent').map(f => f.key), ...story.handoffs?.filter(h => h.kind !== 'key').map(h => h.via) || []]);
  const promptAccounts = new Set(by('mfa-worn-down').map(f => f.key));
  for (const u of uniq([...accounts, ...promptAccounts])) {
    const ids = fs.filter(f => f.key === u || users(f).includes(u)).map(f => f.id);
    if (promptAccounts.has(u)) add('contain', `If the owner did not recognize the sign-in or later activity, end the sessions and reset the credentials for ${u}.`, ids);
    else add('contain', /\.gserviceaccount\.com$/.test(u) ? `Switch off the keys for ${u}, and give the program that uses it a new one.` : `Reset the password and sessions for ${u}, and anywhere else that password is used.`, ids, ['reset', u]);
  }
  for (const f of by('mail-blast')) add('contain', `Pause the email still waiting to go out, then delete what ${f.key} didn't write.`, [f.id], ['hold', null]);
  for (const f of by('app-consent')) add('contain', `Remove the app ${list(appNames(f)) || `${f.key} connected`} in ${onGoogle(f) ? `the Google Admin console, under Security on ${f.key}` : 'Microsoft Entra, under Enterprise applications'}. A new password doesn't stop it.`, [f.id], ['apps', f.key]);
  for (const f of by('account-change')) add('eradicate', `Disable or remove the account ${f.key} unless it was a planned change.`, [f.id], ['disable', f.key]);
  for (const f of by('mfa-off')) add('eradicate', `Turn two-step sign-in back on for ${f.key}, using a phone or key the owner has in hand.`, [f.id]);
  for (const f of by('mfa-registered')) add('eradicate', `Remove the MFA device added for ${f.key} and confirm with the owner which devices are theirs.`, [f.id]);
  for (const u of uniq([...by('mail-forward'), ...by('mail-hide')].map(f => f.key))) add('eradicate', `Delete the email rules and forwarding on ${u} that the owner didn't make.`, [...by('mail-forward'), ...by('mail-hide')].filter(f => f.key === u).map(f => f.id), ['mailrules', u]);
  for (const f of [...by('wp-login-review'), ...by('site-changed')]) add('preserve', 'Compare the website requests with authentication and change audit logs before taking action.', [f.id]);
  for (const f of by('db-program')) add('eradicate', 'Check whether the requested program ran on the database server. If unauthorized execution is confirmed, rebuild it after preserving evidence.', [f.id]);
  for (const f of by('web-shell')) add('eradicate', `Inspect ${list(shellPages(f).slice(0, 2))} on disk. If an unauthorized web shell is confirmed, preserve a copy before removing it.`, [f.id]);
  for (const f of [...by('cryptominer'), ...by('risky-sudo')].filter(f => cmds(f).some(c => /cron|systemd|@reboot|authorized_keys/.test(c)))) add('eradicate', `Remove the persistence set up by ${f.key} (cron, systemd or SSH key entries in the commands).`, [f.id], ['cron', f.key]);
  for (const f of by('cryptominer')) add('eradicate', `Kill the miner run by ${f.key} and delete its binary.`, [f.id]);
  for (const f of by('document-script')) add('eradicate', `Find the file ${f.key} opened, and delete it from every inbox and computer that has it.`, [f.id]);
  for (const f of by('new-task')) for (const t of taskNames(f)) add('eradicate', `Delete the scheduled task ${t} unless someone can explain it.`, [f.id], ['task', t]);
  for (const f of by('win-service')) for (const s of installed(f)) add('eradicate', `Remove the service ${s}, then the file it runs.`, [f.id], ['service', s]);
  for (const f of by('startup-entry')) add('eradicate', `Remove ${startupNames(f).length ? list(clip(startupNames(f))) : 'the new program'} from the startup list, then the file it opens.`, [f.id]);
  for (const f of by('cron-job')) add('contain', `Remove the timed job from ${f.key}'s crontab or /etc/cron.d, then the file it runs.`, [f.id], ['cron', f.key]);
  for (const f of by('k8s-priv-pod')) add('eradicate', `Delete the privileged pod started by ${f.key} and treat its node as compromised.`, [f.id]);
  const touched = uniq(fs.filter(f => !['mail-blast', 'files-after-guess', 'db-program', 'db-deleted', 'db-read', 'palo-account-saved', 'palo-logging-saved', 'wp-login-review', 'site-changed'].includes(f.rule.id) && ['Execution', 'Privilege Escalation', 'Persistence', 'Defense Evasion', 'Impact', 'Collection'].includes(f.rule.attack.tactic) || f.rule.id === 'credential-dump').flatMap(hosts));
  if (touched.length) add('eradicate', `Image, then rebuild or clean ${list(clip(touched, 6))}: suspicious commands ran there.`, fs.filter(f => hosts(f).some(h => touched.includes(h))).map(f => f.id));
  for (const f of [...by('log-cleared'), ...by('traces-erased'), ...by('audit-disabled'), ...by('cloud-logging-off')]) add('recover', `Turn logging back on${hosts(f).length ? ` for ${list(hosts(f))}` : ''} and pull logs from another source (SIEM, EDR, cloud) for the gap.`, [f.id], f.rule.id === 'audit-disabled' ? ['audit', null] : null);
  for (const f of by('palo-account-saved')) add('recover', `Check whether the account ${f.key} and its permissions are in the running firewall settings before making any change.`, [f.id]);
  for (const f of by('palo-logging-saved')) add('recover', 'Compare candidate and running firewall logging settings and confirm that logs still arrive.', [f.id]);
  for (const f of by('router-guard-off')) add('recover', `Put back the last good settings${hosts(f).length ? ` on ${list(hosts(f))}` : ''}, and check that its logs arrive again.`, [f.id], ['settings', null]);
  for (const f of by('guard-off')) add('recover', `Check whether ${list(guardNames(f))} is still stopped${hosts(f).length ? ` on ${list(hosts(f))}` : ''}, and restore approved protection if needed.`, [f.id], ['guard', null]);
  for (const f of by('defender-off')) add('recover', `Turn Microsoft Defender on again${hosts(f).length ? ` for ${list(hosts(f))}` : ''} and run a full scan.`, [f.id], ['defender', null]);
  for (const f of by('malware-found')) add('recover', `Run a full Microsoft Defender scan${hosts(f).length ? ` on ${list(clip(hosts(f)))}` : ''}.`, [f.id], ['defender', null]);
  for (const f of by('recovery-off')) add('recover', 'Restore from a backup that wasn\'t connected to this computer. Check it opens before you wipe anything.', [f.id]);
  for (const f of by('db-deleted')) add('recover', `Check whether data is missing. If data loss is confirmed, restore ${list(clip(tablesOf(f), 3))} from a known-good backup after preserving evidence.`, [f.id]);
  for (const f of by('repo-guard-off')) add('recover', `Turn ${list(uniq(f.evidence.map(e => `${e.fields.guard} on ${e.fields.target}`)))} back on, and review every change made since.`, [f.id]);
  const code = [...by('repo-copied'), ...by('repo-public')];
  if (code.length) add('recover', `Replace every password and key kept in ${list(clip(uniq(code.flatMap(repos)), 6))}, including in old versions.`, code.map(f => f.id));
  const cloudGrants=by('storage-public');
  if(cloudGrants.length) add('recover','Review recorded object reads. If unauthorized access or disclosure is confirmed, assess notification requirements.',cloudGrants.map(f=>f.id));
  const exfil = fs.filter(f => f.rule.id!=='storage-public' && (f.rule.attack.tactic === 'Exfiltration' || ['files-after-guess', 'db-read', 'sensitive-data', 'archive-staging', 'mail-forward', 'app-consent', 'repo-copied'].includes(f.rule.id)));
  if (exfil.length) add('recover', exfil.every(f => f.rule.id === 'db-read') ?
    'Check whether any rows were returned or copied, and who they belong to. If data left, assess notification requirements.' :
    'Work out what data left and who it belongs to; data protection laws may require you to notify people within a deadline.', exfil.map(f => f.id));
  for (const f of by('mail-blast')) add('recover', `Warn the people who got email from ${f.key}, and check if spam lists now block your email server.`, [f.id]);
  for (const f of by('mail-hide')) add('recover', `Warn people who email ${f.key} about fake messages, and check recent payment requests by phone.`, [f.id]);
  for (const f of by('mfa-prompts')) add('recover', 'Turn on number matching for sign-in prompts, so nobody can approve one with a single tap.', [f.id]);
  const watch = watchList(story);
  add('recover', watch.length ? 'Check newer logs for the same attacker, for at least two weeks.' : 'Watch for the same accounts and commands for at least two weeks.', []);
  steps.at(-1).watch = watch;
  return steps;
}

/**
 * Where the attacker came from, and what their programs contacted, as entries for the known-bad list.
 * Other addresses in the proof can be the owner's own, and private ones belong to your network.
 */
export function watchList(story) {
  const out = [story.src, ...story.also];
  for (const f of story.findings) {
    if (f.rule.id === 'ids-infected') out.push(...homes(f));
    if (f.rule.id === 'data-out') out.push(...f.evidence.map(e => e.fields.dst));
    if (f.rule.id === 'dns-tunnel') out.push(...lookupDomains(f));
    // A path that is itself a web address names your own site. One further in is something it was told to fetch.
    for (const { fields = {} } of f.evidence) for (const [text, from] of [[fields.command, 0], [decodePowerShell(fields.command), 0], [fields.path, 1]])
      for (const m of String(text || '').slice(from).matchAll(/https?:\/\/[^\s'"|;<>]+/gi)) try { out.push(new URL(m[0]).hostname.replace(/^\[|\]$/g, '')); } catch {}
  }
  return uniq(out.filter(x => x && !['private', 'loopback', 'link-local', 'CGNAT'].includes(ipContext(x)) && readBadList(x).size));
}

/** Resolve every exact finding cited by a response step, in citation order. */
export function planProofFindings(step, findings) {
  const byId = new Map(findings.map(f => [f.id, f]));
  return [...new Set(step.ids)].map(id => byId.get(id)).filter(Boolean);
}

export const PHASES = { preserve: 'Preserve evidence', contain: 'Contain', eradicate: 'Remove what the attacker left', recover: 'Recover and follow up' };

// A completion means this specific action was done, not whatever happens to
// occupy its old list position after the response plan is rebuilt.
const planIdentity = (story, step) => JSON.stringify([
  story.src, step.phase, step.text, [...step.ids].sort(),
  step.commands.map(c => [c.system, c.text])
]);
export function planCompletionProofs(stories, checked) {
  if (!Object.values(checked || {}).some(Boolean)) return {};
  return Object.fromEntries(stories.flatMap(s => responsePlan(s).flatMap((step, i) => {
    const key = `${s.src}:${i}`;
    return checked[key] ? [[key, planIdentity(s, step)]] : [];
  })));
}

/** Remap checked actions onto a rebuilt plan. Older positional-only saves cannot be verified. */
export function recheckPlanCompletions(stories, checked, proofs) {
  const before = Object.entries(checked || {}).filter(([, v]) => v);
  if (!before.length) return { plan: {}, cleared: 0 };
  const known = new Set(before.flatMap(([key]) => typeof proofs?.[key] === 'string' ? [proofs[key]] : []));
  const plan = {};
  for (const s of stories) for (const [i, step] of responsePlan(s).entries()) {
    if (known.delete(planIdentity(s, step))) plan[`${s.src}:${i}`] = true;
  }
  return { plan, cleared: before.length - Object.keys(plan).length };
}
