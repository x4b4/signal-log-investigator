// Plain-English layer: a short answer for the whole case, what each finding means,
// what a single log line says, and a glossary. Pure functions, no DOM.
import { attackSteps, storyClock, responsePlan } from './narrative.js';
import { whyUnread } from './collect.js';
import { findingSafeguard } from './prevent.js';
import { isAddress } from './parse.js';
import { alertNames, appPowers, decodeLookup, homes, isPrivate, lookupDomains, malware, onDatabase, openedPorts, portWords, skipped, sshOtherMethods, storageDetails, storageLabel, storageReads } from './rules.js';

/** Everyday names for the ATT&CK tactics, used by the Simple view. */
export const STAGES = {
  Reconnaissance: 'Looked for weak spots', Discovery: 'Checked what was there', 'Credential Access': 'Went after passwords',
  'Initial Access': 'Got a way in', Execution: 'Ran programs', 'Privilege Escalation': 'Got admin power',
  Persistence: 'Left a way back in', 'Defense Evasion': 'Hid their tracks', 'Lateral Movement': 'Moved to other computers',
  Collection: 'Gathered data', 'Command and Control': 'Controlled it remotely', Exfiltration: 'Sent data out', Impact: 'Caused damage'
};
export const URGENCY = ['Info', 'Minor', 'Worth checking', 'Important', 'Urgent'];

/** What a rule's finding means, and why anyone should care. Keyed by rule id. */
export const MEANING = {
  'brute-force': ['One address kept getting the password wrong.', 'People mistype passwords, but many failures in a few minutes usually means a program is guessing.'],
  spray: ['One address tried a few passwords on lots of different accounts.', 'Trying each account only a few times avoids lockouts. It only takes one weak password to work.'],
  distributed: ['Several addresses all tried to get into the same account.', 'Spreading the guesses out makes each address look harmless, but together they point at one target.'],
  'blocked-by-fail2ban': ['fail2ban, a program that watches for failed logins, noticed this address.', 'It turns an address away for a while after too many tries. It doesn\'t record logins that worked, so check the login log too.'],
  'login-after-block': ['An address that had been blocked for failed tries logged in later.', 'It could be a person who mistyped a password, or a guess that finally worked.'],
  'success-after-fail': ['After a run of wrong passwords, a login worked.', 'This is what it looks like when a guessed password turns out to be right. Find out if it was the real owner.'],
  'ssh-login-review': ['An SSH login worked after several failed sign-ins.', 'The methods recorded do not establish successful password guessing. Ask the account owner whether they recognize this login.'],
  'mfa-prompts': ['The sign-in service recorded repeated refused prompts.', 'A device may be retrying, or someone may be trying to get a prompt approved. Refusals do not prove anyone got in.'],
  'mfa-worn-down': ['The same service recorded a successful sign-in after repeated refused prompts.', 'This could be the account owner retrying or unauthorized access. Ask the owner before treating it as a break-in.'],
  'impossible-travel': ['One account signed in from two places too far apart to travel between.', 'A VPN, an inaccurate address location or a shared account can look like this. Ask the owner before assuming a break-in.'],
  'web-scan': ['One address asked the website for lots of pages that don\'t exist.', 'Scanners do this to find forgotten files, admin pages and backups they can use.'],
  'web-exploit': ['Someone sent the website a request built to break it.', 'If the site has the weakness they were aiming for, they could read files or run commands on it.'],
  'web-shell': ['Requests to a web script look like attempts to run commands.', 'A web shell can give an attacker control, but access logs alone cannot prove the commands ran.'],
  'c2-port': ['A computer connected out to the internet on a port that hacking tools often use.', 'Infected computers often call back to the attacker to ask for instructions.'],
  'dns-tunnel': ['A computer kept asking for long, strange names under one domain.', 'Data can be hidden in the names themselves. Whoever owns the domain receives it, and most firewalls let it through.'],
  'ids-attack': ['The network monitor recognized an attack on one of your computers.', 'An alert shows someone tried. What that computer did next shows if it worked.'],
  'ids-infected': ['A computer on your network sent or received traffic that belongs to known malware.', 'Malware calls home for orders. If the call was blocked, the malware is still there.'],
  'mfa-registered': ['A new device was added for approving sign-ins on this account.', 'If an attacker added it, they can approve their own logins from now on.'],
  'db-program': ['The database was told to run a program on its own server.', 'A logged request does not prove the program ran. If it did, the host itself may be at risk.'],
  'db-deleted': ['The database received a deletion request after the guessed login.', 'The request can fail or be rolled back. Verify whether anything is missing.'],
  'db-read': ['The database received a request for data after the guessed login.', 'A query log does not prove that rows were returned or copied.'],
  'wp-login-review': ['One address repeatedly submitted the WordPress login form.', 'A status code is not a login result. Check the site’s authentication log.'],
  'site-changed': ['Plugin or theme change requests followed WordPress login form requests.', 'A redirect or non-error response does not prove login or installation. Check the site’s audit log.'],
  'files-after-guess': ['Files were opened right after someone guessed their way in.', 'Whoever guessed the password can keep a copy of everything they opened.'],
  'sensitive-data': ['This account opened files or records that look sensitive.', 'It may be part of someone\'s job. It matters more if the login before it looked suspicious.'],
  'web-burst': ['One address sent a lot of web requests in a short time.', 'It could be a busy visitor or a search engine, or it could be a scanner.'],
  'port-sweep': ['One address knocked on several different ports, and the firewall blocked it.', 'It\'s like trying every door on a building. The block worked, but it shows someone was looking.'],
  'risky-sudo': ['Someone ran commands with full admin rights that attackers also like to use.', 'Admin rights can change anything on the computer, so check that the owner of the account meant to do this.'],
  'priv-denied': ['An account tried to use admin rights it doesn\'t have, and was refused.', 'It\'s often a mistake. It\'s more worrying if the account belongs to a program, not a person.'],
  'account-change': ['An account was created, or an account was given more power.', 'Attackers add accounts so they can come back even after the first password is changed.'],
  'ssh-key-added': ['A new key was added to this account, and it opens the account without a password.', 'It\'s normal for a new computer. Attackers add their own so they can come back after the password is changed.'],
  'ssh-key-used': ['Someone logged in with a key soon after it was added, from an address that was new to this account.', 'If nobody knows this address, an attacker is using the key to come back.'],
  'cron-job': ['This computer keeps running something suspicious by itself, on a timer.', 'Attackers use timed jobs so their program comes back after someone deletes it.'],
  'new-source': ['This account logged in from a new address compared with earlier logins on the same clock.', 'It could be travel or a new network. It could also be someone else with the password.'],
  'off-hours': ['Admin work happened outside normal working hours.', 'This alone isn\'t proof of anything, but attackers like working when nobody is watching.'],
  'on-list': ['Something on the list you added appears in these logs.', 'Someone linked it to an attack before. Lists can be old or wrong, so check why it\'s there.'],
  'baseline-login': ['This login doesn\'t match anything in your known-good logs.', 'It\'s new for this account, so it\'s worth asking the owner about.'],
  'baseline-command': ['This account ran admin programs it never ran in your known-good logs.', 'New behavior right after a suspicious login is a strong clue.'],
  'baseline-egress': ['A computer connected to somewhere it never contacted in your known-good logs.', 'It could be a new service, or data going somewhere it shouldn\'t.'],
  'cloud-logging-off': ['Someone turned off the cloud account\'s activity log.', 'With the log off, whatever they do next won\'t be recorded.'],
  'cloud-enum': ['An account tried lots of cloud actions and was refused.', 'Someone with a stolen key often does this to find out what the key can do.'],
  'root-login': ['Someone signed in with the main owner account for the cloud.', 'This account can do anything and should almost never be used for everyday work.'],
  'k8s-exec': ['Someone ran a command inside a running container.', 'Developers do this to fix problems, but it\'s also how attackers look around once they\'re in.'],
  'k8s-priv-pod': ['Someone started a container that can control the machine it runs on.', 'Containers are supposed to be sealed off. This one isn\'t, so it can reach everything else on that machine.'],
  cryptominer: ['A program that mines cryptocurrency was running.', 'It uses your electricity and computer power to make someone else money, and it means they could run programs here.'],
  'palo-account-saved': ['A firewall account edit was saved, but it may not be active.', 'Check the running accounts and commit history before taking action.'],
  'palo-logging-saved': ['A firewall logging deletion was saved, but it may not be active.', 'Check the running settings and whether logs still arrive.'],
  'router-guard-off': ['Someone switched off a protection on a router, switch or firewall.', 'With logging or access lists gone, an attacker can come and go without being seen or stopped.'],
  'traces-erased': ['Someone erased or stopped the logs on a Linux computer.', 'Attackers do this to hide what they did. A copy kept somewhere else may still have it.'],
  'audit-disabled': ['The system that records activity on this Linux computer was changed or switched off.', 'Attackers do this so their next steps aren\'t recorded.'],
  lateral: ['One account logged in to several computers from inside the network.', 'After getting into one computer, attackers use it to reach others.'],
  'exfil-web': ['One address downloaded an unusually large amount from the website.', 'It could be a backup or a big download, or it could be someone taking your data.'],
  'data-out': ['A computer on your network sent an unusually large amount to one outside address.', 'It could be a backup, or someone taking your data.'],
  'exfil-tool': ['Files were uploaded to another computer with a transfer tool.', 'It\'s normal for backups. It\'s a problem if nobody recognizes the destination.'],
  'archive-staging': ['Files were packed together into an archive.', 'Attackers often zip up data right before they send it out.'],
  'recovery-off': ['Backups or restore points on a Windows computer were deleted, or recovery was turned off.', 'Ransomware does this right before it locks files, so nobody can get them back. Act on this first.'],
  'guard-off': ['A Linux protection service stopped. No restart appears in the next five minutes of these logs.', 'Attackers may do this, but it can also happen during repairs or when the logs end early.'],
  'defender-off': ['Someone turned off part of the antivirus, or told it to skip something.', 'Attackers do this so their programs aren\'t caught.'],
  'malware-found': ['The antivirus found a harmful program.', 'If it was removed, find out how it got there. If not, it may still be running.'],
  'hidden-powershell': ['PowerShell, a built-in Windows tool, ran a command that was disguised or came straight from the internet.', 'Attackers disguise commands so people don\'t notice them. Some management software does it too.'],
  'document-script': ['Someone opened a document, and it started a command on their computer.', 'Documents are for reading. Emailed files that do this are one of the most common ways in.'],
  'new-task': ['A program was scheduled to run by itself on a Windows computer.', 'It\'s normal for updaters. Attackers use it so their program comes back after a restart.'],
  'win-service': ['A program was set up as a Windows service, which runs in the background with full control.', 'It starts again after every restart. This one is not where normal programs live, or runs commands instead.'],
  'startup-entry': ['A program was set to open each time someone signs in to Windows.', 'Plenty of normal programs do this. Attackers use it so theirs comes back too.'],
  'credential-dump': ['Someone got at the passwords Windows keeps stored.', 'With that copy, an attacker can sign in as other people. If it came from a domain controller, that means everyone.'],
  kerberoast: ['One account asked for sign-in tickets to several service accounts, the accounts programs use to sign in.', 'Attackers take the tickets away and guess the passwords from them, where nobody sees the failures.'],
  'storage-public': ['A cloud log recorded a broad access grant.', 'Other settings may limit that grant. Check current permissions and recorded successful reads before deciding what happened.'],
  'repo-public': ['Private code was opened to everyone on the internet.', 'Programs watch for new public code and copy it within minutes, along with any passwords in it.'],
  'repo-copied': ['One account copied a lot of private code in a few minutes.', 'People usually copy one project at a time. With a stolen login, attackers take everything they can reach.'],
  'repo-guard-off': ['Someone turned off a safety check on GitHub.', 'Without it, code can be changed without a review, or passwords can slip in.'],
  'repo-key': ['A key was added that opens a code repository without an account.', 'Servers use these. Attackers add one so they can come back after the password is changed.'],
  'remote-opened': ['The firewall was told to let any address reach a computer\'s remote controls.', 'Programs try passwords on open ports like this all day, from all over the world.'],
  'cloud-firewall': ['A cloud firewall was set to let any address in.', 'Programs scan the whole internet for open ports, so strangers usually find one within hours.'],
  'mfa-off': ['The second sign-in step was turned off for this account.', 'Attackers do this so a stolen password is enough to come back.'],
  'app-consent': ['Someone let an app into this account\'s email or files.', 'Attackers use fake apps because they don\'t need the password. The app stays connected after the password is changed.'],
  'mail-blast': ['One mailbox queued a lot of email quickly. That doesn\'t prove every message was delivered.', 'Attackers who get into a mailbox use it to send scams, because people trust the name on it.'],
  'mail-forward': ['Email from this account is being sent on to an address outside the company.', 'Attackers do this to keep reading someone\'s email, even after the password is changed.'],
  'mail-hide': ['A rule is hiding some of this person\'s email from them.', 'Attackers do this so the owner misses replies and warnings while they pretend to be them.'],
  'log-cleared': ['A log was wiped.', 'There\'s rarely a good reason to do this, and it hides what happened before it.']
};
/** [what it means, why it matters]; custom and Sigma rules fall back to the finding's own words. */
export const meaning = f => ['brute-force', 'spray', 'distributed'].includes(f.rule.id) && sshOtherMethods(f.evidence || [])
  ? ['Several SSH sign-ins failed. Not every failure identifies a password attempt.', 'A client may try several keys or sign-in methods. Check the account and method before calling it password guessing.']
  : MEANING[f.rule.id] ?? [f.summary, 'This came from a rule you added, so check the rule and the log lines to decide if it matters.'];

const svc = p => ({ 21: 'file transfer', 22: 'remote login (SSH)', 23: 'old remote login (Telnet)', 25: 'email', 53: 'name lookup', 80: 'web', 443: 'secure web', 445: 'Windows file sharing', 3306: 'MySQL database', 3389: 'Windows remote desktop', 5432: 'PostgreSQL database', 6379: 'Redis database', 8080: 'web', 8291: 'MikroTik settings (WinBox)' }[p]);
const WEB = s => s >= 500 ? 'the server ran into an error' : s === 404 ? 'the page doesn\'t exist' : s === 401 || s === 403 ? 'it was refused' : s >= 400 ? 'the request was rejected' : s >= 300 ? 'it was sent to another page' : 'it worked';

const program = path => String(path || '').split('\\').pop() || 'A program';
/** One log event as a sentence. Never throws, and never claims more than the line says. */
export function describeEvent(e) {
  const f = e.fields || {}, who = e.user ? `"${e.user}"` : 'An unknown account', from = e.src ? ` from ${e.src}` : '', on = e.host ? ` on ${e.host}` : '';
  const port = f.dport ? `port ${f.dport}${svc(Number(f.dport)) ? `, ${svc(Number(f.dport))}` : ''}` : 'a port';
  switch (e.type) {
    case 'Failed login': if (e.parser === 'weberror') return `Someone${from} typed a wrong ${f.invalidUser ? 'name' : 'password'} for ${f.path || 'a protected page'}${on}${e.user ? ` as ${who}` : ''}.`;
      return `Someone${from} tried to log in${f.app ? ` to ${f.app}` : ''} as ${e.user ? who : 'an unknown account'}${on} and failed.${f.invalidUser ? ' That account doesn\'t exist.' : ''}`;
    case 'Invalid user': return `Someone${from} tried an account that doesn't exist${e.user ? ` (${who})` : ''}${on}.`;
    case 'Successful login': return `${who} logged in${f.app ? ` to ${f.app}` : ''}${from}${f.place ? ` (${f.place})` : ''}${on}.${f.method === 'publickey' ? ' It used a key file instead of a password.' : ''}`;
    case 'Audit syscall': return `${who} ran ${f.exe || 'a program'}${on}.`;
    case 'Other app message': return `${f.app} recorded${on}: ${f.message.replace(/\.$/, '')}. Signal has no check for this one.`;
    case 'Screen unlocked': return `The screen was unlocked${on}.`;
    case 'Screen unlock failed': return `Someone tried to unlock the screen${on} and it didn't work.`;
    case 'System change approved': return `${f.program.split('/').pop()} was allowed to make a system change${on} (${f.right}).`;
    case 'System change refused': return `${f.program.split('/').pop()} asked to make a system change${on} and was refused (${f.right}).`;
    case 'Windows background activity': return `Windows logged itself in to do background work${on}. This is normal.`;
    case 'Other Windows event': return `Windows recorded event ${f.eventId}${on}. Signal has no check for this one.`;
    case 'Malware found': return `Microsoft Defender found ${f.threat}${f.path ? ` in ${f.path}` : ''}${on}.`;
    case 'Malware stopped': return `Microsoft Defender dealt with ${f.threat}${f.path ? ` in ${f.path}` : ''}${on} (${f.action}).`;
    case 'Malware left in place': return `Microsoft Defender did not remove ${f.threat}${f.path ? ` in ${f.path}` : ''}${on}${f.problem ? `: ${f.problem.replace(/\.\s*$/, '')}` : f.action ? ` (${f.action})` : ''}.`;
    case 'Antivirus switched off': return `Microsoft Defender's protection was switched off${on}.`;
    case 'Antivirus change refused': return `Microsoft Defender refused a change to its settings${on}.`;
    case 'Antivirus settings changed': return skipped(e) ? `Microsoft Defender was told to skip ${skipped(e)}${on}.` : `A Microsoft Defender setting changed${on}${f.value ? `: ${f.value}` : ''}.`;
    case 'Email sent': return `${who} queued an email with ${f.recipients === 1 ? 'one recipient' : `${f.recipients} recipient entries`}${from}${on}.`;
    case 'Email refused': return `An email from ${who} to ${f.to || 'someone'} came back as undeliverable${on}.`;
    case 'Flow log gap': return `AWS missed some network traffic${f.interface ? ` on ${f.interface}` : ''} in this period.`;
    case 'Routine message': return `A routine message from ${f.program}${on}: ${f.message}`;
    case 'Service started': return `${f.service} started${on}.`;
    case 'Service stopped': return `${f.service} stopped${on}.`;
    case 'Service finished': return `${f.service} did its job${on} and finished.`;
    case 'Service failed': return `${f.service} crashed or couldn't start${on}.`;
    case 'USB drive plugged in': return `Someone plugged a USB drive into ${e.host || 'this computer'}.`;
    case 'Other system message': return `${f.program} recorded${on}: ${f.message.replace(/\.$/, '')}. Signal has no check for this one.`;
    case 'Failed login closed': return `${e.host || 'The firewall'} closed the failed login${from}. The line before it already counted.`;
    case 'Account locked out': return `${who} was locked out${on} after too many wrong passwords.`;
    case 'VPN logout recorded': return `The firewall recorded a logout for ${who}${from}${f.paloVpnResult ? ` (${f.paloVpnResult})` : ' (no result recorded)'}. It does not confirm the session closed.`;
    case 'VPN address given': return `${who}, connected by VPN${from}, uses the address ${f.address} inside the network.`;
    case 'Session closed': return `${who} logged out${on}.`;
    case 'Web request': if (f.wpLogin) return `${e.src || 'Someone'} submitted the WordPress login form (HTTP ${f.status}). Login result unknown.`; return `${e.src || 'Someone'} asked the website for ${f.path || 'a page'}${f.status ? `, and ${WEB(Number(f.status))}` : ''}.`;
    case 'Failed try noticed': return `fail2ban noticed a failed try${from}${on} (${f.jail}).`;
    case 'Address blocked': return `fail2ban blocked ${e.src}${on}${f.again ? ' again after it restarted' : ''} (${f.jail}).`;
    case 'Address unblocked': return `fail2ban stopped blocking ${e.src}${on} (${f.jail}).`;
    case 'Other fail2ban message': return `fail2ban wrote about its own work${on}: ${f.message}`;
    case 'Firewall deny': return `The firewall blocked ${e.src || 'a connection'} from reaching ${f.dst ? `${f.dst} on ` : ''}${port}.`;
    case 'Network answer': return `${e.src} answered ${f.dst} from port ${f.sport}${svc(f.sport) ? `, ${svc(f.sport)}` : ''}${e.outcome === 'failure' ? ', but the firewall blocked it' : ''}.`;
    case 'Firewall allow': return `The firewall let ${e.src || 'a connection'} reach ${f.dst ? `${f.dst} on ` : ''}${port}.`;
    case 'Privileged command': return `${who} ran a command as ${f.runAs || 'an administrator'}${on}: ${f.command || 'not recorded'}`;
    case 'Privilege denied': return `${who} tried to run a command as ${f.runAs || 'an administrator'}${on} and was refused.`;
    case 'Special privileges assigned': return `${who} was given admin rights for this session${on}.`;
    case 'Account created': return `A new account was created${on}: ${who}.`;
    case 'Added to privileged group': return `${who} was added to ${f.group ? `the "${f.group}" group` : 'an admin group'}${on}, which gives it more power.`;
    case 'Password changed': return `The password for ${who} was changed${on}.`;
    case 'Audit log cleared': return `The security log was wiped${on}${e.user ? ` by ${who}` : ''}.`;
    case 'Audit rules removed': return `Activity recording was changed${on}: a rule was removed.`;
    case 'Scheduled task ran': return `A scheduled task ran${on} as ${who}: ${f.command || 'not recorded'}`;
    case 'Timed jobs changed': return `The timed jobs for ${who} were ${f.message === 'DELETE' ? 'deleted' : 'changed'}${on}.`;
    case 'Process created': return `${f.runAs ? `The ${f.runAs} account` : who} started a program${on}: ${f.command || f.exe || 'not recorded'}`;
    case 'Program connected out': return `${program(f.process)}${on} connected to ${f.dst || 'another computer'} on ${port}.`;
    case 'Program was connected to': return `${e.src || 'Another computer'} connected to ${program(f.process)}${on}, on ${port}.`;
    case 'Program opened another': return `${program(f.process)} looked inside ${program(f.target)}${on}${/\\lsass\.exe$/i.test(f.target || '') ? ', which handles sign-ins and holds passwords' : ''}.`;
    case 'File created': return `${program(f.process)} saved a file${on}: ${f.path || 'not recorded'}`;
    case 'Registry changed': return `${program(f.process)} changed a Windows setting${on}: ${f.path || 'not recorded'}`;
    case 'Name lookup blocked': return `The DNS server blocked a lookup of ${f.name}${on}.`;
    case 'Network alert': return `The ${['fortigate', 'paloalto'].includes(e.parser) ? 'firewall' : 'network monitor'} saw "${f.alert}" from ${e.src} to ${f.dst || 'an unknown address'}${f.dport ? ` on ${port}` : ''}${f.blocked ? ', and blocked it' : ''}.`;
    case 'Website visited': return `${e.src} opened ${f.page}.`;
    case 'Name looked up': if (e.parser === 'dns' || e.parser === 'ids') return `${e.src} looked up ${f.name}.${decodeLookup(e) ? ` Hidden in that name: "${decodeLookup(e)}"` : ''}`; return `${program(f.process)}${on} looked up the address of ${f.name || 'a website'}.`;
    case 'Service installed': return `${e.user ? `${who} installed` : 'Someone installed'} the service ${f.service ? `"${f.service}"` : '(no name)'}${on}. It runs: ${f.command || 'not recorded'}`;
    case 'Service ticket requested': return `${who} asked${e.host ? ` ${e.host}` : ''} for a ticket to use ${f.service ? `"${f.service}"` : 'a service'}${from}.`;
    case 'Sign-in prompt sent': return `${who} was asked to approve a sign-in${from}.`;
    case 'Sign-in prompt refused': return `${who} refused to approve a sign-in${from}.`;
    case 'Sign-in prompt approved': return `${who} approved a sign-in${from}.`;
    case 'Two-step sign-in turned off': return `${f.by ? `"${f.by}"` : 'Someone'} turned off the second sign-in step for ${who}${from}.`;
    case 'Google Workspace activity': return `Google recorded "${f.action}" for ${who}${f.target && f.target !== e.user ? `, about "${f.target}"` : ''}${from}.${f.accountMissing ? ' The affected account is not clear from this record.' : ''}`;
    case 'Okta activity': return f.app ? `${who} opened ${f.app}${from}.` : `Okta recorded "${f.message || f.action}" for ${who}${from}.`;
    case 'MFA device registered': return `A new sign-in approval device was added for ${who}${from}.`;
    case 'File accessed': return f.storageAnonymous === true ? `A successful anonymous object-read record for ${f.path || 'a cloud object'}${from}.` : `${who} opened or downloaded ${f.path || 'a file'}${from}.`;
    case 'File access failed': return `A request to access ${f.path || 'a file'} by ${who}${from} failed. No successful read was recorded.`;
    case 'Cloud logging disabled': return `${who} turned off cloud activity logging${from}.`;
    case 'Cloud files made public': return `${who} recorded ${f.storageAudience==='authenticated'?'a broad signed-in':'a public'} access grant on ${f.target || 'cloud files'}${from}.`;
    case 'Public access block removed': return `${who} removed or weakened a public-access block on ${f.target || 'cloud files'}${from}.`;
    case 'Public access blocked': return `${who} recorded all four S3 public-access block settings for ${f.target || 'cloud files'}${from}.`;
    case 'Public access grant removed': return `${who} recorded removal of a broad access grant on ${f.target || 'cloud files'}${from}. This alone does not establish private access.`;
    case 'Cloud firewall opened': return `${who} opened ${portWords(f.ports)} on ${f.target || 'a cloud firewall'} to everyone${from}.`;
    case 'Cloud user created': return `${who} created ${f.service === 'google' && f.target ? `the account "${f.target}"` : 'a new cloud user'}${from}.`;
    case 'Policy attached': return f.service === 'google' ? `${who} assigned a role to "${f.target}"${from}${f.group ? `: ${f.group}` : ' (role not recorded)'}.` : `${who} gave an account more cloud permissions${from}.`;
    case 'Access key created': return `${who} made a new cloud access key${from}.`;
    case 'Inbox rule set': { const does = [f.forwardTo && `sends mail on to ${f.forwardTo.join(', ')}`, f.deletes && 'deletes mail', f.moveTo && `moves mail to "${f.moveTo}"`].filter(Boolean).join(' and '); return `${who} ${e.outcome === 'failure' ? 'tried to set up' : 'set up'} an email rule${from}${does ? ` that ${does}` : ''}${f.words ? ` if it mentions ${f.words}` : ''}.`; }
    case 'Mail forwarding set': return `${who} ${e.outcome === 'failure' ? 'tried to set' : 'set'} a mailbox${from} to send its email on to ${f.forwardTo.join(', ')}.`;
    case 'Authentication': if (f.service === 'microsoft365' || f.service === 'google') return `${who} signed in${from} and was asked for a second check.`; break;
    case 'Microsoft 365 activity': return f.action === 'MailItemsAccessed' ? `${who} opened email${from}.` : `${who} did "${f.action}" in ${f.workload}${from}.`;
    case 'Sign-in blocked by policy': return `${who} was stopped from signing in${from} by a company rule.`;
    case 'App given access': { const can = appPowers(e); return `${who} gave the app "${f.app || 'unknown'}" access${f.everyone ? ' for the whole company' : ''}${from}${can.length ? `, so it can ${can.join(', ').replace(/, (?=[^,]*$)/, ' and ')}` : ''}.`; }
    case 'Repository made public': return `${who} opened ${f.target || 'a repository'} to everyone on the internet${from}.`;
    case 'Repository made private': return `${who} made ${f.target || 'a repository'} private${from}.`;
    case 'Repository copied': return `${who} copied the code in ${f.target || 'a repository'}${from}.`;
    case 'GitHub protection removed': return `${who} turned off ${f.guard}${f.target ? ` on ${f.target}` : ''}${from}.`;
    case 'Repository key added': return `${who} added a key${f.key ? ` named "${f.key}"` : ''} that can ${f.readOnly ? 'read' : 'read and change'} the code in ${f.target}${from}.`;
    case 'Organization owner added': return `${who} made ${f.target ? `"${f.target}"` : 'someone'} an owner on GitHub${from}.`;
    case 'GitHub activity': return `${who} did "${f.action}"${f.target ? ` on ${f.target}` : ''} in GitHub${from}.`;
    case 'Container exec': return `${who} ran a command inside a container${from}: ${f.command || 'not recorded'}`;
    case 'Privileged pod created': return `${who} started a container that can control its host machine${from}.`;
    case 'Role binding created': return `${who} gave an account more cluster permissions${from}.`;
  }
  if (['cisco', 'asa', 'fortigate', 'pfsense', 'paloalto', 'mikrotik'].includes(e.parser)) switch (e.type) {
    case 'Firewall configuration action': return `${who} requested a firewall configuration action${on}${from}: ${f.paloConfigCommand || 'not recorded'}${f.paloConfigResult ? ` (${f.paloConfigResult})` : ' (no result recorded)'}. This does not confirm which settings are active.`;
    case 'Firewall account change saved': return `${who} saved an edit to account "${f.target}"${on}${f.group ? `, with ${f.group} rights` : ''}. It may not be active.`;
    case 'Firewall setting change saved': return `${who} saved a firewall setting edit${on}${from}: ${f.paloConfigCommand}. It may not be active.`;
    case 'Firewall account changed':
    case 'Router account changed': return `${who} added or changed the account "${f.target}"${on}${f.group ? `, with ${f.group} rights` : ''}.`;
    case 'Firewall command':
    case 'Router command': return `${who} typed a command${on}: ${f.command}`;
    case 'Router settings changed': return `${who} changed the settings${on}${from}.`;
    case 'Router logging stopped': return `${e.host || 'The router'} stopped sending its logs to ${f.dst || 'the log server'}.`;
    case 'Connection noted': return `The router noted a connection${from} to ${f.dst}${f.dport ? ` on port ${f.dport}` : ''}. The line doesn't say if it was let through.`;
    case 'Other MikroTik event': return `The router recorded "${f.message}". Signal has no check for this one.`;
    case 'Router setting changed':
    case 'Firewall setting changed': return `${who} changed a setting${on}${from}: ${f.command || f.change}`;
    case 'Other Palo Alto event':
    case 'Other FortiGate event': return `The firewall${on} recorded "${f.message}". Signal has no check for this one.`;
    case 'Other Cisco event': return `A Cisco device recorded ${f.action}${on}. Signal has no check for this one.`;
  }
  if (onDatabase(e)) switch (e.type) {
    case 'Database connection opened': return `${e.src || 'Someone on the server'} connected to the database.`;
    case 'Database connection refused': return `The database turned away ${e.src || 'a connection'}, which isn't on its list of allowed addresses.`;
    case 'Database command': return `${who} ${f.refused ? 'tried a database command that failed' : f.does === 'program' ? 'requested a program through the database' : f.does === 'delete' ? `requested deletion of ${f.tables.join(', ')} in the database` : f.does === 'read' ? `requested data from ${f.tables.join(', ')} in the database` : 'requested a database command'}${from}: ${f.query}`;
    case 'Other PostgreSQL event': case 'Other MySQL event': return `The database recorded "${f.message}". Signal has no check for this one.`;
  }
  if (/API denied$/.test(e.type)) return `${who} asked ${f.service || 'the cloud'} to do "${f.action || 'something'}"${from} and was refused.`;
  if (/API call$/.test(e.type)) return `${who} asked ${f.service || 'the cloud'} to do "${f.action || 'something'}"${from}.`;
  return `${e.type}${e.user ? ` by ${who}` : ''}${from}${on}.`;
}

// Findings that mean someone was already inside, not only trying.
const INSIDE = new Set(['success-after-fail', 'login-after-block', 'mfa-worn-down', 'web-shell', 'c2-port', 'dns-tunnel', 'ids-infected', 'mfa-registered', 'mfa-off', 'risky-sudo', 'account-change', 'cron-job', 'cloud-logging-off', 'k8s-exec', 'k8s-priv-pod', 'cryptominer', 'audit-disabled', 'router-guard-off', 'remote-opened', 'lateral', 'exfil-web', 'data-out', 'exfil-tool', 'archive-staging', 'log-cleared', 'traces-erased', 'recovery-off', 'defender-off', 'guard-off', 'malware-found', 'hidden-powershell', 'document-script', 'win-service', 'credential-dump', 'kerberoast', 'app-consent', 'mail-blast', 'mail-forward', 'mail-hide', 'repo-copied']);
// Opening something to everyone is usually a mistake, unless other steps around it look like an attack.
const OPENED = new Set(['storage-public', 'cloud-firewall', 'repo-public', 'repo-guard-off', 'repo-key']);
const attacked = story => attackSteps(story).some(f => !OPENED.has(f.rule.id) && !['files-after-guess', 'db-read', 'db-program', 'db-deleted', 'sensitive-data'].includes(f.rule.id));
const n = (c, one, many = one + 's') => `${c.toLocaleString('en-US')} ${c === 1 ? one : many}`;

const ENTITIES = { src: ['address', 'addresses'], user: ['account'], host: ['computer'] };
const GROUP_FROM = 4;
/** Findings in the order given, with four or more from one rule folded into a single row. */
export function groupFindings(findings) {
  const byRule = new Map();
  for (const f of findings) byRule.set(f.rule.id, [...(byRule.get(f.rule.id) || []), f]);
  return [...byRule.values()].flatMap(all => all.length < GROUP_FROM ? all.map(f => ({ title: f.title, findings: [f] }))
    : [{ title: `${all.find(f => GUESSING.has(f.rule.id) && sshOtherMethods(f.evidence || []))?.rule.name || all[0].rule.name}: ${n(new Set(all.map(f => f.key)).size, ...(ENTITIES[all[0].rule.entity] || ['source']))}`, findings: all }])
    .map(g => ({ ...g, at: findings.indexOf(g.findings[0]) })).sort((a, b) => a.at - b.at);
}

const GUESSING = new Set(['brute-force', 'spray', 'distributed']);
/** The usual state of anything on the internet: strangers guess passwords all day and get nowhere.
 *  Null if a guesser ever logged in, is on your own network, or something else serious was found. */
function onlyGuessing(open, events, unread) {
  const guesses = open.filter(f => GUESSING.has(f.rule.id)), others = open.filter(f => !GUESSING.has(f.rule.id) && f.rule.id !== 'blocked-by-fail2ban').length;
  if (!guesses.length || open.some(f => f.severity >= 3 && !GUESSING.has(f.rule.id))) return null;
  const from = new Set(guesses.flatMap(f => f.evidence.map(e => e.src))), wins = events.filter(e => e.type === 'Successful login' && (e.src || e.user));
  if ([...from].some(src => !src || isPrivate(src)) || wins.some(e => from.has(e.src))) return null;
  const tries = events.filter(e => e.category === 'auth' && e.outcome === 'failure' && from.has(e.src)).length;
  const who = [...new Set(wins.map(e => [e.user, e.src].filter(Boolean).join(' from ')))];
  const page = events.find(e => e.parser === 'weberror' && e.category === 'auth' && from.has(e.src));
  return { level: 'medium', title: guesses.some(f => sshOtherMethods(f.evidence)) ? 'Repeated sign-in failures, but no sign of access' : 'Password guessing, but no sign it worked',
    text: `${n(from.size, 'address', 'addresses')} failed to log in ${n(tries, 'time')}, and these logs don't show ${from.size === 1 ? 'it' : 'any of them'} getting in. Anything open to the internet gets this.${others ? ` Signal also flagged ${n(others, 'other thing')}.` : ''}${unread}`,
    next: [page && `Search the website's access log for ${page.src}. Its error log doesn't record logins that worked.`, findingSafeguard(guesses[0]), 'Let only addresses you know reach the login, if you can.',
      ...(who.length ? [`Make sure you know who did log in: ${who.slice(0, 3).join(', ')}${who.length > 3 ? ` and ${who.length - 3} more` : ''}.`] : [])].filter(Boolean), focus: guesses[0].id };
}

/** Only fail2ban had something to say. Null if an address it noticed also logged in, or is on your own network. */
function onlyBlocked(open, events, unread) {
  if (!open.length || open.some(f => f.rule.id !== 'blocked-by-fail2ban')) return null;
  const from = new Set(open.map(f => f.key)), missed = open.filter(f => f.severity > 1).map(f => f.key), blocked = from.size - missed.length;
  if ([...from].some(isPrivate) || events.some(e => e.type === 'Successful login' && from.has(e.src))) return null;
  const logins = events.some(e => e.type === 'Successful login');
  return { level: missed.length ? 'medium' : 'low', title: missed.length ? 'Someone keeps trying, and isn\'t being blocked' : 'Strangers tried to get in and were blocked',
    text: `${blocked ? `fail2ban blocked ${n(blocked, 'address', 'addresses')} after failed tries. ` : ''}${missed.length ? `It never blocked ${missed.slice(0, 2).join(' or ')}${missed.length > 2 ? ` or ${missed.length - 2} more` : ''}, which kept failing. ` : ''}Anything open to the internet gets this.${unread}`,
    next: [...(missed.length ? [`Block ${missed[0]} if you don't recognize it.`, 'Make fail2ban stricter: lower maxretry or raise findtime.'] : []), ...(logins ? [] : ['Add your login log too, such as auth.log. fail2ban doesn\'t record logins that worked.'])], focus: open[0].id };
}

/**
 * The answer a beginner is looking for: did something happen, how sure is that, what now?
 * Findings marked harmless are left out, so the answer follows the person's own decisions.
 * `story` is the attack the answer is about, when there is one.
 */
export const flowGapCount = events => events.filter(e => e.parser === 'aws' && e.fields?.flowStatus === 'SKIPDATA').length;
export const flowGapText = count => count ? ` AWS reports missing network traffic in ${n(count, 'flow log record')}. These logs are incomplete.` : '';

export function shortAnswer({ findings, storylines, events, lines, unparsed, verdicts = {}, listed = 0 }) {
  const open = findings.filter(f => verdicts[f.id] !== 'benign'), ids = new Set(open.map(f => f.id));
  const story = storylines.map(s => ({ ...s, findings: s.findings.filter(f => ids.has(f.id)) })).find(s => attackSteps(s).length > 1 && s.findings.some(f => f.severity >= 3));
  const inside = story?.findings.filter(f => (INSIDE.has(f.rule.id) || (OPENED.has(f.rule.id) && attacked(story))) && f.severity >= 3) ?? [];
  let unread = unparsed.length ? ` Signal couldn't read ${n(unparsed.length, 'line')}, so check ${unparsed.length === 1 ? 'it' : 'those'} yourself.` : '';
  const gaps = flowGapCount(events); unread += flowGapText(gaps);
  const hits = findings.filter(f => f.rule.id === 'on-list').length;
  if (listed) unread = ` ${listed === 1 ? `The entry on your list ${hits ? 'is' : 'isn\'t'}` : `${hits ? hits.toLocaleString('en-US') : 'None'} of the ${listed.toLocaleString('en-US')} entries on your list ${hits === 1 ? 'is' : 'are'}`} in the lines Signal read.${unread}`;
  if (open.some(f => ['db-program', 'db-deleted', 'db-read'].includes(f.rule.id))) unread += ' Database statements show requests, not confirmed results.';
  const wpReview = open.filter(f => ['wp-login-review', 'site-changed'].includes(f.rule.id));
  if (wpReview.length) unread += ' WordPress access logs do not confirm logins or code changes.';
  const promptReview = open.filter(f => f.rule.id === 'mfa-prompts'), promptLogins = open.filter(f=>f.rule.id==='mfa-worn-down');
  const sshReview = open.filter(f => f.rule.id === 'ssh-login-review');
  const sshContext = ' An SSH review login does not prove successful password guessing.';
  if (sshReview.length && open.some(f => f.rule.id !== 'ssh-login-review')) unread += sshContext;
  const savedConfig = open.filter(f => ['palo-account-saved', 'palo-logging-saved'].includes(f.rule.id));
  if (savedConfig.length) unread += ' Saved firewall edits are not proof of active settings.';
  const ordered = story && storyClock(story);
  if (story && !ordered) unread += ' Times cannot be put in one order.';
  const urgent = open.filter(f => f.severity >= 3);
  if (!events.length) return { level: 'unread', title: 'Signal couldn\'t read these logs', text: `None of the ${n(lines.length, 'line')} matched a format Signal knows. That doesn't mean they're safe.`, next: [whyUnread(unparsed.map(l => l.raw)) || 'Compare your lines with the logs Signal can read.'], focus: null };
  // Deleted backups can't wait for the rest of the story, so say so even when nothing shows how someone got in.
  const backups = open.find(f => f.rule.id === 'recovery-off'), where = backups?.evidence.find(e => e.host)?.host;
  if (backups && (!story?.findings.includes(backups) || (isPrivate(story.src) && !story.also?.length))) return { level: 'high', title: 'This could be ransomware getting ready', text: `Backups or recovery were switched off${where ? ` on ${where}` : ''}. Ransomware does that just before it locks files. Backup software sometimes does it too.${unread}`,
    next: [`If nobody can explain it right now, disconnect ${where || 'the computer'} from the network, but leave it on.`, 'Check that you have a backup kept somewhere else.'], focus: backups.id };
  const sick = open.find(f => f.rule.id === 'malware-found' && f.severity >= 3);
  if (sick && !inside.length) { const { host, threat } = malware(sick.evidence).find(m => m.left); return { level: 'high', title: 'Malware may still be on this computer', text: `Microsoft Defender found ${threat}${host ? ` on ${host}` : ''}, and no line says it was removed.${unread}`,
    next: [`Disconnect ${host || 'the computer'} from the network.`, 'Run a full scan with Microsoft Defender.', 'Change passwords used on it, from another computer.'], focus: sick.id }; }
  const leak = open.find(f => f.rule.id === 'dns-tunnel');
  if (leak && !inside.length) return { level: 'high', title: 'A computer may be sending data out', text: `${leak.key} looked up many long names under ${lookupDomains(leak).join(' and ')}. Data can be hidden in names like these.${unread}`,
    next: [`Disconnect ${leak.key} from the network, but leave it on.`, `Block ${lookupDomains(leak).join(' and ')} on your DNS server.`, 'Open the proof to see what the names say.'], focus: leak.id };
  const caught = open.find(f => f.rule.id === 'ids-infected');
  if (caught && !inside.length) return { level: 'high', title: 'A computer may be infected', text: `${caught.key} was in touch with ${homes(caught).join(' and ')}, and your network monitor knows that traffic as malware: ${alertNames(caught)[0]}.${unread}`,
    next: [`Disconnect ${caught.key} from the network, but leave it on.`, `Block ${homes(caught).join(' and ')} at your firewall.`, 'Find out how it got in before you clean it.'], focus: caught.id };
  const blast = open.find(f => f.rule.id === 'mail-blast');
  if (blast && !inside.length) return { level: 'medium', title: 'A mailbox may be sending spam', text: `${blast.title} within an hour. It could be a newsletter.${unread}`,
    next: [`Ask the owner of ${blast.key}, by phone, if they sent it.`, 'If they didn\'t, reset the password now.'], focus: blast.id };
  const known = open.filter(f => f.rule.id === 'on-list' && f.severity >= 3);
  if (known.length && !inside.length) return { level: 'high', title: 'Something on your list is in these logs', text: `Look at ${known.slice(0, 2).map(f => f.key).join(' and ')} first.${unread}`,
    next: ['Open the proof to see which computer or account is involved.', `Check why ${known[0].key} is on the list. It may be old.`, 'If you can\'t explain it, disconnect that computer from the network, but leave it on.'], focus: known[0].id };
  const files = open.find(f => f.rule.id === 'storage-public');
  if (files && !inside.length) {
    const details=storageDetails(files), reads=storageReads(details), from=new Set(reads.map(e=>e.src).filter(isAddress)), what=details.length?storageLabel(details[0])+(details.length>1?` and ${details.length-1} more`:''):'cloud files';
    const block=details.length&&details.every(o=>o.block&&!o.blockChanged), signed=details.length&&details.every(o=>!o.anonymous&&o.authenticated);
    const text=`${files.key} recorded ${signed?'a broad signed-in access grant':'a broad access grant'} on ${what}. ${reads.length?`${n(reads.length,'successful anonymous object read record')}${from.size?` from ${n(from.size,'address','addresses')}`:''} followed matching grants.`:'No matching successful anonymous object reads were recorded; these logs may omit reads.'} ${block?'Full public-access block settings were later recorded. ':''}Current access is not established.`;
    return {level:reads.length?'high':'medium',title:block?'Public-access block recorded':signed?'Broad signed-in access grant recorded':'Broad cloud access grant recorded',text:text+unread,
      next:[`Verify current permissions and the correct account or project for ${what} before changing access.`,`Ask ${files.key} whether the sharing was intended.`,reads.length?'Review the recorded object reads and affected files.':'Check what the resource contains.'],focus:files.id};
  }
  if (inside.length && story.findings.every(f => f.evidence.every(e => e.category === 'web'))) return { story, level: 'high', title: 'Suspicious website requests', text: 'The requests look like exploit or command attempts. Access logs do not confirm that the commands ran or anyone got in.' + unread, next: ['Preserve the access logs and check application and server audit logs.', 'Verify the requested files with the site owner.'], focus: inside[0].id };
  // Guessing from inside the network is often a program with an old saved password, so say so before "break-in".
  if (inside.length && isPrivate(story.src) && !story.also?.length) return { story, level: 'medium', title: 'This could be a break-in, or a simple mistake', text: `The activity came from ${story.src}, a computer inside your own network. A program with an old password saved can look just like this.${unread}`,
    next: [`Find out what ${story.src} is and who looks after it.`, 'Ask if a password was changed recently.', 'If nobody can explain it, treat it as a real break-in.'], focus: inside.sort((a, b) => b.severity - a.severity || a.first - b.first)[0].id };
  if (inside.length) return { story, level: 'high', title: 'This looks like a break-in', text: `${story.src} ${ordered ? `left a trail of ${n(attackSteps(story).length, 'suspicious step')}, and some of them happened after getting in.` : `was linked to ${n(attackSteps(story).length, 'suspicious finding')}.`}${unread}`,
    next: responsePlan(story).filter(p => p.phase === 'contain').map(p => p.text).slice(0, 3), focus: inside.sort((a, b) => b.severity - a.severity || a.first - b.first)[0].id };
  if (story?.findings.some(f => ['db-program', 'db-deleted', 'db-read'].includes(f.rule.id))) return { story, level: 'medium', title: 'Suspicious database activity',
    text: `Signal linked suspicious database requests and other findings to ${story.src}.${unread}`,
    next: ['Check the recorded logins and whether the requested actions succeeded.', 'Preserve the evidence and review the findings.'], focus: story.findings.sort((a, b) => b.severity - a.severity)[0].id };
  if (sshReview.length && open.every(f => GUESSING.has(f.rule.id) || ['ssh-login-review', 'off-hours', 'new-source', 'baseline-login'].includes(f.rule.id))) return {
    level: 'medium', title: 'SSH login worth checking', text: sshReview[0].summary + (sshReview.length > 1 ? ` Signal found ${n(sshReview.length - 1, 'other similar sequence')}.` : '') + unread.replace(sshContext, ''),
    next: ['Ask the account owner if they recognize the recorded login.', 'Review the recorded sign-in methods before changing credentials.'], focus: sshReview[0].id };
  if (promptLogins.length && open.every(f=>['mfa-prompts','mfa-worn-down','off-hours','new-source','baseline-login'].includes(f.rule.id))) return {
    level:'medium',title:'Sign-in after refused prompts',text:promptLogins[0].summary+unread,
    next:['Ask the account owner whether they recognize the recorded sign-in.', 'If it was not theirs, have the provider administrator secure the account.'],focus:promptLogins[0].id };
  if (promptReview.length && open.every(f => ['mfa-prompts','off-hours','new-source','baseline-login'].includes(f.rule.id))) return {
    level:'medium',title:'Sign-in prompts worth checking',text:promptReview[0].summary+unread,
    next:['Ask the account owner whether they recognize the prompts.', 'Compare the provider sign-in records before changing credentials.'],focus:promptReview[0].id };
  if (story) return { story, level: 'medium', title: 'Someone tried to get in', text: `${story.src} did ${n(attackSteps(story).length, 'suspicious thing')}, but Signal found no sign that it worked.${unread}`,
    next: [`Block ${story.src} if you don't recognize it.`, 'Open each finding below and decide if it\'s a real problem.'], focus: story.findings.sort((a, b) => b.severity - a.severity)[0].id };
  if (wpReview.length && wpReview.length === open.length) return { level: 'medium', title: 'WordPress requests worth checking', text: 'Repeated login form requests were recorded.' + unread, next: ['Compare them with WordPress authentication and change audit logs.', 'Ask the site owner about the activity.'], focus: wpReview.find(f => f.rule.id === 'site-changed')?.id || wpReview[0].id };
  if (savedConfig.length && savedConfig.length === open.length) return { level: 'low', title: 'Firewall edits worth checking', text: `Signal found ${n(new Set(savedConfig.flatMap(f => f.evidence.map(e => e.n))).size, 'saved configuration change')}.${unread}`,
    next: ['Compare candidate and running settings.', 'Check the commit history before making changes.'], focus: savedConfig[0].id };
  const guessing = onlyGuessing(open, events, unread) ?? onlyBlocked(open, events, unread);
  if (guessing) return guessing;
  if (open.length) return { level: urgent.length ? 'medium' : 'low', title: urgent.length ? 'Something here needs a closer look' : 'Probably fine, but worth a quick look',
    text: `Signal flagged ${n(open.length, 'thing')}${open.length === 1 ? '. It' : ', but they don\'t add up to one clear attack. They'} could have a normal explanation.${unread}`,
    next: ['Open each finding and compare it with what you know about these computers.', 'Mark it harmless if you can explain it.'], focus: open[0].id };
  if (findings.length) return { level: 'clear', title: 'You explained everything Signal flagged', text: `You marked ${findings.length === 1 ? 'the finding' : `all ${findings.length} findings`} harmless.${unread}`, next: ['Export the case so you have a record of why.'], focus: null };
  if (gaps) return { level: 'medium', title: 'Some network traffic is missing', text: `No checks matched the lines Signal read.${unread}`, next: ['Check the affected flow logs and compare with other records for the same time.'], focus: null };
  return { level: 'clear', title: 'Nothing suspicious found', text: `Signal read ${n(events.length, 'line')} and none of its checks matched. That's a good sign, but it isn't proof that nothing happened.${unread}`, next: [...(events.every(e => e.parser === 'weberror') ? ['Add the website\'s access log too, usually access.log in the same folder. An error log leaves out most visits.'] : []), 'Make sure the logs cover the time you care about.'], focus: null };
}

/** One-click filters for the log table. Only the ones that match something are shown. */
export const QUICK_FILTERS = [
  ['Failed logins', 'type:"Failed login"'], ['Successful logins', 'type:"Successful login"'], ['Admin commands', 'cat:priv'], ['Account changes', 'cat:account'],
  ['Website requests', 'cat:web'], ['Email sent', 'type:"Email sent"'], ['Blocked by firewall', 'type:"Firewall deny"'], ['Missing AWS traffic', 'flowstatus:=SKIPDATA'], ['Cloud activity', 'cat:cloud'], ['Programs started', 'type:"Process created"'], ['Files opened', 'cat:data']
];

export const GLOSSARY = [
  ['Log', 'A list a computer keeps of what happened on it, usually one event per line.'],
  ['IP address', 'The number that identifies a computer on a network, like 203.0.113.42. Signal calls this the source.'],
  ['Finding', 'Something Signal thinks you should look at, along with the log lines that caused it.'],
  ['Storyline', 'Several findings that seem to be the same attacker, put in order.'],
  ['Harmless', 'It really happened, but there\'s a normal reason for it. Analysts call this benign or a false positive.'],
  ['Brute force', 'Guessing passwords over and over until one works.'],
  ['Password spray', 'Trying a few common passwords on lots of accounts, so no single account gets locked.'],
  ['DNS', 'The phone book of the internet. It turns a name like example.com into an IP address.'],
  ['Network monitor', 'A program that watches network traffic and warns about known attacks. Also called an IDS. Suricata and Snort are two.'],
  ['Port', 'A numbered door on a computer. Different services use different ones, like 443 for secure websites.'],
  ['Firewall', 'A guard that decides which network connections are allowed.'],
  ['SSH', 'A way to log in to a computer remotely by typing commands. Very common on Linux servers.'],
  ['sudo / root', 'Root is the Linux account that can do anything. Sudo runs one command with that power.'],
  ['MFA', 'A second check when you sign in, like approving it on your phone.'],
  ['MFA fatigue', 'Sending sign-in prompts over and over until the owner approves one.'],
  ['Ransomware', 'A program that locks your files and asks for money to unlock them.'],
  ['Domain controller', 'The Windows server that checks everyone\'s password on a company network.'],
  ['Windows service', 'A program Windows runs in the background and starts by itself.'],
  ['MITRE ATT&CK', 'A public list of the methods attackers use. Codes like T1110 link to the page for that method.'],
  ['Baseline', 'Logs from a normal day, used to spot what\'s different.'],
  ['SIEM', 'The big systems companies use to collect and search logs from everything they run.']
];
