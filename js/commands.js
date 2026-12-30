// Commands for response-plan steps and safeguards, for people to copy and run themselves. Signal never runs them.
// Names and addresses come from logs, which an attacker can write to. Anything that isn't a plain
// name or address gets no command at all, rather than an escaped one.
import { guardOf } from './rules.js';

const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;
const EMAIL = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}@[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/;
const K8S_NAME = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?!$)|$)){4}$/;
const IPV6 = /^(?=.*:)[0-9A-Fa-f:]{3,39}$/;
const LINUX = new Set(['sshd', 'sudo', 'accounts', 'auditd', 'web', 'firewall', 'system']);

/** Which systems wrote these events. Other kinds, such as a VPN or sign-in service, get no commands. */
function systemsOf(events) {
  const out = new Set();
  for (const e of events) {
    if (LINUX.has(e.parser)) out.add('Linux');
    else if (e.parser === 'mail') { out.add('Mail server'); if (e.fields.service === 'postfix') out.add('Postfix'); }
    else if (['windows', 'sysmon', 'defender'].includes(e.parser) || (e.parser === 'w3c' && e.fields.service !== 'cloudfront')) out.add('Windows');
    else if (e.parser === 'postgres') out.add('PostgreSQL');
    else if (e.parser === 'cisco') out.add('Cisco');
    else if (e.parser === 'asa') out.add('Cisco ASA');
    else if (e.parser === 'fortigate') out.add('FortiGate');
    else if (e.parser === 'paloalto') out.add('Palo Alto');
    else if (e.parser === 'pfsense' && e.fields.product) out.add('pfSense'); // OPNsense has no easyrule
    else if (e.parser === 'mikrotik') out.add('MikroTik');
    else if (e.parser === 'json' && e.fields?.service === 'kubernetes') out.add('Kubernetes');
    else if (e.parser === 'json' && e.fields?.service === 'microsoft365') out.add('Microsoft 365');
    else if (e.parser === 'json' && e.fields?.cloud) out.add(e.fields.cloud);
    else if (e.parser === 'json' && e.fields?.arn) out.add('AWS');
  }
  return out;
}

// People's Google passwords are reset by their admin. Only service accounts, used by programs, have commands.
const robot = make => user => /\.gserviceaccount\.com$/.test(user) ? make(user) : null;
// Preventive changes may affect every account or a whole service. Imported logs do not tell us the
// active settings, recovery access or approved policy; offer read-only checks rather than blind changes.
export const isSshAuth = e => e.parser === 'sshd' && e.category === 'auth';
export const isS3Opening = e => e.parser === 'json' && e.type === 'Cloud files made public' && e.fields?.service === 's3' && ['PutBucketAcl', 'PutBucketPolicy'].includes(e.fields.action);
const PREVENT_CHECKS = {
  keysonly: isSshAuth, noroot: isSshAuth,
  lsa: e => ['windows','sysmon','defender'].includes(e.parser),
  noforward: e => e.parser === 'json' && e.fields?.service === 'microsoft365',
  nopublic: isS3Opening
};
/** These act on the whole system, so they need no name from the log. */
const NO_TARGET = new Set(['audit', 'guard', 'defender', 'settings', 'acl', 'hold', 'keysonly', 'noroot', 'lsa', 'noforward', 'nopublic']);
const COMMANDS = {
  block: {
    Linux: ip => `sudo ufw prepend deny from ${ip}`,
    'Mail server': ip => `sudo ufw prepend deny from ${ip}`,
    Windows: ip => `New-NetFirewallRule -DisplayName "Block ${ip}" -Direction Inbound -RemoteAddress ${ip} -Action Block`,
    // Dropping the replies ends its connections without touching an access list, where a wrong line could lock people out.
    Cisco: ip => `configure terminal\n${ip.includes(':') ? `ipv6 route ${ip}/128` : `ip route ${ip} 255.255.255.255`} Null0\nend`,
    'Cisco ASA': ip => IPV4.test(ip) ? `shun ${ip}` : null,
    pfSense: ip => `easyrule block wan ${ip}`,
    MikroTik: ip => IPV4.test(ip) ? `/ip firewall raw add chain=prerouting src-address=${ip} action=drop` : null
  },
  blockout: { Windows: ip => `New-NetFirewallRule -DisplayName "Block ${ip}" -Direction Outbound -RemoteAddress ${ip} -Action Block` },
  reset: {
    PostgreSQL: user => `sudo -u postgres psql -c '\\password ${user}'`,
    'Cisco ASA': user => `vpn-sessiondb logoff name ${user} noconfirm`,
    Linux: user => `sudo passwd ${user}\nsudo loginctl terminate-user ${user}`,
    Windows: user => `net user ${user} *`,
    'Google Cloud': robot(user => `gcloud iam service-accounts keys list --iam-account=${user}\ngcloud iam service-accounts disable ${user}`),
    'Microsoft 365': user => `Revoke-MgUserSignInSession -UserId ${user}`,
    AWS: (user, events) => {
      const keys = [...new Set(events.filter(e => e.user === user).map(e => e.fields?.keyId).filter(k => /^AKIA[A-Z0-9]{16}$/.test(k)))];
      return keys.length ? keys.map(k => `aws iam update-access-key --user-name ${user} --access-key-id ${k} --status Inactive`).join('\n') : `aws iam list-access-keys --user-name ${user}`;
    }
  },
  disable: {
    // Locking root or the built-in administrator could shut the owner out too.
    Linux: user => user === 'root' ? null : `sudo usermod --lock --expiredate 1 ${user}`,
    Windows: user => /^administrator$/i.test(user) ? null : `net user ${user} /active:no`,
    AWS: user => `aws iam delete-login-profile --user-name ${user}\naws iam list-access-keys --user-name ${user}`,
    'Google Cloud': robot(user => `gcloud iam service-accounts disable ${user}`),
    Cisco: user => `configure terminal\nno username ${user}\nend`,
    'Cisco ASA': user => `configure terminal\nno username ${user}\nend`,
    FortiGate: (user, events) => {
      const path = events.find(e => e.fields?.target === user)?.fields.path; if (!/^(?:system\.admin|user\.local)$/.test(path || '')) return null;
      // A VPN account that is still in a group can't be deleted, so it's switched off.
      return path === 'user.local' ? `config user local\nedit ${user}\nset status disable\nend` : `config system admin\ndelete ${user}\nend`;
    },
    MikroTik: (user, events) => {
      const path = events.find(e => e.fields?.target === user)?.fields.path;
      return path === 'ppp secret' ? `/ppp secret disable [find name="${user}"]\n/ppp active remove [find name="${user}"]` : path === 'user' && user !== 'admin' ? `/user disable [find name="${user}"]` : null;
    },
    Kubernetes: user => {
      const [, ns, name] = user.match(/^system:serviceaccount:([^:]+):([^:]+)$/) || [];
      return K8S_NAME.test(ns || '') && K8S_NAME.test(name || '') ? `kubectl delete serviceaccount ${name} -n ${ns}` : null;
    }
  },
  'storage-review': { AWS: name => BUCKET.test(name) ? `aws sts get-caller-identity\naws s3api get-public-access-block --bucket ${name}\naws s3api get-bucket-policy-status --bucket ${name}` : null,
    'Google Cloud': name => BUCKET.test(name) ? `gcloud storage buckets describe gs://${name}` : null },
  unshare: { AWS: name => /^snap-[0-9a-f]+$/.test(name) ? `aws ec2 modify-snapshot-attribute --snapshot-id ${name} --attribute createVolumePermission --operation-type remove --group-names all`
    : BUCKET.test(name) ? `aws s3api put-public-access-block --bucket ${name} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true` : null,
    'Google Cloud': name => BUCKET.test(name) ? `gcloud storage buckets update gs://${name} --public-access-prevention` : null },
  firewall: { AWS: group => /^sg-[0-9a-f]+$/.test(group) ? `aws ec2 describe-security-group-rules --filters Name=group-id,Values=${group}` : null, 'Google Cloud': name => K8S_NAME.test(name) ? `gcloud compute firewall-rules describe ${name}` : null },
  mailrules: { 'Microsoft 365': user => `Get-InboxRule -Mailbox ${user} | Format-List Name,Enabled,ForwardTo,RedirectTo,MoveToFolder,DeleteMessage\nSet-Mailbox ${user} -ForwardingAddress $null -ForwardingSmtpAddress $null` },
  apps: { 'Microsoft 365': user => `Get-MgUserOauth2PermissionGrant -UserId ${user} | Format-List Id,ClientId,Scope` },
  // Undone with -H.
  hold: { Postfix: () => 'sudo postsuper -h ALL' },
  cron: { Linux: user => `sudo crontab -l -u ${user}` },
  keys: { Linux: user => `sudo cat ~${user}/.ssh/authorized_keys` },
  audit: { Linux: () => 'sudo auditctl -e 1' },
  guard: { Linux: (_, events) => [...new Set(events.map(guardOf).filter(Boolean).map(g => `sudo systemctl enable --now ${g.unit}`))].join('\n') || null },
  // The exact line the log recorded, taken back. Anything but plain list words gets no command.
  acl: { 'Cisco ASA': (_, events) => {
    const lines = [...new Set(events.map(e => e.fields?.command).filter(c => /^access-list [\w.-]+ (?:extended )?permit [\w .:\/-]+$/.test(c || '')))];
    return lines.length ? `configure terminal\n${lines.map(c => `no ${c}`).join('\n')}\nend` : null;
  } },
  settings: {
    Cisco: (_, events) => {
      const servers = new Set(events.map(e => e.fields?.command?.match(/^no logging host (\S+)$/)?.[1]).filter(ip => IPV4.test(ip)));
      // Two routers may use different log servers, so their lines aren't mixed.
      const back = new Set(events.map(e => e.host)).size === 1 && servers.size ? `\nconfigure terminal\n${[...servers].map(ip => `logging host ${ip}`).join('\n')}\nend` : '';
      return `show archive config differences system:running-config nvram:startup-config${back}`;
    }
  },
  task: { Windows: name => `Unregister-ScheduledTask -TaskName ${name}` },
  service: { Windows: name => `Stop-Service -Name ${name}\nsc.exe delete ${name}` },
  keysonly: { Linux: () => "sudo sshd -T | grep -Ei '^(passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication) '" },
  noroot: { Linux: () => "sudo sshd -T | grep -Ei '^permitrootlogin '" },
  lsa: { Windows: () => 'reg query "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa" /v RunAsPPL' },
  noforward: { 'Microsoft 365': () => 'Get-HostedOutboundSpamFilterPolicy | Format-Table Name,AutoForwardingMode' },
  nopublic: { AWS: () => 'aws sts get-caller-identity\naws s3control get-public-access-block --account-id "$(aws sts get-caller-identity --query Account --output text)"' },
  defender: { Windows: () => 'Set-MpPreference -DisableRealtimeMonitoring $false\nStart-MpScan -ScanType FullScan' }
};
const LABEL = { 'Mail server': { block: 'Linux with ufw' }, Postfix: { hold: 'Postfix: pauses everyone\'s waiting email' }, 'Cisco ASA': { block: 'Cisco ASA: until it restarts', reset: 'Cisco ASA: end the VPN session' }, Cisco: { block: 'Cisco: drop replies to it', settings: 'Cisco: lines marked + are missing now' }, AWS: { nopublic: 'AWS: verify the active account first; reads S3 settings only' }, Linux: { block: 'Linux with ufw', keysonly: 'SSH: check defaults; test key access separately', noroot: 'SSH: check defaults; verify other admin access' }, Windows: { lsa: 'Windows: check LSA settings; registry alone does not prove protection', block: 'Windows PowerShell', blockout: 'Windows PowerShell', task: 'Windows PowerShell', service: 'Windows PowerShell', defender: 'Windows PowerShell' }, 'Microsoft 365': { reset: 'Microsoft Graph PowerShell', apps: 'Microsoft Graph PowerShell', mailrules: 'Exchange Online PowerShell', noforward: 'Exchange Online PowerShell: review all outbound policies' } };

/** [{ system, text }] for one step. `target` is the address or account it acts on. */
export function commandsFor(action, target, events) {
  if (Object.hasOwn(PREVENT_CHECKS, action) && (!events.length || !events.every(PREVENT_CHECKS[action]))) return [];
  return [...systemsOf(events)].flatMap(system => {
    const make = COMMANDS[action][system]; if (!make) return [];
    const safe = NO_TARGET.has(action) || (typeof target === 'string' && (action === 'block' || action === 'blockout' ? IPV4.test(target) || IPV6.test(target) : system === 'Kubernetes' || action === 'unshare' || action === 'storage-review' || action === 'firewall' || (/^(Microsoft 365|Google Cloud)$/.test(system) ? EMAIL : NAME).test(target)));
    const text = safe && make(target, events);
    return text ? [{ system: LABEL[system]?.[action] || system, text }] : [];
  }).filter((c, i, all) => all.findIndex(x => x.system === c.system && x.text === c.text) === i);
}
