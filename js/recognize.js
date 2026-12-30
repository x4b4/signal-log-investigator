// Names the kinds of log in a paste before it's investigated, from its first lines.
import { parseLogs } from './parse.js';
import { prepare } from './collect.js';

const LINES = 400, CHARS = 1_000_000;
const NAMES = {
  postgres: 'PostgreSQL', mysql: 'MySQL', ids: 'Suricata or Snort', web: 'Website', sysmon: 'Windows', defender: 'Windows', windows: 'Windows',
  cisco: 'Cisco', asa: 'Cisco', fortigate: 'FortiGate', paloalto: 'Palo Alto', pfsense: 'pfSense or OPNsense', mikrotik: 'MikroTik', openvpn: 'OpenVPN', fail2ban: 'fail2ban',
  mail: 'Email server', dns: 'DNS', firewall: 'Firewall', home: 'Home server', weberror: 'Website errors', mac: 'Mac', json: 'JSON', aws: 'AWS',
  auditd: 'Linux', sshd: 'Linux', sudo: 'Linux', routine: 'Linux', accounts: 'Linux', system: 'Linux'
};
const SERVICES = { iis: 'IIS', cloudfront: 'CloudFront', 'windows-firewall': 'Windows Firewall', github: 'GitHub', google: 'Google Workspace', okta: 'Okta', kubernetes: 'Kubernetes' };

function nameOf(e) {
  if (e.parser === 'w3c' || e.parser === 'json') {
    if (Object.hasOwn(SERVICES, e.fields?.service ?? '')) return SERVICES[e.fields.service];
    if (/"protoPayload"\s*:/.test(e.raw)) return 'Google Cloud';
    if (/"eventSource"\s*:\s*"[\w.-]+\.amazonaws\.com"/.test(e.raw)) return 'AWS';
    if (e.fields?.service === 'microsoft365') return /"Workload"\s*:/.test(e.raw) ? 'Microsoft 365' : 'Microsoft Entra';
    if (e.category === 'web') return 'Website';
  }
  return NAMES[e.parser];
}

/** The kinds of log found, most common first. [] when no line could be read, null when there's too little to tell. */
export function recognize(text) {
  if (!text.trim()) return null;
  let end = -1;
  for (let i = 0; i < LINES && (end = text.indexOf('\n', end + 1)) >= 0; i++);
  // One XML or JSON export spans many lines, so those get as much of the start as is quick to read.
  const whole = /^\s*[[{<]/.test(text), cut = Math.min(whole || end < 0 ? text.length : end, CHARS);
  const { events } = parseLogs(prepare(text.slice(0, cut)).text), seen = new Map();
  for (const e of events) { const name = nameOf(e); seen.set(name, (seen.get(name) || 0) + 1); }
  if (seen.has('Mac')) seen.delete('Linux'); // a Mac's logins look the same
  if (!seen.size && cut < text.length) return null;
  return [...seen].sort((a, b) => b[1] - a[1]).map(([name]) => name);
}

/** What the start page says beside the line count. */
export function recognizedWords(names) {
  if (!names) return '';
  if (!names.length) return ' · not a log Signal knows';
  return ` · ${names.slice(0, 3).join(', ')}${names.length > 3 ? ` +${names.length - 3}` : ''}`;
}
