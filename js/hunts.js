// Guided threat hunts: questions an analyst asks of the data when no rule has fired.
// Each hunt states a hypothesis, how it is tested, and what an innocent answer looks like.
// run(events) returns { rows: [{ label, detail, n, q }], note? }, where q is a Signal query that shows the events behind a row.
import { goesOut } from './rules.js';

const q = v => /[\s"]/.test(String(v)) ? `"${String(v).replace(/"/g, '')}"` : String(v);
const count = (evs, key) => { const m = new Map(); for (const e of evs) { const k = key(e); if (k != null && k !== '') m.set(k, (m.get(k) || 0) + 1); } return m; };
const distinct = (evs, key, val) => { const m = new Map(); for (const e of evs) { const k = key(e), v = val(e); if (k == null || v == null || v === '') continue; (m.get(k) ?? m.set(k, new Set()).get(k)).add(v); } return m; };
const ts = e => e.time?.time;

export const HUNTS = [
  {
    id: 'rare-agents', title: 'Rare user agents', tactic: 'Reconnaissance',
    hypothesis: 'Tools and scripts announce themselves in the User-Agent. Agents seen only a few times stand out against browsers.',
    method: 'Stack web requests by user agent and list the least common.',
    innocent: 'Monitoring checks, new browser versions, API clients your team runs.',
    run(evs) {
      const web = evs.filter(e => e.fields?.agent);
      const c = count(web, e => e.fields.agent);
      if (c.size < 2) return { rows: [], note: 'Needs web or CloudTrail events with user agents.' };
      const srcs = distinct(web, e => e.fields.agent, e => e.src);
      return { rows: [...c].sort((a, b) => a[1] - b[1]).slice(0, 8).map(([agent, n]) => ({ label: agent, detail: `${n} request(s) from ${[...srcs.get(agent) || []].join(', ')}`, n, q: `agent:${q(agent)}` })) };
    }
  },
  {
    id: 'many-sources', title: 'Accounts used from many places', tactic: 'Initial Access',
    hypothesis: 'A stolen password gets used from somewhere new. Accounts that succeed from several sources deserve a look.',
    method: 'Count distinct sources per account across successful logins.',
    innocent: 'Laptops moving between home, office and VPN; shared service accounts.',
    run(evs) {
      const d = distinct(evs.filter(e => e.type === 'Successful login'), e => e.user, e => e.src);
      return { rows: [...d].filter(([, s]) => s.size > 1).sort((a, b) => b[1].size - a[1].size).slice(0, 10)
        .map(([user, s]) => ({ label: user, detail: `${s.size} sources: ${[...s].join(', ')}`, n: s.size, q: `user:=${q(user)} type:"successful login"` })) };
    }
  },
  {
    id: 'wide-sources', title: 'Sources that touch many accounts', tactic: 'Credential Access',
    hypothesis: 'One machine authenticating as many different users is either a jump host or someone working through a list.',
    method: 'Count distinct accounts per source across all login attempts.',
    innocent: 'Bastion hosts, VPN concentrators, identity proxies.',
    run(evs) {
      const d = distinct(evs.filter(e => e.category === 'auth'), e => e.src, e => e.user);
      return { rows: [...d].filter(([, s]) => s.size > 2).sort((a, b) => b[1].size - a[1].size).slice(0, 10)
        .map(([src, s]) => ({ label: src, detail: `${s.size} accounts: ${[...s].slice(0, 8).join(', ')}${s.size > 8 ? '…' : ''}`, n: s.size, q: `src:=${q(src)} cat:auth` })) };
    }
  },
  {
    id: 'rare-commands', title: 'Rare privileged programs', tactic: 'Execution',
    hypothesis: 'Admins repeat themselves. A program run once with root rights is worth explaining.',
    method: 'Stack sudo and process-creation commands by program and list the least common.',
    innocent: 'One-off maintenance, package installs, troubleshooting.',
    run(evs) {
      const priv = evs.filter(e => e.fields?.command);
      const prog = e => e.fields.command.trim().split(/\s+/)[0];
      const c = count(priv, prog), who = distinct(priv, prog, e => e.user);
      return { rows: [...c].sort((a, b) => a[1] - b[1]).slice(0, 10).map(([p, n]) => ({ label: p, detail: `${n} run(s) by ${[...who.get(p) || []].join(', ')}`, n, q: `cmd:${q(p)}` })) };
    }
  },
  {
    id: 'downloads', title: 'Commands that fetch from the internet', tactic: 'Command and Control',
    hypothesis: 'Attackers bring tools with them. Downloads launched from a shell or a web request are a common second stage.',
    method: 'Search commands, URLs and raw lines for curl, wget, PowerShell download cradles, certutil and similar.',
    innocent: 'Install scripts, package managers, health checks.',
    run(evs) {
      const re = /\b(curl|wget|Invoke-WebRequest|iwr|DownloadString|DownloadFile|certutil\s+-urlcache|bitsadmin|Start-BitsTransfer)\b/i;
      const text = e => e.fields?.command || safe(e.fields?.path);
      const tool = e => text(e).match(re)?.[1]?.toLowerCase().replace(/\s+/g, ' ');
      const hits = evs.filter(e => tool(e));
      const by = count(hits, tool);
      return { rows: [...by].map(([t, n]) => ({ label: t, detail: `${n} event(s): ${hits.filter(e => tool(e) === t).slice(0, 4).map(e => `L${e.n}`).join(', ')}`, n, q: t.split(' ')[0] })) };
    }
  },
  {
    id: 'beacons', title: 'Regular outbound connections (beaconing)', tactic: 'Command and Control',
    hypothesis: 'Malware checks in on a timer. Connections from one host to one destination at near-constant intervals look like a heartbeat.',
    method: 'For each source → destination:port with 4 or more allowed connections, measure how regular the gaps are (coefficient of variation; lower is more regular).',
    innocent: 'NTP, update checks, monitoring agents, keep-alives.',
    run(evs) {
      const g = new Map();
      for (const e of evs) if (goesOut(e) && e.fields?.dst && ts(e) != null) { const k = `${e.src} → ${e.fields.dst}:${e.fields.dport}`; (g.get(k) ?? g.set(k, []).get(k)).push(e); }
      const rows = [];
      for (const [k, list] of g) {
        if (list.length < 4) continue;
        const t = list.map(ts).sort((a, b) => a - b), gaps = t.slice(1).map((x, i) => x - t[i]).filter(x => x > 0);
        if (gaps.length < 3) continue;
        const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length, sd = Math.sqrt(gaps.reduce((a, b) => a + (b - mean) ** 2, 0) / gaps.length), cv = sd / mean;
        rows.push({ label: k, detail: `${list.length} connections, every ~${fmtGap(mean)}, regularity ${(1 - Math.min(cv, 1)).toFixed(2)} (1 = perfect timer)`, n: list.length, cv, q: `src:=${q(list[0].src)} dst:=${q(list[0].fields.dst)} port:=${list[0].fields.dport}` });
      }
      return { rows: rows.sort((a, b) => a.cv - b.cv).slice(0, 10), note: rows.length ? null : 'Needs firewall allow events with at least four connections per destination.' };
    }
  },
  {
    id: 'rare-api', title: 'Cloud calls a principal rarely makes', tactic: 'Discovery',
    hypothesis: 'A stolen key gets used for things its owner never does: listing users, reading secrets, changing policies.',
    method: 'For each principal, list cloud calls made only once.',
    innocent: 'New automation, a one-time setup task.',
    run(evs) {
      const cloud = evs.filter(e => e.fields?.service && e.fields?.action);
      if (!cloud.length) return { rows: [], note: 'Needs cloud records, such as AWS, Google Cloud or Microsoft 365.' };
      const c = count(cloud, e => `${e.user}|${e.fields.service}:${e.fields.action}`);
      return { rows: [...c].filter(([, n]) => n === 1).slice(0, 15).map(([k]) => { const [user, call] = k.split('|'); return { label: `${user} · ${call}`, detail: 'made once', n: 1, q: `user:=${q(user)} action:=${q(call.split(':')[1])}` }; }) };
    }
  },
  {
    id: 'quiet-hosts', title: 'Hosts that went quiet', tactic: 'Defense Evasion',
    hypothesis: 'When logging is cut, a host that was talking stops. The last line before a silence can matter more than any alert.',
    method: 'For each host, compare its last event with the end of the whole log.',
    innocent: 'A host that was shut down, rotated logs, or simply finished its job.',
    run(evs) {
      const timed = evs.filter(e => e.host && ts(e) != null && e.time.clock === 'abs');
      if (!timed.length) return { rows: [], note: 'Needs events with a host and a full timestamp.' };
      const end = Math.max(...timed.map(ts)), start = Math.min(...timed.map(ts)), span = end - start;
      const last = new Map(), n = count(timed, e => e.host);
      for (const e of timed) if (!last.has(e.host) || ts(e) > ts(last.get(e.host))) last.set(e.host, e);
      return { rows: [...last].filter(([, e]) => span && end - ts(e) > span * .2).sort((a, b) => ts(a[1]) - ts(b[1]))
        .map(([h, e]) => ({ label: h, detail: `last event ${fmtGap(end - ts(e))} before the end of the log (L${e.n}: ${e.type}), ${n.get(h)} event(s) total`, n: n.get(h), q: `host:=${q(h)}` })) };
    }
  }
];

function safe(s) { try { return decodeURIComponent(s || ''); } catch { return s || ''; } }
function fmtGap(ms) { const s = ms / 1000; return s < 90 ? `${Math.round(s)} s` : s < 5400 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`; }

export function runHunt(id, events) { const h = HUNTS.find(x => x.id === id); return h ? h.run(events) : { rows: [] }; }

/** Keep empty hunts visible when the filter cannot distinguish any leads. */
export function huntLeadMode(results, requested = false) {
  const count = results.filter(({ r }) => r.rows.length > 0).length;
  const canFilter = count > 0 && count < results.length;
  return { count, canFilter, onlyLeads: canFilter && requested };
}
