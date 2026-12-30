// Guided threat hunts: questions an analyst asks of the data when no rule has fired.
// Each hunt states a hypothesis, how it is tested, and what an innocent answer looks like.
// run(events) returns { rows: [{ key, label, detail, n, evidence }], note? }, where evidence is the exact set of records counted by a row.
import { goesOut } from './rules.js';
import { clockGroup } from './query.js';

const groups = (events, key) => {
  const out = new Map();
  for (const e of events) {
    const k = key(e);
    if (k != null && k !== '') (out.get(k) ?? out.set(k, []).get(k)).push(e);
  }
  return out;
};
const distinct = (events, value) => [...new Set(events.map(value).filter(v => v != null && v !== ''))];
const ts = e => e.time?.time;
const BEACON_CLOCKS = { abs: 'UTC', 'dated-local': 'Local · no zone', yearless: 'Local · no year or zone' };

function beaconKey(e) {
  const clock = clockGroup(e.time), port = e.fields?.dport;
  if (!clock || !e.src || !e.fields?.dst || port == null || port === '' || !goesOut(e)) return null;
  // The generic iptables parser may not set inbound. Exclude records whose
  // interface fields explicitly show arrival at this host, not departure.
  if (e.parser === 'firewall' && /(?:^|\s)IN=\S+(?=\s|$)/.test(e.raw) && /(?:^|\s)OUT=(?=\s|$)/.test(e.raw)) return null;
  return JSON.stringify([clock, e.src, e.fields.dst, String(port)]);
}

// All hunt links preserve the precise source lines behind the original lead.
// A recheck can remove stale evidence, but never silently widen the selection.
function proof(e) {
  const f = e.fields || {};
  return JSON.stringify([e.type, e.category, e.outcome, e.src, e.user, e.host, e.parser, clockGroup(e.time), ts(e),
    f.agent, f.command, f.path, f.service, f.action, f.dst, f.dport, f.inbound]);
}

export function huntEvidenceSelection(hunt, row) {
  return { kind: 'hunt-selection', hunt, title: row.label + (row.clockLabel ? ` · ${row.clockLabel}` : ''),
    key: row.key, clock: row.clock, evidence: row.evidence.map(e => ({ n: e.n, raw: e.raw, proof: proof(e) })) };
}

export function resolveHuntEvidenceSelection(selection, events) {
  const original = new Map(selection.evidence.map(e => [e.n, e]));
  const evidence = events.filter(e => {
    const prior = original.get(e.n);
    return prior && prior.raw === e.raw && prior.proof === proof(e);
  });
  // An empty selection remains empty, not an unfiltered investigation.
  return { title: selection.title, evidence };
}

export const HUNTS = [
  {
    id: 'rare-agents', title: 'Rare user agents', tactic: 'Reconnaissance',
    hypothesis: 'Tools and scripts announce themselves in the User-Agent. Agents seen only a few times stand out against browsers.',
    method: 'Group requests by user agent, rarest first.',
    innocent: 'Monitoring checks, new browser versions, API clients your team runs.',
    run(evs) {
      const c = groups(evs, e => e.fields?.agent);
      if (c.size < 2) return { rows: [], note: 'Needs web or CloudTrail events with user agents.' };
      return { rows: [...c].sort((a, b) => a[1].length - b[1].length).map(([agent, evidence]) => ({
        key: agent, label: agent, detail: `${evidence.length} request(s) from ${distinct(evidence, e => e.src).join(', ') || 'unknown sources'}`, n: evidence.length, evidence
      })) };
    }
  },
  {
    id: 'many-sources', title: 'Accounts used from many places', tactic: 'Initial Access',
    hypothesis: 'A stolen password gets used from somewhere new. Accounts that succeed from several sources deserve a look.',
    method: 'Count distinct sources per account across successful logins.',
    innocent: 'Laptops moving between home, office and VPN; shared service accounts.',
    run(evs) {
      const d = groups(evs.filter(e => e.type === 'Successful login' && e.user && e.src), e => e.user);
      return { rows: [...d].map(([user, evidence]) => ({ user, evidence, sources: distinct(evidence, e => e.src) }))
        .filter(x => x.sources.length > 1).sort((a, b) => b.sources.length - a.sources.length)
        .map(({user, evidence, sources}) => ({ key: user, label: user, detail: `${sources.length} sources: ${sources.join(', ')}`, n: sources.length, evidence })) };
    }
  },
  {
    id: 'wide-sources', title: 'Sources that touch many accounts', tactic: 'Credential Access',
    hypothesis: 'One machine authenticating as many different users is either a jump host or someone working through a list.',
    method: 'Count distinct accounts per source across all login attempts.',
    innocent: 'Bastion hosts, VPN concentrators, identity proxies.',
    run(evs) {
      const d = groups(evs.filter(e => e.category === 'auth' && e.src && e.user), e => e.src);
      return { rows: [...d].map(([src, evidence]) => ({ src, evidence, accounts: distinct(evidence, e => e.user) }))
        .filter(x => x.accounts.length > 2).sort((a, b) => b.accounts.length - a.accounts.length)
        .map(({src, evidence, accounts}) => ({ key: src, label: src, detail: `${accounts.length} accounts: ${accounts.slice(0, 8).join(', ')}${accounts.length > 8 ? '…' : ''}`, n: accounts.length, evidence })) };
    }
  },
  {
    id: 'rare-commands', title: 'Rare privileged programs', tactic: 'Execution',
    hypothesis: 'Admins repeat themselves. A program run once with root rights is worth explaining.',
    method: 'Group sudo and process-creation commands by program, rarest first.',
    innocent: 'One-off maintenance, package installs, troubleshooting.',
    run(evs) {
      const prog = e => e.fields?.command?.trim().split(/\s+/)[0];
      const c = groups(evs, prog);
      return { rows: [...c].sort((a, b) => a[1].length - b[1].length).map(([p, evidence]) => ({
        key: p, label: p, detail: `${evidence.length} run(s) by ${distinct(evidence, e => e.user).join(', ') || 'unknown accounts'}`, n: evidence.length, evidence
      })) };
    }
  },
  {
    id: 'downloads', title: 'Commands that fetch from the internet', tactic: 'Command and Control',
    hypothesis: 'Attackers bring tools with them. Downloads launched from a shell or a web request are a common second stage.',
    method: 'Search recorded commands and URL paths for curl, wget, PowerShell downloads, certutil and similar.',
    innocent: 'Install scripts, package managers, health checks.',
    run(evs) {
      const re = /\b(curl|wget|Invoke-WebRequest|iwr|DownloadString|DownloadFile|certutil\s+-urlcache|bitsadmin|Start-BitsTransfer)\b/i;
      const text = e => e.fields?.command || safe(e.fields?.path);
      const tool = e => text(e).match(re)?.[1]?.toLowerCase().replace(/\s+/g, ' ');
      const by = groups(evs, tool);
      return { rows: [...by].map(([t, evidence]) => ({ key: t, label: t, detail: `${evidence.length} event(s): ${evidence.slice(0, 4).map(e => `L${e.n}`).join(', ')}`, n: evidence.length, evidence })) };
    }
  },
  {
    id: 'beacons', title: 'Regular outbound connections (beaconing)', tactic: 'Command and Control',
    hypothesis: 'Malware checks in on a timer. Connections from one host to one destination at near-constant intervals look like a heartbeat.',
    method: 'For each source → destination:port with 4 or more allowed connections, measure how regular the gaps are on one recorded clock (coefficient of variation; lower is more regular).',
    innocent: 'NTP, update checks, monitoring agents, keep-alives.',
    run(evs) {
      const g = new Map();
      for (const e of evs) {
        const key = beaconKey(e);
        if (key) (g.get(key) ?? g.set(key, []).get(key)).push(e);
      }
      const rows = [];
      for (const [k, list] of g) {
        if (list.length < 4) continue;
        const t = list.map(ts).sort((a, b) => a - b), gaps = t.slice(1).map((x, i) => x - t[i]).filter(x => x > 0);
        if (gaps.length < 3) continue;
        const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length, sd = Math.sqrt(gaps.reduce((a, b) => a + (b - mean) ** 2, 0) / gaps.length), cv = sd / mean;
        const [clock, src, dst, port] = JSON.parse(k);
        rows.push({ label: `${src} → ${dst}:${port}`, detail: `${list.length} connections · ${BEACON_CLOCKS[clock]}, every ~${fmtGap(mean)}, regularity ${(1 - Math.min(cv, 1)).toFixed(2)} (1 = perfect timer)`, n: list.length, cv, key: k, clock, clockLabel: BEACON_CLOCKS[clock], evidence: list });
      }
      return { rows: rows.sort((a, b) => a.cv - b.cv), note: rows.length ? null : 'Needs at least four recorded outbound connections on the same clock, source and destination port.' };
    }
  },
  {
    id: 'rare-api', title: 'Cloud calls a principal rarely makes', tactic: 'Discovery',
    hypothesis: 'A stolen key gets used for things its owner never does: listing users, reading secrets, changing policies.',
    method: 'For each principal, list cloud calls made only once.',
    innocent: 'New automation, a one-time setup task.',
    run(evs) {
      const cloud = evs.filter(e => e.user && e.fields?.service && e.fields?.action);
      if (!cloud.length) return { rows: [], note: 'Needs cloud records with a recorded account and call.' };
      const c = groups(cloud, e => JSON.stringify([e.user, e.fields.service, e.fields.action]));
      return { rows: [...c].filter(([, evidence]) => evidence.length === 1).map(([key, evidence]) => {
        const [user, service, action] = JSON.parse(key);
        return { key, label: `${user} · ${service}:${action}`, detail: 'made once', n: 1, evidence };
      }) };
    }
  },
  {
    id: 'quiet-hosts', title: 'Hosts that went quiet', tactic: 'Defense Evasion',
    hypothesis: 'When logging is cut, a host that was talking stops. The last line before a silence can matter more than any alert.',
    method: 'For each host, compare its last event with the end of the whole log.',
    innocent: 'A host that was shut down, rotated logs, or simply finished its job.',
    run(evs) {
      const timed = evs.filter(e => e.host && clockGroup(e.time) === 'abs');
      if (!timed.length) return { rows: [], note: 'Needs events with a host and a full timestamp.' };
      let start = Infinity, end = -Infinity;
      for (const e of timed) { start = Math.min(start, ts(e)); end = Math.max(end, ts(e)); }
      const span = end - start;
      const grouped = groups(timed, e => e.host);
      const last = [...grouped].map(([host, evidence]) => ({ host, evidence, e: evidence.reduce((a, b) => ts(b) > ts(a) ? b : a) }));
      return { rows: last.filter(({e}) => span && end - ts(e) > span * .2).sort((a, b) => ts(a.e) - ts(b.e))
        .map(({host, evidence, e}) => ({ key: host, label: host, detail: `last event ${fmtGap(end - ts(e))} before the end of the log (L${e.n}: ${e.type}), ${evidence.length} UTC event(s) checked`, n: evidence.length, evidence, clock: 'abs', clockLabel: BEACON_CLOCKS.abs })) };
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

// Keep the first fifteen leads visible without losing the rest of a long hunt.
export function pageHuntRows(rows, requested = 0) {
  const size = 15, count = Math.max(1, Math.ceil(rows.length / size));
  const index = Math.max(0, Math.min(count - 1, Number.isInteger(requested) ? requested : 0));
  const start = index * size, end = Math.min(rows.length, start + size);
  return { count, index, start, end, rows: rows.slice(start, end) };
}

// Search the displayed lead, not the raw log or a narrowed subset of its evidence.
export function filterHuntRows(rows, query = '') {
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (!terms.length) return rows;
  return rows.filter(row => {
    const text = [row.label, row.detail, row.clockLabel].filter(Boolean).join(' ').toLowerCase();
    return terms.every(term => text.includes(term));
  });
}
