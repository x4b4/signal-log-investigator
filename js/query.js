// Signal query language: space-separated terms, all must match.
//   field:value   substring match on a field (raw src user type cat outcome host parser status path port line cmd agent)
//   field:=value  exact, field:==value  case-sensitive exact   -term  negate      "quoted text"  phrase      bare words match the raw line
//   status:>=400  numeric compare on numeric fields (>, >=, <, <=)

const dnsFields = e => e.parser === 'dns' || (e.parser === 'ids' && e.type === 'Name looked up');
const alertFields = e => e.parser === 'ids' && e.type === 'Network alert';
const ratesAlerts = e => e.parser === 'fortigate' || e.parser === 'paloalto';
const fortiAlert = e => ratesAlerts(e) && e.type === 'Network alert';
const fortiTraffic = e => ratesAlerts(e) && ['Firewall allow', 'Firewall deny'].includes(e.type);
const paloScope = e => e.parser === 'paloalto' && Boolean(e.fields?.paloSerial || e.fields?.paloVsys);
const paloFlow = e => e.parser === 'paloalto' && ['Firewall allow', 'Firewall deny', 'Network alert'].includes(e.type);
const routerAccess = e => e.parser === 'mikrotik' && e.category === 'auth' && e.fields?.method === 'admin' ? e.fields?.through : undefined;
const pfTraffic = e => e.parser === 'pfsense' && ['Firewall allow', 'Firewall deny'].includes(e.type);
const alertName = e => (fortiAlert(e) || alertFields(e)) && e.fields?.alert !== 'Unnamed alert' ? e.fields?.alert : undefined;
const webResponseFields = (e, service) => e.parser === 'w3c' && e.type === 'Web request' && e.fields?.service === service;

// Input numbers describe the saved import's anonymous separators, not host identity.
export const inputNumber = row => (row.inputPart ?? 0) + 1;

export function inputCoverage(events, unread) {
  const groups = new Map();
  const add = (rows, field) => {
    for (const row of rows) {
      const number = inputNumber(row);
      if (!groups.has(number)) groups.set(number, { number, read: 0, unread: 0 });
      groups.get(number)[field]++;
    }
  };
  add(events, 'read'); add(unread, 'unread');
  return [...groups.values()].sort((a, b) => a.number - b.number);
}

export const FIELDS = {
  raw: e => e.raw, src: e => e.src, ip: e => e.src, user: e => e.user, type: e => e.type, cat: e => e.category, category: e => e.category,
  outcome: e => e.outcome, host: e => e.host, parser: e => e.parser, line: e => e.n, input: inputNumber, status: e => e.fields?.status,
  path: e => e.fields?.path, port: e => e.fields?.dport, cmd: e => e.fields?.command ?? e.fields?.paloConfigCommand, command: e => e.fields?.command ?? e.fields?.paloConfigCommand,
  agent: e => e.fields?.agent, method: e => e.fields?.method, event: e => e.fields?.eventId,
  dst: e => e.fields?.dst, action: e => e.fields?.action, service: e => e.fields?.service,
  dnsname: e => dnsFields(e) ? e.fields?.name : undefined,
  dnstype: e => dnsFields(e) ? e.fields?.kind : undefined,
  alertname: alertName,
  alertclass: e => alertFields(e) ? e.fields?.kind : undefined,
  alertpriority: e => alertFields(e) ? e.fields?.priority : undefined,
  alertseverity: e => fortiAlert(e) ? e.fields?.severity : undefined,
  firewallpolicy: e => fortiTraffic(e) ? e.fields?.policy : undefined,
  paloconfigresult: e => e.parser === 'paloalto' ? e.fields?.paloConfigResult : undefined,
  palorule: e => paloFlow(e) ? e.fields?.policy : undefined,
  paloapp: e => paloFlow(e) ? e.fields?.app : undefined,
  paloserial: e => paloScope(e) ? e.fields?.paloSerial : undefined,
  palovsys: e => paloScope(e) ? e.fields?.paloVsys : undefined,
  palofromzone: e => paloFlow(e) ? e.fields?.paloFromZone : undefined,
  palotozone: e => paloFlow(e) ? e.fields?.paloToZone : undefined,
  routeraccess: routerAccess,
  pfrule: e => pfTraffic(e) ? e.fields?.pfRule : undefined,
  pftracker: e => pfTraffic(e) ? e.fields?.pfTracker : undefined,
  pfinterface: e => pfTraffic(e) ? e.fields?.pfInterface : undefined,
  pfdirection: e => pfTraffic(e) ? e.fields?.pfDirection : undefined,
  substatus: e => webResponseFields(e, 'iis') ? e.fields?.substatus : undefined,
  winstatus: e => webResponseFields(e, 'iis') ? e.fields?.winstatus : undefined,
  edgelocation: e => webResponseFields(e, 'cloudfront') ? e.fields?.edgeLocation : undefined,
  edgeresult: e => webResponseFields(e, 'cloudfront') ? e.fields?.edgeResult : undefined,
  edgeresponse: e => webResponseFields(e, 'cloudfront') ? e.fields?.edgeResponse : undefined,
  edgedetail: e => webResponseFields(e, 'cloudfront') ? e.fields?.edgeDetail : undefined,
  mailqueue: e => e.parser === 'mail' ? e.fields?.queue : undefined,
  mailsubmission: e => e.parser === 'mail' ? e.fields?.submission : undefined,
  dbsession: e => e.parser === 'postgres' || e.parser === 'mysql' ? e.fields?.dbSession : undefined,
  flowstatus: e => e.parser === 'aws' ? e.fields?.flowStatus : undefined,
  targetstatus: e => e.parser === 'aws' && e.fields?.balancer ? e.fields?.targetStatus : undefined,
  loadbalancer: e => e.parser === 'aws' ? e.fields?.balancer : undefined,
  awsinterface: e => e.parser === 'aws' ? e.fields?.interface : undefined,
  awssourceport: e => e.parser === 'aws' ? e.fields?.awsSourcePort : undefined,
  awspacketsrc: e => e.parser === 'aws' ? e.fields?.awsPacketSrc : undefined,
  awspacketdst: e => e.parser === 'aws' ? e.fields?.awsPacketDst : undefined,
  awsdirection: e => e.parser === 'aws' ? e.fields?.awsDirection : undefined,
  clock: e => clockGroup(e.time) || "untimed"
};

/** `textOf` gives the lowercase text that words without a field search: the raw line, unless a view shows more. */
export function compile(q, textOf = e => e.raw.toLowerCase()) {
  const terms = [...String(q || '').matchAll(/(-?)(?:(\w+):(==|=|>=|<=|>|<)?)?("((?:\\.|[^"\\])*)"|\S+)/g)].map(m => {
    const op = m[3] || ':', value = m[5] === undefined ? m[4] : m[5].replace(/\\(["\\])/g, '$1');
    return { neg: !!m[1], field: m[2]?.toLowerCase(), op, value: op === '==' ? value : value.toLowerCase() };
  });
  const bad = terms.filter(t => t.field && !Object.hasOwn(FIELDS, t.field)).map(t => t.field);
  const test = e => terms.every(t => {
    let hit;
    if (!t.field || !Object.hasOwn(FIELDS, t.field)) hit = textOf(e).includes(t.field && !Object.hasOwn(FIELDS, t.field) ? `${t.field}:${t.value}` : t.value);
    else {
      const v = FIELDS[t.field](e);
      if (['>', '>=', '<', '<='].includes(t.op)) { const a = Number(v), b = Number(t.value); hit = Number.isFinite(a) && ({ '>': a > b, '>=': a >= b, '<': a < b, '<=': a <= b })[t.op]; }
      else if (t.op === '==') hit = String(v ?? '') === t.value;
      else if (t.op === '=') hit = String(v ?? '').toLowerCase() === t.value;
      else hit = String(v ?? '').toLowerCase().includes(t.value);
    }
    return t.neg ? !hit : hit;
  });
  test.terms = terms; test.unknownFields = bad;
  return test;
}

// Split text around the words a query searches for, to mark them. Pieces at odd positions are matches.
// Raw-only filters belong in the raw inspector, not in the interpreted sentence. Limit decorative marks,
// not search matching, so giant pasted queries or lines cannot exhaust the page with highlight elements.
export function splitMatches(text, terms, raw = false) {
  text = String(text);
  const words = [...new Set(terms.filter(t => (!t.field || (raw && t.field === 'raw' && [':', '=', '=='].includes(t.op))) && !t.neg && t.value.length > 1).map(t => t.value))]
    .sort((a, b) => b.length - a.length), parts = [];
  if (!words.length || words.length > 128 || words.reduce((n, w) => n + w.length, 0) > 4096) return [text];
  const escaped = words.map(w => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  let end = 0;
  for (const m of text.matchAll(new RegExp(escaped.join('|'), 'gi'))) {
    parts.push(text.slice(end, m.index), m[0]); end = m.index + m[0].length;
    if (parts.length >= 1000) break;
  }
  parts.push(text.slice(end));
  return parts;
}

// Exact filter from an entity value, including spaces, quotes and backslashes.
export function exactEntityQuery(field, value, caseSensitive = false) {
  return field + (caseSensitive ? ':=="' : ':="') + String(value).replaceAll('\\', '\\\\').replaceAll('"', '\\"') + '"';
}

// Entity groups use the recorded spelling as their key. Generated pivots keep
// that same scope; manual := queries and other parsed-value filters still ignore case.
export function recordedValueQuery(field, value) {
  return exactEntityQuery(field, value, ['src', 'user', 'host'].includes(field));
}

// Append an inspector pivot without reinterpreting any existing query terms.
// An incomplete quote can consume later text; in that case do not narrow.
export function narrowEventQuery(query, ref) {
  const [field, ...value] = ref.split(':');
  if (!Object.hasOwn(FIELDS, field) || !value.length) return null;
  const exact = recordedValueQuery(field, value.join(':'));
  const before = compile(query).terms;
  const term = compile(exact).terms[0];
  const same = (a, b) => a.neg === b.neg && a.field === b.field && a.op === b.op && a.value === b.value;
  if (before.some(t => same(t, term))) return query;
  const combined = [String(query).trim(), exact].filter(Boolean).join(' ');
  const after = compile(combined).terms;
  return after.length === before.length + 1 && before.every((t, i) => same(t, after[i])) &&
    same(term, after.at(-1)) ? combined : null;
}

// A visible event's type is an additional exact filter, not a replacement
// for the current query. An existing exact term needs no extra control.
export function eventTypePivot(query, type) {
  if (typeof type !== 'string' || !type) return null;
  const next = narrowEventQuery(query, 'type:' + type);
  return next !== query ? next : null;
}

// Questions beside a finding follow the exact identities recorded in its proof.
export function findingActivityQuestions(finding, events) {
  const out = [];
  const ask = (q, query, describe) => {
    const hits = events.filter(compile(query));
    out.push({ q, query, n: hits.length, a: describe(hits) });
  };
  const sources = [...new Set(finding.evidence.map(e => e.src).filter(Boolean))].slice(0, 2);
  for (const src of sources) {
    ask(`Did ${src} ever log in successfully?`, entityTypeQuery('src', src, 'Successful login'), h => h.length
      ? `Yes: ${[...new Set(h.map(e => e.user || 'account not recorded'))].join(', ')} (first listed at L${h[0].n})`
      : 'No successful login in these logs');
    ask(`What else did ${src} do?`, `${recordedValueQuery('src', src)} -${exactEntityQuery('cat', finding.evidence[0].category)}`, h => {
      const counts = new Map();
      for (const e of h) counts.set(e.type, (counts.get(e.type) || 0) + 1);
      return [...counts].map(([type, count]) => `${count} ${type}`).join(', ') || 'Nothing outside this activity';
    });
  }
  const winners = events.filter(e => e.type === 'Successful login' && sources.includes(e.src));
  const users = [...new Set([...winners.map(e => e.user), ...(finding.rule.entity === 'user' ? [finding.key] : [])].filter(Boolean))].slice(0, 2);
  for (const user of users) {
    ask(`Where else did ${user} log in from?`, entityTypeQuery('user', user, 'Successful login'), h => {
      const addrs = [...new Set(h.map(e => e.src).filter(Boolean))];
      return addrs.length ? addrs.join(', ') : h.length ? 'No source recorded for these logins' : 'No logins recorded';
    });
    ask(`What privileged activity did ${user} perform?`, `${recordedValueQuery('user', user)} ${exactEntityQuery('cat', 'priv')}`, h => h.length
      ? h.slice(0, 3).map(e => e.fields?.command?.split(' ')[0] || e.type).join(', ') + (h.length > 3 ? ` +${h.length - 3}` : '')
      : 'No privileged activity recorded');
  }
  if ((winners.length || finding.rule.entity === 'user') && finding.rule.id !== 'account-change')
    ask('Were any accounts created or changed?', exactEntityQuery('cat', 'account'), h => h.length
      ? [...new Set(h.map(e => `${e.user || 'account not recorded'} (${e.type.toLowerCase()})`))].join(', ') : 'None');
  return out;
}

// Narrow an entity's events by exact activity type as well as its identity.
export function entityTypeQuery(kind, key, type) {
  return `${recordedValueQuery(kind, key)} ${exactEntityQuery('type', type)}`;
}

export function entityClockQuery(kind, key, clock) {
  return `${recordedValueQuery(kind, key)} ${exactEntityQuery('clock', clock)}`;
}

// The event table can reopen one exact recorded entity. Only the scopes
// produced by the entity drawer (identity alone or narrowed to one type or clock)
// qualify; never replace a finding or time-scope return route.
export function scopedEventEntity(rows, terms, range = null, evidence = null) {
  if (range || evidence || !rows.length || terms.length > 2) return null;
  const identity = terms.find(t => ['src', 'user', 'host'].includes(t.field) && t.op === '==' && !t.neg && t.value);
  const valid = t => t.op === '=' && !t.neg && t.value && (t.field === 'type' || t.field === 'clock' && ['abs', 'dated-local', 'yearless', 'untimed'].includes(t.value));
  if (!identity || terms.some(t => t !== identity && !valid(t))) return null;
  const { field: kind, value: key } = identity;
  return rows.every(e => e[kind] === key) ? { kind, key } : null;
}

// Offer exact pivots only for inspector fields backed by the query language.
export function eventFieldFilter(event, field, value) {
  const kinds = { source: 'src', account: 'user', host: 'host', type: 'type', category: 'cat', input: 'input',
    outcome: 'outcome', path: 'path', status: 'status', method: 'method', command: 'cmd',
    dport: 'port', eventId: 'event', dst: 'dst', action: 'action', service: 'service', agent: 'agent',
    substatus: 'substatus', winstatus: 'winstatus', edgeLocation: 'edgelocation', edgeResult: 'edgeresult',
    edgeResponse: 'edgeresponse', edgeDetail: 'edgedetail', pfRule: 'pfrule', pfTracker: 'pftracker', pfInterface: 'pfinterface', pfDirection: 'pfdirection', queue: 'mailqueue', submission: 'mailsubmission', dbSession: 'dbsession' };
  const kind = event && dnsFields(event) && field === 'name' ? 'dnsname' :
    event && dnsFields(event) && field === 'kind' ? 'dnstype' :
    event && (alertFields(event) || fortiAlert(event)) && field === 'alert' ? 'alertname' :
    event && alertFields(event) && field === 'kind' ? 'alertclass' :
    event && alertFields(event) && field === 'priority' ? 'alertpriority' :
    event && fortiAlert(event) && field === 'severity' ? 'alertseverity' :
    event?.parser === 'paloalto' && field === 'paloConfigResult' ? 'paloconfigresult' :
    event?.parser === 'paloalto' && field === 'paloConfigCommand' ? 'cmd' :
    event && paloFlow(event) && field === 'policy' ? 'palorule' :
    event && paloFlow(event) && field === 'app' ? 'paloapp' :
    event && paloScope(event) && field === 'paloSerial' ? 'paloserial' :
    event && paloScope(event) && field === 'paloVsys' ? 'palovsys' :
    event && paloFlow(event) && field === 'paloFromZone' ? 'palofromzone' :
    event && paloFlow(event) && field === 'paloToZone' ? 'palotozone' :
    event?.parser === 'aws' && field === 'flowStatus' ? 'flowstatus' :
    event?.parser === 'aws' && field === 'targetStatus' ? 'targetstatus' :
    event?.parser === 'aws' && field === 'balancer' ? 'loadbalancer' :
    event?.parser === 'aws' && field === 'interface' ? 'awsinterface' :
    event?.parser === 'aws' && field === 'awsSourcePort' ? 'awssourceport' :
    event?.parser === 'aws' && field === 'awsPacketSrc' ? 'awspacketsrc' :
    event?.parser === 'aws' && field === 'awsPacketDst' ? 'awspacketdst' :
    event?.parser === 'aws' && field === 'awsDirection' ? 'awsdirection' :
    event && routerAccess(event) && field === 'through' ? 'routeraccess' :
    event && fortiTraffic(event) && field === 'policy' ? 'firewallpolicy' :
    Object.hasOwn(kinds, field) ? kinds[field] : null;
  const scalar = typeof value === 'string' && value.length > 0 || typeof value === 'number' && Number.isFinite(value);
  return kind && scalar && FIELDS[kind](event) === value ? kind + ':' + value : null;
}

// Related entities share a recorded line, not merely a similar spelling.
export function entityRelatedGroups(events, kind, key) {
  const groups = ['src', 'user', 'host'].filter(k => k !== kind).map(k => ({ kind: k, counts: new Map() }));
  for (const e of events) {
    if (e[kind] !== key) continue;
    for (const group of groups) {
      const value = e[group.kind];
      if (value) group.counts.set(value, (group.counts.get(value) || 0) + 1);
    }
  }
  return groups.filter(g => g.counts.size).map(g => ({
    kind: g.kind,
    values: [...g.counts].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count)
  }));
}

export function relatedEntityQuery(kind, key, otherKind, otherKey) {
  return `${recordedValueQuery(kind, key)} ${recordedValueQuery(otherKind, otherKey)}`;
}

// Browse one already-ranked relationship group. Searching names only never
// changes event counts or folds differently spelled recorded identities together.
export function pageRelatedEntities(values, search = '', requested = 0) {
  const term = String(search).trim().toLowerCase();
  const list = term ? values.filter(v => String(v.key).toLowerCase().includes(term)) : values;
  const size = 30, count = Math.max(1, Math.ceil(list.length / size));
  const index = Math.max(0, Math.min(count - 1, Number.isInteger(requested) ? requested : 0));
  const start = index * size, end = Math.min(list.length, start + size);
  return { count, index, start, end, total: list.length, rows: list.slice(start, end) };
}

// Map links count recorded co-occurrence, not inferred success. The query
// reproduces exactly those events, including the auth-only source/account scope.
export function relationshipEdges(events, sources, users, hosts) {
  const keys = list => new Set(list.map(x => x.key));
  const src = keys(sources), user = keys(users), host = keys(hosts), edges = new Map();
  const add = (fromKind, from, toKind, to, event) => {
    const key = JSON.stringify([fromKind, from, toKind, to]);
    if (!edges.has(key)) edges.set(key, {
      fromKind, from, toKind, to, ok: 0, bad: 0, unknown: 0,
      query: [recordedValueQuery(fromKind, from), recordedValueQuery(toKind, to),
        fromKind === 'src' ? exactEntityQuery('cat', 'auth') : ''].filter(Boolean).join(' ')
    });
    const edge = edges.get(key);
    edge[event.outcome === 'success' ? 'ok' : event.outcome === 'failure' ? 'bad' : 'unknown']++;
  };
  for (const e of events) {
    if (e.category === 'auth' && src.has(e.src) && user.has(e.user)) add('src', e.src, 'user', e.user, e);
    if (user.has(e.user) && host.has(e.host)) add('user', e.user, 'host', e.host, e);
  }
  return [...edges.values()];
}

// Rank sources, accounts and hosts from observed events and finding evidence.
export function entityStats(events, findings, verdicts = {}) {
  const entities = new Map();
  const kinds = ['src', 'user', 'host'];
  const ref = (kind, key) => kind + ':' + key;
  for (const e of events) for (const kind of kinds) {
    const key = e[kind];
    if (!key) continue;
    const id = ref(kind, key);
    if (!entities.has(id)) entities.set(id, { kind, key, events: [], findings: new Set() });
    entities.get(id).events.push(e);
  }
  for (const finding of findings) {
    const keys = new Set([ref(finding.rule.entity, finding.key)]);
    for (const e of finding.evidence) for (const kind of kinds) {
      if (e[kind]) keys.add(ref(kind, e[kind]));
    }
    for (const key of keys) entities.get(key)?.findings.add(finding);
  }
  for (const entity of entities.values()) {
    // A harmless review changes the risk ranking, not the evidence record.
    entity.risk = Math.round([...entity.findings].reduce((sum, f) => sum + (verdicts[f.id] === 'benign' ? 0 : f.score), 0));
  }
  return [...entities.values()].sort((a, b) => b.risk - a.risk || b.events.length - a.events.length);
}

// Search the full ranked entity list before the UI caps each group.
export function filterEntities(entities, search = '', riskOnly = false) {
  const term = String(search).trim().toLowerCase();
  if (!term && !riskOnly) return entities;
  return entities.filter(entity => (!riskOnly || entity.risk > 0) && (!term || String(entity.key).toLowerCase().includes(term)));
}

// Reset just the ranked lists, not evidence, indicators or other view filters.
export const emptyEntityFilters = () => ({ entitySearch: '', entityRiskOnly: false, entityPages: {} });
export const entityFiltersActive = (search, riskOnly) => Boolean(String(search).trim() || riskOnly);

/** Sort the whole filtered group before paging; ties keep its risk ranking. */
export function pageEntities(entities, kind, requested = 0, sort = 'risk') {
  const list = entities.filter(x => x.kind === kind), size = 200;
  if (sort === 'name') list.sort((a, b) => a.key.localeCompare(b.key, undefined, { numeric: true, sensitivity: 'base' }));
  if (sort === 'events') list.sort((a, b) => b.events.length - a.events.length);
  if (sort === 'findings') list.sort((a, b) => b.findings.size - a.findings.size);
  const count = Math.max(1, Math.ceil(list.length / size));
  const index = Math.max(0, Math.min(count - 1, Number.isInteger(requested) ? requested : 0));
  const start = index * size, end = Math.min(list.length, start + size);
  return { count, index, start, end, total: list.length, rows: list.slice(start, end) };
}

// Separate uncertain clocks; never claim a single first/last across them.
// Bound each independent clock page while showing every available group.
export function entityTimeline(events, limit = 200, reverse = false, pages = {}) {
  const ids = ['abs', 'dated-local', 'yearless', 'untimed'];
  const groups = [[], [], [], []];
  for (const e of events) groups[ids.indexOf(clockGroup(e.time) || 'untimed')].push(e);
  const labels = ['UTC', 'Local · no zone', 'Local · no year or zone', 'No timestamp'];
  const cap = Math.max(1, Math.floor(limit / (groups.filter(g => g.length).length || 1)));
  return groups.flatMap((rows, i) => {
    if (!rows.length) return [];
    rows.sort((a, b) => i === 3 ? a.n - b.n : a.time.time - b.time.time || a.n - b.n);
    const first = i === 3 ? null : rows[0], last = i === 3 ? null : rows.at(-1);
    // Reverse the whole clock group before slicing, not an existing page.
    if (reverse) rows.reverse();
    const pageCount = Math.ceil(rows.length / cap);
    const requested = pages[ids[i]];
    const pageIndex = Math.max(0, Math.min(pageCount - 1, Number.isInteger(requested) ? requested : 0));
    const start = pageIndex * cap, end = Math.min(rows.length, start + cap);
    return [{ id: ids[i], label: labels[i], count: rows.length, rows: rows.slice(start, end),
      first, last, pageCount, pageIndex, start, end }];
  });
}

// A yearless local timestamp uses a placeholder year; do not compare it with
// dated local timestamps even though both have an unknown time zone.
export function clockGroup(t) {
  if (!t || typeof t.time !== 'number' || !Number.isFinite(new Date(t.time).getTime())) return null;
  if (t.clock === 'abs') return 'abs';
  if (t.clock === 'local') return t.label?.includes('no year') ? 'yearless' : 'dated-local';
  return null;
}

// The activity chart can show one clock at a time; all timed groups remain
// available, and unrecognized or missing clocks are counted separately.
export function activityClocks(events) {
  const groups = new Map([
    ['abs', { id: 'abs', label: 'UTC', events: [] }],
    ['dated-local', { id: 'dated-local', label: 'Local · no zone', events: [] }],
    ['yearless', { id: 'yearless', label: 'Local · no year or zone', events: [] }]
  ]);
  let untimed = 0;
  for (const event of events) {
    const group = groups.get(clockGroup(event.time));
    if (group) group.events.push(event);
    else untimed++;
  }
  return { groups: [...groups.values()].filter(g => g.events.length), untimed };
}

export function activityHistogram(group, size = 48) {
  const { id, events } = group;
  let min = Infinity, max = -Infinity;
  for (const e of events) { min = Math.min(min, e.time.time); max = Math.max(max, e.time.time); }
  const step = Math.max(1000, Math.ceil((max - min + 1) / size));
  const bins = Array.from({ length: Math.min(size, Math.floor((max - min) / step) + 1) }, () => []);
  for (const e of events) bins[Math.floor((e.time.time - min) / step)].push(e);
  return { min, max, step, group: id, bins };
}

// Use precisely the same half-open interval as the chart's bin calculation.
export function activityBinRange(chart, index) {
  if (!chart?.bins[index]?.length) return null;
  return { from: chart.min + index * chart.step, to: chart.min + (index + 1) * chart.step, group: chart.group };
}

// A five-minute context window around every evidence line, only when the
// timestamps use one comparable clock. Reuse the Events half-open range.
export function findingContextRange(evidence) {
  if (!evidence.length) return null;
  const group = clockGroup(evidence[0].time);
  if (!group || evidence.some(e => clockGroup(e.time) !== group)) return null;
  let first = Infinity, last = -Infinity;
  for (const e of evidence) {
    first = Math.min(first, e.time.time);
    last = Math.max(last, e.time.time);
  }
  const pad = 5 * 60 * 1000;
  const from = first - pad, to = last + pad;
  if (![from, to].every(t => Number.isFinite(new Date(t).getTime()))) return null;
  return { from, to, group };
}

// Keep a route back to the finding that opened an Events scope. A chart
// selection has no origin, and a changed or removed finding must not be linked
// to a stale context range after an investigation is rerun.
export function eventSourceFinding(findings, evidenceId, range) {
  const direct = findings.find(f => f.id === evidenceId);
  if (direct) return direct;
  if (!range?.findingId) return null;
  const source = findings.find(f => f.id === range.findingId);
  const current = source && findingContextRange(source.evidence);
  return current && current.group === range.group && current.from === range.from && current.to === range.to ? source : null;
}

// The next recorded event must follow every evidence line on the same clock.
// Unread or untimed data cannot establish that no activity took place.
export function nextEvidenceEvent(evidence, events) {
  if (!evidence.length || evidence.some(e => !clockGroup(e.time))) return { status: 'untimed' };
  const group = clockGroup(evidence[0].time);
  if (evidence.some(e => clockGroup(e.time) !== group)) return { status: 'mixed' };
  const end = evidence.reduce((last, e) => Math.max(last, e.time.time), -Infinity);
  let next = null;
  for (const e of events) {
    if (clockGroup(e.time) !== group || e.time.time <= end) continue;
    if (!next || e.time.time < next.time.time || (e.time.time === next.time.time && e.n < next.n)) next = e;
  }
  return next ? { status: 'next', event: next, elapsed: next.time.time - end } : { status: 'none' };
}

// Keep the DOM small without hiding matching evidence in big cases. Pages are
// indexed by the rows in log order, never by the physical line number itself.
// Reverse imported line order for display only, not timestamp order.
export function orderEventRows(rows, lastFirst = false) {
  return lastFirst ? rows.slice().reverse() : rows;
}
// Expert events display recorded hosts when the entire matching set has
// any; keep the column stable while paging and leave Simple uncluttered.
export function eventTableHostColumn(rows, simple = false) {
  return !simple && rows.some(e => Boolean(e.host));
}

export const EVENTS_PER_PAGE = 250;
export function pageEvents(rows, requested = 0) {
  const count = Math.max(1, Math.ceil(rows.length / EVENTS_PER_PAGE));
  const index = Math.max(0, Math.min(count - 1, Number.isInteger(requested) ? requested : 0));
  const start = index * EVENTS_PER_PAGE;
  const end = Math.min(rows.length, start + EVENTS_PER_PAGE);
  return { count, index, start, end, rows: rows.slice(start, end) };
}
export function pageForLine(rows, n) {
  const i = rows.findIndex(e => e.n === n);
  return i < 0 ? null : Math.floor(i / EVENTS_PER_PAGE);
}

// Resolve a physical, nonblank imported log line, not an array offset.
export function resolveLogLine(lines, value) {
  const raw = String(value).trim();
  if (!/^\d+$/.test(raw)) return null;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n > 0 && lines.some(line => line.n === n) ? n : null;
}

// Nearby nonblank lines in the original imported log order, including lines
// that no parser recognized. Do not imply chronological order or evidence.
export function adjacentLogLines(lines, n) {
  const i = lines.findIndex(line => line.n === n);
  return i < 0 ? { previous: null, next: null } : {
    previous: lines[i - 1]?.n ?? null,
    next: lines[i + 1]?.n ?? null
  };
}

// A finding opened from an inspected line can return only to the same
// imported record. Another analysis may reuse its line number and text.
export function evidenceLineReturn(lines, origin) {
  return origin?.line && lines.includes(origin.line) ? origin : null;
}

// The event inspector follows the table's full filtered order, not the current
// page, and never skips outside the matching set or imposes a time order.
export function eventMatchNavigation(rows, n) {
  const i = rows.findIndex(e => e.n === n);
  return i < 0 ? null : {
    position: i + 1, count: rows.length,
    previous: rows[i - 1]?.n ?? null, next: rows[i + 1]?.n ?? null
  };
}

// Each log line keeps its strongest still-relevant finding. When all its
// findings are marked benign, keep the original proof link without a warning.
export function eventFindingMarkers(findings, verdicts = {}) {
  const markers = new Map();
  for (const finding of findings) {
    const harmless = verdicts[finding.id] === 'benign';
    for (const event of finding.evidence) {
      const previous = markers.get(event.n);
      if (!previous || (previous.harmless && !harmless) ||
          (previous.harmless === harmless && previous.finding.severity < finding.severity)) {
        markers.set(event.n, { finding, harmless });
      }
    }
  }
  return markers;
}

// The combined scope uses the original evidence references from all findings.
export function allFindingEvidence(findings) {
  return { title: 'All finding evidence', evidence: findings.flatMap(f => f.evidence) };
}

// Snapshot the visible finding queue. A verdict change must not silently add
// evidence to a selection; after reanalysis, only the same physical raw lines
// still supporting one of the selected findings may remain.
export function findingEvidenceSelection(findings, verdicts, filter, search) {
  if (!findingFiltersActive(filter, search)) return null;
  const selected = filterFindings(findings, verdicts, filter, search);
  const evidence = [...new Map(selected.flatMap(f => f.evidence).filter(e => typeof e.raw === 'string').map(e => [e.n, { n: e.n, raw: e.raw }])).values()];
  if (!evidence.length) return null;
  return { kind: 'finding-selection', title: 'Selected finding evidence', filter, search, ids: selected.map(f => f.id), evidence };
}

export function resolveFindingEvidenceSelection(selection, findings) {
  const ids = new Set(selection.ids), original = new Map(selection.evidence.map(e => [e.n, e.raw]));
  const evidence = [...new Map(findings.filter(f => ids.has(f.id)).flatMap(f => f.evidence)
    .filter(e => original.has(e.n) && original.get(e.n) === e.raw).map(e => [e.n, e])).values()];
  // An empty selection stays a scope, never falls back to all imported logs.
  return { title: selection.title, evidence };
}

// A near miss is not a finding. Tie its proof to the exact analysis result
// rather than an ID or list index, which can be reused after a threshold edit.
export function nearMissEvidenceSelection(candidate, near) {
  return candidate?.evidence?.length && near.includes(candidate)
    ? { kind: 'near-miss-selection', candidate } : null;
}

export function resolveNearMissEvidenceSelection(selection, near) {
  const available = near.includes(selection.candidate);
  // A recheck invalidates the old candidate instead of opening a new one
  // or silently expanding this selection to every imported line.
  return {
    title: available ? selection.candidate.title : 'Near miss no longer available',
    evidence: available ? selection.candidate.evidence : [],
    available
  };
}

// Use original log order for a bounded preview without changing the evidence.
export function evidencePreview(evidence, limit = 40) {
  const rows = evidence.slice(0, limit);
  return { rows, remaining: evidence.length - rows.length };
}

// Read the complete recorded proof in bounded pages, keeping its original
// order and physical line identities (even when raw texts are identical).
export function findingEvidencePage(evidence, requested = 0) {
  const size = 40, count = Math.max(1, Math.ceil(evidence.length / size));
  const index = Math.max(0, Math.min(count - 1, Number.isInteger(requested) ? requested : 0));
  const start = index * size, end = Math.min(evidence.length, start + size);
  return { count, index, start, end, rows: evidence.slice(start, end) };
}

// A finding is an exact set of physical log line numbers, never a substring
// query. Keep original event order, and never pull unrelated rows into proof.
export function filterEvidenceEvents(events, finding) {
  const lines = new Set(finding.evidence.map(e => e.n));
  return events.filter(e => lines.has(e.n));
}

// A clear action removes every event restriction, but leaves the case and
// imported-line ordering untouched.
export function eventFiltersActive(query, timeRange, evidenceFinding) {
  return Boolean(query.trim() || timeRange || evidenceFinding);
}
export function emptyEventFilters() {
  return { query: '', timeRange: null, evidenceFinding: null, eventPage: 0 };
}

// The Events view and its filtered CSV use the same selection, before paging.
export function selectEvents(events, query = '', timeRange = null, finding = null, textOf) {
  const q = compile(query, textOf);
  const scoped = finding ? filterEvidenceEvents(events, finding) : events;
  const timeScoped = !timeRange ? scoped : scoped.filter(e => timeRange.group === 'untimed'
    ? !clockGroup(e.time)
    : e.time && (timeRange.group ? clockGroup(e.time) === timeRange.group : e.time.clock === timeRange.clock) && e.time.time >= timeRange.from && e.time.time < timeRange.to);
  const rows = timeScoped.filter(q);
  return { q, scoped, timeScoped, rows };
}

// Unparsed lines have no normalized fields. Only literal raw text or an exact
// physical line or anonymous input number is searched, not the parsed event query language.
export function filterBlindSpots(lines, query = '') {
  const term = String(query).trim().toLowerCase();
  const line = /^line:(\d+)$/.exec(term), input = /^input:([1-9]\d*)$/.exec(term);
  return !term ? lines : line ? lines.filter(l => l.n === Number(line[1])) : input ? lines.filter(l => inputNumber(l) === Number(input[1])) : lines.filter(l => l.raw.toLowerCase().includes(term));
}

// Review only the known-good comparison input. These line numbers belong to
// that input, never to the current investigation or its finding links.
export function baselineUnreadPage(parsed, query = '', requested = 0) {
  const unread = parsed?.unparsed ?? [], matches = filterBlindSpots(unread, query);
  return { ...pageEvents(matches, requested), total: unread.length, matched: matches.length,
    multiInput: Boolean(parsed?.lines.some(l => inputNumber(l) > 1)) };
}

// Unread review follows the complete filtered set and never turns unread
// lines into parsed Events or findings, even when moving between pages.
export function unreadMatchNavigation(lines, query, n) {
  const rows = filterBlindSpots(lines, query);
  const match = eventMatchNavigation(rows, n);
  return match ? { ...match, page: pageForLine(rows, n) } : null;
}

export function findingFiltersActive(filter, search) {
  return filter !== 'all' || Boolean(search.trim());
}
export function emptyFindingFilters() {
  return { findingFilter: 'all', findingSearch: '' };
}

// Review status and literal metadata search never modify findings or evidence.
export function filterFindings(findings, verdicts, filter = 'all', search = '') {
  const term = String(search).trim().toLowerCase();
  const reviewed = filter === 'all' ? findings : findings.filter(f => {
    if (filter === 'priority') return f.severity >= 3 && !verdicts[f.id];
    return filter === 'pending' ? !verdicts[f.id] : verdicts[f.id] === filter;
  });
  const technique = /^technique:=(.+)$/.exec(term);
  if (technique) return reviewed.filter(f => String(f.rule?.attack?.id ?? '').toLowerCase() === technique[1]);
  const rule = /^rule:=(.+)$/.exec(term);
  if (rule) return reviewed.filter(f => String(f.rule?.id ?? '').toLowerCase() === rule[1]);
  // Every word must match metadata from this finding; words can occur in
  // different fields. Never include raw log text or analyst notes.
  const terms = term.split(/\s+/).filter(Boolean);
  return !terms.length ? reviewed : reviewed.filter(f => {
    const fields = [f.title, f.says, f.summary, f.key, f.rule?.name, f.rule?.attack?.id, f.rule?.attack?.name].map(value => String(value ?? '').toLowerCase());
    return terms.every(word => fields.some(value => value.includes(word)) ||
      f.evidence?.some(e => [e.src, e.user, e.host].some(value => String(value ?? '').toLowerCase().includes(word))));
  });
}
// Keep long entity finding lists compact without dropping any of their proof.
export function entityFindingPage(findings, verdicts, search = '', requested = 0, size = 12) {
  const matches = filterFindings(findings, verdicts, 'all', search);
  const count = Math.max(1, Math.ceil(matches.length / size));
  const index = Math.min(Math.max(0, Math.trunc(Number(requested) || 0)), count - 1);
  const start = index * size;
  return { rows: matches.slice(start, start + size), index, count, start, end: Math.min(start + size, matches.length), matched: matches.length, total: findings.length };
}
export function stepFinding(findings, verdicts, filter, currentId, direction, search = '') {
  const visible = filterFindings(findings, verdicts, filter, search);
  if (!visible.length) return null;
  const i = findings.findIndex(f => f.id === currentId);
  if (i < 0) return direction > 0 ? visible[0] : visible.at(-1);
  const candidates = direction > 0 ? findings.slice(i + 1).concat(findings.slice(0, i + 1)) : findings.slice(0, i).reverse().concat(findings.slice(i).reverse());
  const ids = new Set(visible.map(f => f.id));
  return candidates.find(f => ids.has(f.id)) ?? null;
}


// Related findings share physical supporting lines, not just a name or address.
export function relatedFindingProof(findings, source) {
  const lines = new Set(source.evidence.map(e => e.n));
  return findings.flatMap(f => {
    if (f === source) return [];
    const shared = new Set(f.evidence.filter(e => lines.has(e.n)).map(e => e.n)).size;
    return shared ? [{ finding: f, shared }] : [];
  });
}

// Navigation uses the same search, status filter and order as keyboard stepping.
// A reviewed finding may no longer match a pending filter; keep its neighbors
// available without claiming that the current finding is part of that list.
export function findingNavigation(findings, verdicts, filter, currentId, search = '') {
  const visible = filterFindings(findings, verdicts, filter, search);
  const position = visible.findIndex(f => f.id === currentId) + 1;
  const neighbor = direction => {
    const f = stepFinding(findings, verdicts, filter, currentId, direction, search);
    return f && f.id !== currentId ? f.id : null;
  };
  return { count: visible.length, position, previous: neighbor(-1), next: neighbor(1) };
}

/** Once a verdict is chosen, continue reviewing within the current queue.
 * A confirmed/harmless filter is deliberately not a review queue. */
export function nextReviewFinding(findings, verdicts, filter, currentId, search = '') {
  if (!verdicts[currentId] || !['all', 'pending', 'priority'].includes(filter) || !findings.some(f => f.id === currentId)) return null;
  return stepFinding(findings, verdicts, filter === 'priority' ? 'priority' : 'pending', currentId, 1, search)?.id ?? null;
}
