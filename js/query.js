// Signal query language: space-separated terms, all must match.
//   field:value   substring match on a field (src user type cat outcome host parser status path port line cmd agent)
//   field:=value  exact match      -term  negate      "quoted text"  phrase      bare words match the raw line
//   status:>=400  numeric compare on numeric fields (>, >=, <, <=)

export const FIELDS = {
  src: e => e.src, ip: e => e.src, user: e => e.user, type: e => e.type, cat: e => e.category, category: e => e.category,
  outcome: e => e.outcome, host: e => e.host, parser: e => e.parser, line: e => e.n, status: e => e.fields?.status,
  path: e => e.fields?.path, port: e => e.fields?.dport, cmd: e => e.fields?.command, command: e => e.fields?.command,
  agent: e => e.fields?.agent, method: e => e.fields?.method, event: e => e.fields?.eventId,
  dst: e => e.fields?.dst, action: e => e.fields?.action, service: e => e.fields?.service
};

export function compile(q) {
  const terms = [...String(q || '').matchAll(/(-?)(?:(\w+):(=|>=|<=|>|<)?)?("([^"]*)"|\S+)/g)].map(m => ({
    neg: !!m[1], field: m[2]?.toLowerCase(), op: m[3] || ':', value: (m[5] ?? m[4]).toLowerCase()
  }));
  const bad = terms.filter(t => t.field && !FIELDS[t.field]).map(t => t.field);
  const test = e => terms.every(t => {
    let hit;
    if (!t.field || !FIELDS[t.field]) hit = e.raw.toLowerCase().includes(t.field && !FIELDS[t.field] ? `${t.field}:${t.value}` : t.value);
    else {
      const v = FIELDS[t.field](e);
      if (['>', '>=', '<', '<='].includes(t.op)) { const a = Number(v), b = Number(t.value); hit = Number.isFinite(a) && ({ '>': a > b, '>=': a >= b, '<': a < b, '<=': a <= b })[t.op]; }
      else if (t.op === '=') hit = String(v ?? '').toLowerCase() === t.value;
      else hit = String(v ?? '').toLowerCase().includes(t.value);
    }
    return t.neg ? !hit : hit;
  });
  test.terms = terms; test.unknownFields = bad;
  return test;
}
