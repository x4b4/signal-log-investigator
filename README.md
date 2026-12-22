# ✳ Signal: evidence-first log investigation

[![tests](https://github.com/x4b4/signal-log-investigator/actions/workflows/test.yml/badge.svg)](https://github.com/x4b4/signal-log-investigator/actions/workflows/test.yml)

**[Try it →](https://x4b4.github.io/signal-log-investigator/)**

Signal is a security log investigation workspace that runs entirely in your browser. Paste or drop logs, and Signal normalizes them into events, runs transparent detection rules mapped to **MITRE ATT&CK**, links related activity into **attack storylines**, and hands you the verdict.

## Philosophy

1. **Show the evidence.** Every finding links to the exact log lines that triggered it, explains the rule and thresholds in plain language, and names its ATT&CK technique. Nothing is a black box.
2. **The analyst decides.** Signal never says "you were hacked". Each finding lists innocent explanations and next steps, and you mark it *confirmed*, *benign*, or *undecided* with your reasoning. The report records your judgment, not the tool's.
3. **Be honest about blind spots.** The Coverage view shows every line no parser understood and every timestamp that can't be compared, because what a tool can't read is where attacks hide.
4. **Private by default.** No server, no upload, no tracking. Logs stay in the tab.
5. **Teach investigation.** Built-in training scenarios include questions to answer, including a "noisy but harmless" set for practicing how to rule out false positives.

## Features

| | |
|---|---|
| **Parsers** | OpenSSH, sudo, Linux account changes (useradd/usermod/passwd/cron), iptables/UFW firewall, Apache/Nginx Common & Combined, Windows Security events (4624/4625/4672/4688/4720/4728/4732/4740/1102 in key=value form), and JSON lines (ECS-style and flat keys) |
| **Detections** | Password guessing, password spraying, coordinated multi-source attacks, success-after-failures, web wordlist scanning, web exploit patterns (traversal, SQLi, XSS, Log4Shell, command injection), request bursts, firewall port sweeps, high-risk sudo commands, denied sudo, account creation and privilege grants, audit log clearing |
| **Correlation** | Per-source storylines across ATT&CK tactics. Post-compromise activity on the same host is linked to the login that preceded it, and Signal says why it linked it |
| **Context** | Private, loopback, CGNAT, and documentation ranges are recognized, and confidence is lowered automatically for internal sources |
| **Workspace** | Overview (storylines, activity histogram, top findings, case notes), Findings by severity, Events table with a query language, Entities ranked by risk, Coverage |
| **Query language** | `src:203.0.113.42 user:=deploy cat:auth -type:web status:>=400 "free text"`: `field:` substring, `field:=` exact, `>`/`<` numeric, `-` negates. Fields: `src` `user` `type` `cat` `outcome` `host` `parser` `status` `path` `port` `cmd` `agent` `method` `event` `line` |
| **Custom rules** | Write your own detection in the Rules view: *count events matching a query, grouped by source/account/host, ≥ N within W minutes*, with a severity, tactic, and ATT&CK ID. Matches preview live as you type |
| **Indicators** | Addresses, URLs, dropped files, accounts of interest, and user agents pulled from findings you haven't marked benign. Copy them or export them as a list |
| **Exports** | Markdown case report, JSON case file (re-open it later by dropping it back in), and an indicator list. Optional **redaction** replaces every IP, account, and host with a stable pseudonym (`ip-1`, `user-2`) so a report can be shared safely |
| **Saved cases** | Opt-in. Save a case with its verdicts and notes to this browser and resume it from the start screen |
| **Timeline** | Click any bar in the activity histogram to filter the event table to that time slice |
| **Tuning** | Every threshold is adjustable, rules can be switched off, and yearless syslog can be anchored to a year/UTC so it correlates with other sources. Settings persist locally |
| **Keyboard** | `⌘/Ctrl+Enter` investigate · `1–6` views · `/` filter · `j`/`k` step through findings · `c`/`b`/`u` set verdict · `Esc` close |

## Timestamps, honestly

Events carry a *clock*. Zoned ISO 8601, web logs, epoch times, and anchored syslog are absolute. Yearless syslog and unzoned ISO are "local" and are only compared with each other. Signal never silently mixes them, so it can't build a false sequence from logs in different time zones.

## Run locally

It's a static site with no build step:

```bash
python3 -m http.server 8765 --bind 127.0.0.1
```

Then open <http://127.0.0.1:8765>.

## Tests

The detection engine is plain ES modules with no dependencies, so it is tested directly in Node (≥ 20):

```bash
node --test tests/*.test.mjs
```

The suite covers timestamp clocks, every parser, each scenario's expected findings and storylines, the query language, custom rules, redaction (no address or account may survive), indicators, report output, and a 100,000-line performance run (about 0.3 s). GitHub Actions runs it on every push.

## Project layout

```
index.html        UI shell
css/app.css       styles
js/parse.js       parsers → normalized events, timestamp clocks, IP context
js/rules.js       detection rules (data + logic), scoring, storyline correlation
js/query.js       query language (shared by the event filter and custom rules)
js/evidence.js    redaction and indicator extraction
js/report.js      Markdown / JSON export
js/samples.js     training scenarios (synthetic; documentation and private IP ranges only)
js/app.js         workspace UI
tests/            node:test suite
```

## Limits

Signal is a learning and triage tool, not a SIEM. Its rules are heuristics: NAT, shared hosts, missing logs, and unusual formats cause false positives and misses. A finding is a place to look, not proof of compromise.
