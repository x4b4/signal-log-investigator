# ✳ Signal: find out what happened in your logs

[![tests](https://github.com/x4b4/signal-log-investigator/actions/workflows/test.yml/badge.svg)](https://github.com/x4b4/signal-log-investigator/actions/workflows/test.yml)

**[Try it here](https://x4b4.github.io/signal-log-investigator/)** and press **Show me an example**.

![Signal's short answer for an example case: this looks like a break-in, what to do first, and what happened in order](docs/screenshot.jpg)

Computers write down what happens on them in logs. Signal reads those logs and answers three questions: did something bad happen, what exactly happened, and what should you do now? It runs in your browser, so your logs don't get uploaded anywhere.

## Let it read your logs for you

A website isn't allowed to open the logs on your computer, so I made a desktop version that can. It asks first.

1. Download this project (**Code**, then **Download ZIP**) and unzip it. You need [Python 3](https://www.python.org/downloads/), and nothing else.
2. Open `Start-Signal.command` on a Mac, or `Start-Signal.bat` on Windows. On Linux, run `python3 signal_desktop.py`.
3. Tick the logs it's allowed to read and press **Allow and scan**.

- **It asks every time you start it.** It reads nothing until you press Allow, and only what you ticked. Each log has an "Exactly what it reads" line.
- **It only reads.** It doesn't change your logs or ask for your password.
- **Nothing leaves your computer.** The page is blocked from contacting the internet. Logs are only kept if you press Save case.
- **It can keep checking.** Turn on "Check every 10 minutes" and it tells you when something new shows up. This stops when you press Stop or close it.

Some logs are locked to administrators. On Windows, right-click `Start-Signal.bat` and pick **Run as administrator**. On Linux, your account may need to be in the `adm` or `systemd-journal` group. If Signal can't read a log, it says so, including when it can read only part of a log. The day choice applies to system log tools; plain log files use the newest saved lines and can contain older entries.

## How to use it

1. **Add your logs.** Paste them in or drop a file, compressed `.gz` files too. If you don't have any, pick an example, or press **Check my own computer** and it shows you how to get them on Windows, Mac or Linux.
2. **Read the short answer.** Signal tells you if it looks like a break-in, a failed attempt, a possible mistake or nothing at all, and what to do first.
3. **Check the proof.** Every finding links to the exact log lines behind it.
4. **Decide.** Mark each finding as a real problem or harmless. The answer updates as you go.
5. **Tell someone.** **Copy summary** gives you a short version for an email or ticket. **Export** saves the full report.

New to this? The **Glossary** explains the words you'll run into, and each example has questions so you can test yourself. Signal remembers which ones you've answered, in this browser only, and suggests the next case.

## Simple and Expert

Signal opens in the **Simple** view. It shows the answer, what happened in order, a response plan, and every log line written as a normal sentence. **Expert** adds the rest: attack storylines mapped to MITRE ATT&CK, a triage checklist, relationship maps, guided hunts, coverage, custom rules, Sigma import and export, and a detection lab.

## What I wanted it to do

1. **Show the proof.** You should never have to take Signal's word for it.
2. **Let you decide.** Signal says what something looks like and gives you the innocent explanations too. The report records your decision.
3. **Be honest about what it can't see.** It tells you about every line it couldn't read, and "nothing found" is never treated as proof that nothing happened.
4. **Keep your logs private.** There's no server or tracking. The optional AI helper is off unless you set it up yourself.

## Everything it can do

| | |
|---|---|
| **Parsers** | OpenSSH, sudo, Linux account changes (useradd/usermod/passwd/cron), iptables/UFW firewall, Apache/Nginx Common & Combined, Windows Security events (4624/4625/4672/4688/4720/4728/4732/4740/4769/1102, from Event Viewer or PowerShell XML or in key=value form; Windows logging itself in is kept apart from people logging in), and JSON lines (ECS-style and flat keys). AWS CloudTrail records are recognized inside JSON: console logins, access denials, IAM changes, logging changes, and S3/Secrets reads. Kubernetes API audit events (`audit.k8s.io`) are recognized too: exec and attach with the command decoded, privileged pods, role bindings, secret reads, and denials. Okta System Log events: sign-ins, prompts sent, refused and approved, new devices, accounts and admin roles. Microsoft 365 audit records: sign-ins, new security info, inbox rules, mail forwarding and file access. Linux auditd (raw or enriched): the account comes from the SYSCALL record, EXECVE arguments are decoded from hex, plus logins and audit-rule changes |
| **Files** | Drop in several files at once, including compressed ones such as `auth.log.2.gz`, which are unpacked in your browser. AWS CloudTrail files work as downloaded (`{"Records":[…]}`, compressed or not), and so do Microsoft 365 audit CSVs and lists of JSON events. A file that's too big once unpacked, damaged, or really several files in one is skipped, and Signal names it |
| **Detections** | Password guessing, password spraying, coordinated multi-source attacks, success-after-failures, web wordlist scanning, web exploit patterns (traversal, SQLi, XSS, Log4Shell, command injection), request bursts, firewall port sweeps, high-risk sudo commands, denied sudo, account creation and privilege grants, audit log clearing, web shells (command-style parameters on uploaded scripts), outbound connections on reverse-shell/C2 ports, new MFA device registration, sensitive file access, and two behavioral rules: logins from a source an account hasn't used before, and privileged activity outside configurable working hours. Cloud rules: permission probing (T1580), cloud logging disabled (T1562.008), and root console login (T1078.004). Container rules: commands run in pods (T1609) and privileged pods that can reach the host (T1611). Okta rules: sign-in prompt bombing (T1621), and a sign-in approved after refusals. Microsoft 365 rules: email sent on to an outside address (T1114.003) and inbox rules that hide email (T1564.008). Host rules: cryptocurrency miners (T1496) and audit-system tampering (T1562.012). Lateral movement (one account reaching several hosts from inside the network, T1021), large web transfers to one client (T1041), uploads with scp/rsync/rclone/curl/cloud CLIs (T1048), and archive staging (T1560.001), so every ATT&CK tactic in the matrix now has at least one rule. Windows commands: deleted backups or recovery (T1490), weakened antivirus (T1562.001), hidden PowerShell, shown decoded (T1059.001), new scheduled tasks (T1053.005), and copied passwords (T1003). These need Windows to record program starts with their command lines (event 4688). Service account tickets collected for cracking (Kerberoasting, T1558.003) need event 4769 from a domain controller |
| **Pivots** | Every finding answers the questions an analyst would ask next, straight from the case: *Did this source ever log in? What else did it do? Where else did this account log in from? What did it run as root? Were accounts changed? Do the logs stop right after?* Each answer opens the matching events in one click |
| **Correlation** | Per-source storylines across ATT&CK tactics. Post-compromise activity on the same host is linked to the login that preceded it, and Signal says why it linked it |
| **Hunt** | Eight guided hunts for when no rule fired: rare user agents, accounts used from many places, sources touching many accounts, rare privileged programs, downloads from a shell, beaconing (timer-like outbound connections, scored by how regular the gaps are), rare cloud API calls, and hosts that went quiet. Each states its hypothesis, method, and innocent explanations, and every result links to its events |
| **Triage checklist** | Six steps on the Overview that check themselves off as you work: read the blind spots, decide every critical and high finding, look at near misses, pivot through raw events, write down what happened, save or export. Each open step links to where you do it |
| **Baselines** | Paste logs from a period you trust. Three rules then flag logins (account + source), privileged programs, and outbound destinations that never appear in them. Coverage says what the baseline contains. Two scenarios ship with one |
| **Near misses** | Signal reruns the threshold rules one notch lower and lists what would have fired, naming the exact threshold responsible. One click lowers it. In the stolen-credentials scenario this is how you notice the attacker's two failed logins before success |
| **ATT&CK coverage** | A matrix of every technique the active rules (built-in, custom, Sigma) can detect, grouped by tactic. Techniques that fired are highlighted, and tactics with no rule are named as gaps |
| **Identity hand-off** | When an account created from one source is later used from another, both sources join one storyline, with a note saying which account carried it across |
| **Web foothold** | After an exploit request that succeeded, findings for a web service account (`www-data`, `jenkins`, `tomcat`…) shortly afterwards join the exploiting source's storyline, with a note saying why |
| **Account pivot** | When an account whose password was guessed from outside is then used from an internal address, both sources become one storyline. Findings on the hosts it hopped to join as well |
| **What happened, and what to do** | Each storyline gets a plain-English account of the attack, oldest step first, with every sentence linked to the finding behind it and a line naming the stages that were *not* seen. Below it, a draft response plan in four phases (preserve evidence, contain, remove what the attacker left, recover) built from the evidence: which addresses to block or isolate, which accounts to reset, which hosts to rebuild, where logging needs restoring. Steps for Linux, Windows, AWS and Kubernetes have a **Show command** you can copy. Signal never runs anything, and shows no command when a name in the log looks unusual. Checkboxes are saved with the case and exported to the Markdown report |
| **Replay** | Press **Replay it** on a storyline to watch the attack one step at a time: when it happened, how long after the last step, what it means, and the log lines behind it. Pause it, step with the arrow keys, or jump to any step. It ends at the response plan. If your device asks for less motion, it waits for you to press Next |
| **Relationship map** | Sources → accounts → hosts, with edges colored by success or failure and sized by volume. Nodes grow with risk; click one to open it |
| **Event inspector** | Click any line number to see exactly how Signal parsed it (type, fields, timestamp clock, parser) and which findings use it. Unparsed lines say so plainly. Previous and Next line show nearby nonblank input, even when Signal could not read it. Select a source, account or host in the parsed fields to filter all events for that exact value. **View evidence in Events** opens only that finding's supporting log lines, across every page; **Evidence only** in Events shows the combined evidence from every finding without duplicate rows; clear the evidence filter to see the rest. **Save raw evidence (.txt)** saves all of its numbered original log lines, not the whole case. Review the file before sharing |
| **Context** | Private, loopback, CGNAT, and documentation ranges are recognized, and confidence is lowered automatically for internal sources |
| **Workspace** | Overview (storylines, activity histogram, top findings, case notes), Findings by severity and review status, Events table with a query language, Sources, accounts and hosts ranked by risk, with linked entities and exact event filters (timelines keep UTC, unzoned, yearless and untimed logs separate), Coverage |
| **Query language** | `src:203.0.113.42 user:=deploy cat:auth -type:web status:>=400 "free text"`: `field:` substring, `field:=` exact, `>`/`<` numeric, `-` negates. Fields: `src` `user` `type` `cat` `outcome` `host` `parser` `status` `path` `port` `cmd` `agent` `method` `event` `line` `dst` `action` `service` |
| **Custom rules** | Write your own detection in the Rules view: *count events matching a query, grouped by source/account/host, ≥ N within W minutes*, with a severity, tactic, and ATT&CK ID. Matches preview live as you type |
| **Sigma import** | Paste a [Sigma](https://sigmahq.io) rule and Signal compiles it: field modifiers (`contains`, `startswith`, `endswith`, `re`, `all`), keyword lists, and `and`/`or`/`not`/`1 of`/`all of` conditions. Severity, ATT&CK technique, tactic, and false positives come from the rule's `level`, `tags`, and `falsepositives`. Signal shows how each Sigma field was mapped onto its events and previews matches before you import. Aggregation conditions are rejected with an explanation instead of being silently ignored. Numeric modifiers (`gt`, `gte`, `lt`, `lte`) are supported, and an unsupported modifier is an error rather than a silent mismatch |
| **Sigma export** | Any query-based custom rule exports to Sigma YAML (copy or download), with field mapping, a filter block for negated terms, and a separate `event_count` correlation rule when the rule has a threshold or window. Whatever Sigma can't express is listed. Exported rules re-import and select the same events; a test checks this on every scenario |
| **Detection lab** | Every rule (built-in, custom, Sigma) runs against all training scenarios, shown as a matrix with the harmless scenario as the false-positive column and a verdict per rule. Drafts preview their training-data hits as you type |
| **Indicators** | Addresses, URLs, dropped files, accounts of interest, and user agents pulled from findings you haven't marked benign. Copy them or export them as a list |
| **Exports** | Markdown case report, JSON case file (re-open it later by dropping it back in), and an indicator list. Optional **redaction** replaces every IP, account, and host with a stable pseudonym (`ip-1`, `user-2`) so a report can be shared safely. A CSV event timeline has one row per event with the findings and verdicts it supports. From filtered Events, Export also offers a CSV of just the matches across all pages. Real UTC times and unzoned or yearless local times have separate columns and clock groups, each sorted independently; unknown times come last. It defuses spreadsheet formulas, because log text is attacker-controlled. A printable report opens the print dialog, so you can save it as a PDF. Redaction applies to every format |
| **ATT&CK Navigator** | Export a case as a layer for [MITRE's ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), a free map of attack techniques. Each technique Signal found is colored by severity, with the log lines and your verdicts in its comment. **Download this map** in Coverage adds what Signal checked without finding and what it didn't check. Layers use ATT&CK 18 names |
| **Links to examples** | Each example has its own address, like [`#example=breach`](https://x4b4.github.io/signal-log-investigator/#example=breach), and a Copy link button. Add `&replay` to [play the attack](https://x4b4.github.io/signal-log-investigator/#example=breach&replay) as soon as it opens, or press **Copy step link** in a replay to share one exact moment. The browser's Back and Forward buttons move between the start page and the open case. Links only name an example and a step in it, never anything from your own logs |
| **Saved cases** | Opt-in. Save a case with its verdicts and notes to this browser and resume it from the start screen. Starting a new investigation saves separately; reopening a saved case lets you update it |
| **Blind spots** | Search all unread lines by literal text or exact physical line number (`line:123`), page through them, and click any line to confirm why it was not evaluated. No unread lines are treated as findings automatically |
| **Timeline** | Click any bar in the activity histogram to filter the event table to that time slice. Page through all matching events, 250 at a time. Evidence links jump directly to the right page and clear filters so the selected line and nearby events can be seen |
| **Tuning** | Every threshold is adjustable, rules can be switched off, and yearless syslog can be anchored to a year/UTC so it correlates with other sources. Settings persist locally |
| **Themes** | Dark and light, following your system setting by default |
| **Keyboard** | `⌘/Ctrl+Enter` investigate · `1–6` views · `/` filter · `j`/`k` step through findings · `c`/`b`/`u` set verdict · `Esc` close |

## AI second opinion (optional)

Signal's rules do the detecting. An AI model can act as a second analyst, but Signal treats its answer as one more piece of evidence to check:

- **Redacted by default.** Addresses, accounts, and hosts become pseudonyms before anything leaves the browser, and the answer is mapped back locally.
- **Least data.** By default only the lines behind findings are sent, along with the rule findings and your verdicts. You can opt into sending every line.
- **Every paragraph is checked.** ✓ cites lines that were sent and that contain the identifiers it names · ◐ names something the cited lines don't contain (including invented pseudonyms) · ✕ cites lines that were never sent · ○ makes a claim without a citation. Citations are clickable, and the checked answer goes into the Markdown report.

GitHub Pages is static and can't hold an API key, so the request goes through a small local helper:

```bash
pip install anthropic            # the official Anthropic Python SDK
```

```bash
ant auth login                   # browser sign-in to a Claude Console account; or export ANTHROPIC_API_KEY=...
```

```bash
python3 tools/ai_helper.py       # listens on 127.0.0.1:8766 only
```

The helper calls **Claude Opus 5.5** (`claude-opus-5-5`) through the Anthropic SDK at `high` effort, with the evidence in the user message and the instructions in the system prompt. Server-side refusal fallback is on (`fallbacks: "default"`): if the model declines a request, the API retries it on a suitable fallback model in the same call, and if the whole chain declines, Signal says so instead of showing an empty answer. `SIGNAL_MODEL` and `SIGNAL_EFFORT` override the model and effort. Credentials stay in your shell and are never sent to the page. The helper accepts only the GitHub Pages and local preview origins, caps request size, and doesn't log request contents. Requests are billed to your Anthropic account.

If Claude Code warns that its own `/login` is expiring or has ended, run `/login` before going on. Otherwise Claude Code can switch to the `ant auth login` sign-in without asking, which sends that conversation to your Console organization and bills it there. If your browser blocks a public page from calling localhost, run Signal locally (below).

## Timestamps, honestly

Events carry a *clock*. Zoned ISO 8601, web logs, epoch times, and anchored syslog are absolute. Yearless syslog and unzoned ISO are "local" and are only compared with each other. Signal never silently mixes them, so it can't build a false sequence from logs in different time zones.

## Run locally

It's a static site with no build step:

```bash
python3 -m http.server 8765 --bind 127.0.0.1
```

Then open <http://127.0.0.1:8765>.

## Releasing

There is no build step, but browsers cache modules. `index.html` holds an import map that pins every module and the stylesheet to one version, so a returning visitor never mixes old and new files. Run `tools/bump-version.sh` before pushing a release; a test fails if a module is missing from the map.

## Tests

The detection engine is plain ES modules with no dependencies, so it is tested directly in Node (≥ 20):

```bash
node --test tests/*.test.mjs
python3 -m unittest tests/test_ai_helper.py   # AI helper, with a fake Claude client: no network, no cost
```

The suite covers timestamp clocks, every parser, each scenario's expected findings and storylines, the query language, custom rules, Sigma import, redaction (no address or account may survive), indicators, report output, near misses, the printable report, and a 100,000-line performance run. Sliding windows use a two-pointer scan with running distinct counts, so dense logs stay linear: 100k lines parse and run all rules in about 0.35 s. GitHub Actions runs it on every push.

## Project layout

```
index.html        UI shell
css/app.css       styles
js/collect.js     how to get logs off your own computer; turns Windows XML into lines
js/parse.js       parsers → normalized events, timestamp clocks, IP context
js/rules.js       detection rules (data + logic), scoring, storyline correlation
js/sigma.js       Sigma rule compiler (YAML subset, modifiers, conditions)
js/query.js       query language (shared by the event filter and custom rules)
js/commands.js    commands to copy for response-plan steps
js/evidence.js    redaction and indicator extraction
js/report.js      Markdown / JSON export
js/cases.js       local case saving
js/navigator.js   ATT&CK Navigator layer export
js/route.js       links to examples and the Back button
js/practice.js    questions answered in the examples (kept in this browser)
js/replay.js      step-by-step replay of a storyline
js/plain.js       short answer, plain-English explanations, glossary
js/samples.js     training scenarios (synthetic; documentation and private IP ranges only)
js/app.js         workspace UI
tools/ai_helper.py  optional local AI helper (calls Claude via the anthropic SDK)
tools/bump-version.sh  cache-busting version bump
tests/            node:test suite
```

## Limits

I tested the Windows, Microsoft 365 and Okta imports with made-up events in the documented formats, not with real files yet.

Signal is a learning and triage tool, not a SIEM. Its rules are heuristics: NAT, shared hosts, missing logs, and unusual formats cause false positives and misses. A finding is a place to look, not proof of compromise.
