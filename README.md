# ✳ Signal: find out what happened in your logs

[![tests](https://github.com/x4b4/signal-log-investigator/actions/workflows/test.yml/badge.svg)](https://github.com/x4b4/signal-log-investigator/actions/workflows/test.yml)

**[Try it here](https://x4b4.github.io/signal-log-investigator/)** and press **Show me an example**.

![Signal's short answer for an example case: this looks like a break-in, what to do first, and the path the attacker took](docs/screenshot.jpg)

Computers write down what happens on them in logs. Signal reads those logs and answers three questions: did something bad happen, what exactly happened, and what should you do now?

## What makes it different

- **It shows the proof.** Every finding links to the exact log lines behind it.
- **You decide.** Signal gives the innocent explanations too, and the report records your decision.
- **It's honest about what it can't see.** It lists every line it couldn't read. "Nothing found" is never treated as proof that nothing happened.
- **Your logs stay private.** It all runs in your browser, with no server or tracking. After your first visit, it opens without internet too.

## What it can do

- **Read** Linux, Windows (`.evtx` files, Microsoft Defender and Sysmon too), web server (IIS, CloudFront, AWS load balancers, WordPress logins, and Apache and Nginx error logs too), firewall, DNS, email server (Postfix and Dovecot), Cisco, FortiGate, Palo Alto, pfSense, OPNsense, MikroTik, OpenVPN, fail2ban, Suricata and Snort logs, home servers (Home Assistant, Nextcloud, Jellyfin, Vaultwarden, Synology and Proxmox), PostgreSQL and MySQL databases, plus AWS (VPC Flow Logs too), Google Cloud, Kubernetes, Okta, Google Workspace, Microsoft 365, Microsoft Entra and GitHub.
- **Spot** break-ins from the first password guess to data leaving, each mapped to [MITRE ATT&CK](https://attack.mitre.org/).
- **Check** the logs against a list of known-bad addresses from a security warning.
- **Explain** the attack, and the commands used, in plain English. Replay it step by step, draft a response plan, and see how to stop it next time.
- **Dig deeper** in the Expert view: guided hunts with search for long lead lists, relationship maps, your own rules, and Sigma import and export.
- **Share** a short summary or a picture of the attack, or export a full report or spreadsheet. Names and addresses can be hidden.
- **Practice** on made-up cases, from beginner to advanced. Hide the answer and solve them yourself.

The [reference](docs/REFERENCE.md) covers every log format, rule and export.

## Check your own computer

A website can't open the logs on your computer, so there's a desktop version that can. It needs only [Python 3](https://www.python.org/downloads/).

1. Choose **Code**, then **Download ZIP**, and unzip it.
2. Open `Start-Signal.command` on a Mac or `Start-Signal.bat` on Windows. On Linux, run `python3 signal_desktop.py`.
3. Tick the logs it may read and press **Allow and scan**.

It asks every time, only reads, and sends nothing over the internet. If a log is locked, see [locked logs](docs/REFERENCE.md#desktop-version).

## AI second opinion (optional)

Off unless you set it up. A Claude model can review the evidence, with names and addresses hidden by default. Signal checks its citations against the log lines. [How to set it up](docs/REFERENCE.md#ai-second-opinion-optional).

## Run and test it

Plain HTML, CSS and JavaScript, with no build step and no dependencies.

```bash
python3 -m http.server 8765 --bind 127.0.0.1   # then open http://127.0.0.1:8765
npm test                                       # needs Node 20+ and Python 3
```

[How the code is laid out](docs/REFERENCE.md#project-layout).

## Limits

Signal is for learning and first checks, not a replacement for a SIEM, the tool security teams use to watch logs around the clock. It can miss things and be wrong: a finding is a place to look, not proof of a break-in. The Windows, Defender, Sysmon, IIS, CloudFront, AWS load balancer, VPC Flow Logs, WordPress, DNS, email server, Cisco, FortiGate, Palo Alto, pfSense, OPNsense, MikroTik, OpenVPN, fail2ban, Suricata, Snort, home server, PostgreSQL, MySQL, Google Cloud, Google Workspace, Microsoft 365, Entra, Okta and GitHub imports were tested with made-up events in the documented formats, not with real files yet.
