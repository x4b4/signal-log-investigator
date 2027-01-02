# Signal reference

Everything Signal reads, detects and exports. New here? Start with the [README](../README.md).

## Reading logs

### Parsers

- **Linux:** OpenSSH, sudo, account changes (useradd, usermod, passwd, cron, crontab) and iptables/UFW firewall. Also auditd, raw or enriched: the account comes from the SYSCALL record, EXECVE arguments are decoded from hex, plus logins and audit-rule changes. In `/var/log/syslog` and `/var/log/messages` it follows services starting, stopping and failing, and USB drives; other system messages are listed, not checked.
- **Web servers:** Apache and Nginx, Common and Combined formats, with or without the site's name first. Also JSON access logs from Caddy, Traefik and Nginx.
- **Apache and Nginx error logs:** wrong passwords and unknown accounts on pages the web server protects itself (basic authentication), also through syslog. They never record logins that worked, so check the access log too. Neither writes a time zone. If Nginx's text could name two addresses, the address is left out. Nginx pages are shown only for complete, unambiguous requests after the client and server fields; the original line remains available. Other messages are listed, not checked. Tested with made-up lines, not real files yet.
- **WordPress:** login form requests in website access logs. A `POST` to `wp-login.php` records a response, not whether a password was accepted. 302 means a redirect; 200, 401, 403 and 429 are not proof of a wrong password. Compare the site's actual [authentication success](https://developer.wordpress.org/reference/hooks/wp_login/) and [failure](https://developer.wordpress.org/reference/hooks/wp_login_failed/) audit records. Tested with made-up lines, not real files yet.
- **IIS, Windows Firewall and Amazon CloudFront:** logs whose `#Fields:` line names the columns, in any order. Without that line, the usual IIS and Windows Firewall columns are assumed. Lines starting with `#` that only describe the file aren't counted. IIS and CloudFront write UTC; the Windows Firewall writes local time. Tested with made-up lines, not real files yet.
- **Wrapped lines:** the systemd journal as JSON (`journalctl -o json`) and Docker's log files. Signal reads the line inside.
- **Windows Security events:** 4624, 4625, 4672, 4688, 4697, 4720, 4728, 4732, 4740, 4769 and 1102, and new services (7045) from the System log, as XML from Event Viewer or PowerShell, or in key=value form. Windows logging itself in is kept apart from people logging in.
- **Windows `.evtx` files:** the format Event Viewer saves by default, opened in your browser. Damaged events are counted and left out. Checked against two other readers with made-up files, not real ones yet.
- **Microsoft Defender:** what it found, what it did about it, and when it was switched off or told to skip something, as XML from Event Viewer (Applications and Services Logs, Microsoft, Windows, Windows Defender, Operational). Tested with made-up events, not real files yet.
- **Sysmon:** programs started and what started them, connections, address lookups, new files, startup entries and programs that look inside others, as XML from Event Viewer. It must be [installed first](https://learn.microsoft.com/sysinternals/downloads/sysmon). Tested with made-up events, not real files yet.
- **DNS servers:** which computer looked up which name, from Pi-hole, dnsmasq with `log-queries`, or BIND's query log. Tested with made-up lines, not real files yet.
- **Email servers:** logins, queued recipient deliveries and refusals, from Postfix and Dovecot. Queue IDs can be reused, so a proven authenticated submission, the same server and clock link the queue and refusal lines. Missing or incompatible context is not guessed. Other lines are listed, not checked. Tested with made-up lines, not real files yet.
- **Suricata and Snort:** alerts, name lookups, web requests and dropped traffic from Suricata's `eve.json`, and one-line alerts from either (`fast.log`), also through syslog. Other records are listed, not checked. Tested with made-up events, not real files yet.
- **Cisco routers and switches (IOS):** logins, changed settings, typed commands and access list matches, from a log server or `show logging`. Devices only record logins after `login on-failure log` and `login on-success log`, and commands after `archive`, `log config`, `logging enable` and `notify syslog`. Tested with made-up events, not real files yet.
- **Cisco firewalls (ASA):** VPN and admin logins, typed commands, new accounts, and blocked or allowed connections. Other messages are listed, not checked. Most ASAs write no time zone, so their times are only compared with each other. Tested with made-up events, not real files yet.
- **FortiGate:** VPN and admin logins, new accounts, changed settings, blocked or allowed connections, and attacks its IPS saw. Other messages are listed, not checked. If a login name was typed to fake another field, that field is left out. Tested with made-up events in Fortinet's documented format, not real files yet.
- **Palo Alto:** VPN (GlobalProtect) and admin logins, new accounts, changed settings, blocked or allowed connections, and attacks or spyware it saw, as syslog in the default format. VPN logins need PAN-OS 9.1 or newer. Traffic and threat records link to an earlier, unambiguous gateway connection only on the same recorded firewall serial, virtual system and kind of clock. Select VPN address assignment to inspect the original line. Equal-time, conflicting, reused or closed assignments are not treated as proof of a session, and missing records can leave uncertainty. Submitted, failed and commit records are shown as recorded actions. A successful edit only proves a candidate setting was saved; it does not prove the edit is active. Compare the running settings and commit history (see [PAN-OS documentation](https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/use-the-cli/commit-configuration-changes)). Times have no zone unless the log includes a valid, unambiguous high-resolution one. Cut, oversized or invalid-date records stay in unread lines rather than being guessed. Other messages are listed, not checked. Tested with made-up events, not real files yet.
- **pfSense and OPNsense:** blocked or allowed connections, and web page logins and saved settings, in either syslog style. A saved setting says which page changed, not what changed. pfSense also names new accounts. Open a firewall event to see the recorded rule number, tracker ID, interface and direction. Tested with made-up events, not real files yet.
- **MikroTik routers:** WinBox, web and SSH logins, VPN logins, new accounts, changed settings and firewall lines, as sent to a log server, saved on the router or copied from its screen. A firewall line never says whether it was let through, so Signal goes by a word like `drop` or `accept` in the rule's log prefix. New accounts are named only by versions that log the command or `user <name> added`. Without a date, order can't be checked. CEF isn't read. Tested with made-up lines, not real files yet.
- **OpenVPN servers:** logins, refused certificates, and the address each person was given inside the network, from the server's own log or syslog. A wrong password never names the account. OpenVPN writes `Peer Connection Initiated` even after a wrong password, so only a connection that was given an address counts as a login. Other messages are listed, not checked. Tested with made-up events, not real files yet.
- **fail2ban:** failed tries it noticed, and addresses it blocked and unblocked, from `fail2ban.log` or syslog. It repeats tries other logs already have, so they don't count as failed logins, and it never records logins that worked. Its times have no zone. Tested with made-up lines, not real files yet.
- **Home servers:** logins to Home Assistant, Nextcloud, Jellyfin, Vaultwarden, Synology and Proxmox. Home Assistant never records logins that worked, or which account was tried. Nextcloud records working logins and opened files only with its **Auditing / Logging** app on, in `audit.log`. Jellyfin and Proxmox leave the address out of working logins, so Signal can't tie one to earlier guesses. Behind a reverse proxy, every login can seem to come from the proxy. Other messages are listed, not checked. Tested with made-up lines, not real files yet.
- **PostgreSQL:** logins, refused connections, commands and errors, from lines that start the usual way, or as pgBadger or Amazon RDS set them. Addresses and logins that worked need `log_connections = on`, and commands need `log_statement`. Source and login context ends at a fatal error, disconnection or another connection; conflicting prefixes or clocks are not joined. A reused process number is not proof of the same connection. A statement records a request, not necessarily a successful or lasting result. A matching refusal is excluded from action findings; an unrefused request remains a lead, not proof of execution or copied rows ([PostgreSQL logging reference](https://www.postgresql.org/docs/current/runtime-config-logging.html)). Only the first line of a long command is checked. Tested with made-up lines, not real files yet.
- **MySQL and MariaDB:** the general log, and wrong passwords from the error log. MySQL can write `Connect` before it checks the password, so Signal counts a login only once that connection runs something. Commands are linked by connection number until it closes, is used again or the server restarts. Quoted table and column names are kept separate from SQL keywords, including names with commas or semicolons. The log doesn't say if a command worked, and a command with line breaks can imitate other lines ([MySQL general log reference](https://dev.mysql.com/doc/refman/8.4/en/query-log.html)). Tested with made-up lines, not real files yet.
- **JSON lines:** ECS-style and flat keys.
- **AWS CloudTrail:** console logins, access denials, IAM changes, logging changes, S3 and Secrets reads, and broad file, snapshot or network access grants.
- **AWS load balancers and VPC Flow Logs:** web requests from Application and Classic Load Balancers, with any recorded target and its HTTP status, and allowed or blocked connections from VPC Flow Logs in the default format, or any other if its heading line is there. Custom flow logs can expose recorded packet source and destination separately from interface addresses, plus source port and ingress/egress direction. These fields do not establish who owns an address or initiated a connection. Flow logs don't say who spoke first, so Signal tells answers apart by their port numbers and can be wrong. Invalid addresses or non-numeric/out-of-range ports go to unread lines; missing ports remain unknown and recorded zero is retained. When AWS reports SKIPDATA, the Answer and Coverage show a warning and link to the actual gap records. NODATA is not a gap. Tested with made-up lines, not real files yet.
- **Google Cloud audit logs:** denials, roles and service account keys, logging changes, secret and file reads, and broad file or network access grants. A list from `gcloud logging read --format=json` works as it is. Public object reads may be absent from audit logs. Tested with made-up events, not real files yet.
- **Kubernetes API audit** (`audit.k8s.io`): exec and attach with the command decoded, privileged pods, role bindings, secret reads and denials.
- **Okta System Log:** sign-ins, prompts sent, refused and approved, new devices, accounts and admin roles.
- **Microsoft 365 audit:** sign-ins, new security info, inbox rules, mail forwarding and file access.
- **Microsoft Entra:** sign-ins and audit events as JSON from the admin center, Microsoft Graph or Azure Monitor: refused prompts, blocked sign-ins, apps given access, new security info, users and roles. Sign-ins by apps themselves aren't read. Tested with made-up events, not real files yet.
- **Google Workspace:** login, app access, admin and Drive records as JSON from the [Admin SDK Reports API](https://developers.google.com/workspace/admin/reports/reference/rest/v1/activities/list). Pasted activity objects and JSON lines with multiple events keep each event separately. The spreadsheet from the Admin console isn't read. If an admin record does not clearly name the affected account, it stays an activity rather than blaming the administrator. Unspecified roles stay unknown. Tested with made-up events, not real files yet.
- **GitHub audit log:** the JSON export from an organization: code copied, made public or private, protections removed, keys and owners added. Addresses are only there if the organization records them. GitHub keeps copy (`git.clone`) records for seven days. Tested with made-up events, not real files yet.

### Files

Drop in several files at once, including `.zip`, `.tar.gz` and `.gz` files such as `auth.log.2.gz`, which are unpacked in your browser. AWS CloudTrail files work as downloaded (`{"Records":[…]}`, compressed or not), and so do Microsoft 365 audit CSVs and lists of JSON events. Anything it skips is named: files that are damaged, need a password, aren't text, or go over the shared 40 MB limit for one file selection. Bytes from discarded entries and extra decompression count too; ordinary members of an already-unpacked tar are counted once. Add fewer files at a time if needed. Separate selections are added in the order you chose them. Pasted multi-line exports are converted before adding files, so their records stay readable and separate. Event Viewer XML is read as standalone records, not as events embedded in other messages. JSON exports can include a leading byte-order mark or escaped Microsoft Graph metadata. Audit CSVs read only the named AuditData column; unread records retain their original text in an escaped form, never interpreted as separate log events. If CSV quoting breaks, subsequent ambiguous lines remain unread. Wait for reading to finish before investigating; changing the intake or opening a different case cancels pending files instead of adding them to the new context. A damaged tar header stops import at that entry; earlier complete files are kept. Tar header checks protect file labels and sizes, not log contents. The own-computer file chooser keeps your current logs and baseline if no usable new log lines are added or the selection exceeds 100,000 lines.

### Baselines

Paste logs from a period you trust, or choose **Add baseline files**. These use the same local file and archive reader (up to 40 MB per selection and 100,000 baseline lines), append only to the baseline, and never open a saved case. If no logs can be added or the line limit is exceeded, the previous baseline stays intact. Three rules then flag logins (account + source), privileged programs, and outbound destinations that never appear in them. Each comparison requires at least one recognized example of that kind in the baseline. Coverage shows which comparisons are active and how many baseline lines could not be read. Open **Review comparisons** to see whether each comparison has known examples or is off. Select a count to review and search its exact baseline lines, kept apart from current-case evidence. Expand **Review unread baseline lines** there to inspect or search those lines separately from the current logs. A missing or unreadable baseline is not evidence that activity is new. Two scenarios ship with one. Pasted current and baseline logs use the same separate limits, checked before analysis.

### Known-bad list

Paste addresses, IPv4 and IPv6 network ranges, websites or file hashes from a security warning or blocklist. Signal compares them with every line it could read and nothing leaves the browser. IPv4 prefixes /8–/32 and IPv6 /16–/128 are supported; wider or invalid ranges are skipped. Equivalent IPv6 ranges are grouped by their network address. Broken-up addresses such as `hxxp://bad[.]example` work, and so do tables. A website also covers the names under it, and a web address counts for its whole site. An address that was blocked, or that came in and never logged in, counts for less. Lines Signal couldn't read aren't compared. A match is a reason to look, not a step in a storyline. Coverage → List check shows each recognized entry (matched first), with direct links to the matching finding and exact evidence. Search long lists by the displayed entry or choose **Matched only**. No match means only that the entry was not found in readable lines; an inactive check says Not checked.

### Separate log inputs

Signal inserts a heading between separately added files, without naming them. It keeps each file's database connection numbers and column headings separate. Other recorded host/address evidence can still be investigated together. If you know rotated database logs came from the same server, combine them yourself before importing. The heading is kept in saved logs and JSON, but isn't counted as a log line or shown as evidence. Line numbers still refer to the combined text. For separately added inputs, Coverage lists read and unread counts by anonymous input number; select either count to review only that input's lines. The line inspector shows its input number, and Events supports exact `input:=2` filters. Inputs without any log lines are omitted; these are recorded separator numbers, not file names or device identities.

### Blind spots

The Simple view shows the first five lines Signal couldn't read, and says what to add instead when it recognizes the file. **Save unread lines** downloads all unread lines from the Answer page with the same private-details option, and you can keep case notes even if none of the lines are recognized. Search all unread lines by literal text or exact physical line number (`line:123`) or anonymous input (`input:2`), page through them, and click any line to confirm why it was not evaluated. Previous/Next match follows the full unread search across pages, separate from nearby original log lines; Show in unread matches returns to the matching page. Save matches includes all matching unread lines, with known names and addresses hidden by default. Original text is still available; review either copy before sharing. No unread lines are treated as findings automatically.

### Context

A new login source needs a strictly earlier login from the same account on the same timestamp clock. Equal-time, missing-time and incomparable clocks cannot establish which source came first.

Private, loopback, CGNAT, and documentation ranges are recognized, and confidence is lowered automatically for internal sources.

## Finding attacks

### Detections

Every ATT&CK tactic in the matrix has at least one rule.

- **Passwords and logins:** password guessing, password spraying, coordinated multi-source attacks, success after failures on one comparable clock (for SSH, recorded password failures followed by a password login on the same named machine, or two unnamed records in one input; other sign-in methods produce a separate review lead, not evidence of successful password guessing; for home servers, the same recorded app and device if both device names are known), files the same address and account opened after a guessed login (T1213), new MFA device registration, and logins from a source an account hasn't used before.
- **fail2ban:** addresses it blocked or let try 10 times or more (T1110), and an SSH login from an address the sshd jail had blocked earlier on the same named host and clock (T1078). A different jail or unknown host does not prove a connection; the block may have expired.
- **WordPress:** repeated login form requests (possible T1110) and a non-error plugin or theme change request after repeated login form requests and a redirect (possible T1505). The site, source and clock must match; anonymous sites in separate inputs do not match. These are review leads with exact request lines, not confirmed logins or installations. A routine administrator can produce the same pattern. WordPress saves some edits through `admin-ajax.php`, which the log can't distinguish.
- **PostgreSQL:** the password rules, server program requests (T1059), and table read (T1213) or deletion (T1485) requests in the same recorded session after a guessed login.
- **MySQL and MariaDB:** the same, except server program requests.
- **Web:** wordlist scanning, exploit patterns (traversal, SQLi, XSS, Log4Shell, command injection), request bursts, web shells (command-style parameters on uploaded scripts), and large transfers to one client on the same clock (T1041).
- **Network:** firewall port sweeps, outbound connections on reverse-shell/C2 ports, and data hidden in name lookups (T1071.004), with hex or base32 text shown decoded. Slow or short leaks can stay below its limit of 12 long names. From Suricata and Snort: top-priority alerts about an attack (T1190), and malware traffic between a private address and the internet (T1071). Every other alert is under Events.
- **Linux and hosts:** high-risk sudo commands, denied sudo, account creation and privilege grants, SSH keys added to an account (T1098.004) and then used from a new address (T1078.003), cron jobs that run downloaded, disguised, hidden or temporary files (T1053.003), sensitive file access, privileged activity outside configurable working hours, cryptocurrency miners (T1496), audit-system tampering (T1562.012), a firewall, log, antivirus or login-guarding service that stopped and stayed off (T1562.001), and logs or command history erased (T1070.002). Deleting old rotated logs doesn't count.
- **Moving and taking data:** one account reaching several hosts from inside the network (T1021), uploads with scp, rsync, rclone, curl or cloud CLIs (T1048), and archive staging (T1560.001).
- **Windows:** audit log clearing, deleted backups or recovery (T1490), weakened antivirus (T1562.001), hidden PowerShell, shown decoded (T1059.001), new scheduled tasks (T1053.005), services that run a script or a program from an odd folder (T1543.003), programs added to startup (T1547.001), and copied passwords (T1003). Also a document that starts a command (T1204.002), and anything Microsoft Defender found, which counts as more serious when no line says it was removed. The command rules need Windows to record program starts with their command lines (event 4688), or Sysmon. Service account tickets collected for cracking (Kerberoasting, T1558.003) need event 4769 from a domain controller.
- **Your own list:** any [known-bad](#known-bad-list) address, website or file you added (T1071, T1595 or T1204.002).
- **FortiGate:** logging switched off (T1562), accounts added, and attacks its IPS rated critical (T1190). The password and network rules work here too.
- **Palo Alto:** candidate log-forwarding deletions (T1562), candidate account edits (T1136), attacks rated critical (T1190), and spyware rated medium or higher that calls out (T1071). The password and network rules work here too.
- **pfSense:** accounts added (T1136). The password and network rules work here and for OPNsense.
- **MikroTik:** accounts added (T1136). The password and network rules work here too.
- **Cisco:** logging, an access list or sign-in protection removed (T1562), remote access opened to every address (T1562.004), and accounts added or changed. The password rules work here too.
- **AWS:** permission probing (T1580), logging disabled (T1562.008), root console login (T1078.004), broad S3 bucket and snapshot grants (T1537, possible), and security groups opened to any address (T1562.007). Successful anonymous object reads require the exact recorded provider, resource, region/account or project scope, and clock, with unknown accounts kept within one imported input. Failed reads are not downloads. Later full S3 blocks and Google grant removals are separate records, not proof of current privacy. Google authenticated-only grants are not anonymous access. Object-read logs may be incomplete. A bucket policy with a condition isn't judged, and neither is an account-wide setting. See [S3 public-access block](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html), [CloudTrail records](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) and [Google public-access prevention](https://docs.cloud.google.com/storage/docs/public-access-prevention). In VPC Flow Logs, a computer sending 100 MB or more to one outside address within an hour (T1048), not counting website answers. Exact duplicate records are counted once. Volume is combined only within a fully recorded AWS account and interface; an incomplete scope can count only as a single large record.
- **Email servers:** one account queueing 200 or more recipient deliveries on one server within an hour (T1496), not unique people or confirmed delivery. The password rules work here too.
- **Kubernetes:** commands run in pods (T1609), and privileged pods that can reach the host (T1611).
- **Okta and Microsoft Entra:** repeated refused prompts (T1621) are review leads. An actual following login needs the same provider, account, recorded app, input, source and clock, with strictly earlier refusals. An approval alone does not establish a completed session. A storyline also needs independent later suspicious activity on the same recorded account/provider/source/input/clock. This does not establish a person's identity or an exact session. See [Okta System Log](https://developer.okta.com/docs/reference/system-log-query/) and [Microsoft sign-in status](https://learn.microsoft.com/en-us/graph/api/resources/signinstatus?view=graph-rest-1.0).
- **Two places at once:** one account signs in from places at least 500 km apart, faster than a plane could fly (T1078.004). Needs UTC-comparable times and map positions, which Okta, Microsoft Entra and ECS-style JSON can record. Equal recorded times are a review lead, not an ordered attacker path; unknown-zone times cannot establish travel time. An address three or more accounts use counts for less: it may be a VPN.
- **Microsoft Entra:** an app given access to email, files or accounts (T1528), and the prompt checks listed under Okta.
- **Google Workspace:** two-step sign-in turned off (T1556.006), email sent on to an outside address (T1114.003), and an app given access to email, files or accounts (T1528).
- **GitHub:** five or more private repositories copied quickly (T1213.003), private code made public (T1567.001), protections removed (T1562.001), and keys added to a repository (T1098.004).
- **Microsoft 365:** email sent on to an outside address (T1114.003), and inbox rules that hide email (T1564.008).

### Correlation

Per-source storylines across ATT&CK tactics. Post-compromise activity on the same host is linked to the login that preceded it, and Signal says why it linked it.

### Identity hand-off

When an account created from one source is later used from another, both sources join one storyline, with a note saying which account carried it across.

### Web foothold

After an exploit request that succeeded, findings for a web service account (`www-data`, `jenkins`, `tomcat`…) shortly afterwards join the exploiting source's storyline, with a note saying why. For AWS, a recorded successful target response (not just a successful load-balancer response) is needed before later VPC activity at that address is linked. This is a lead, not proof the exploit worked. The Events inspector can filter by load balancer and target HTTP status.

### Planted key

When a key added to an account is later used from another address, both addresses join one storyline, along with what the account did next.

### Through the VPN

While OpenVPN lends someone an address, activity from that address is theirs in every log on the same clock. After a guessed VPN login, what that account did from there joins the storyline, along with accounts it added.

### Opened file

When a document starts a script that contacts an outside address, both join one storyline, with what the same account does on that computer afterwards. This needs Sysmon, which records the connection.

### Attacked, then calling out

When the network monitor saw an attack on a computer that wasn't blocked, and the same computer then calls out, both join the storyline of the last address that attacked it.

A login after guessing uses strictly earlier failed attempts and the actual successful login record. File order cannot change the account, response advice or timing.

### Account pivot

When an account whose password was guessed from outside is then used from an internal address, both sources become one storyline. Findings on the hosts it hopped to join as well.

### Near misses

Signal reruns the threshold rules one notch lower and lists what would have fired, naming the exact threshold responsible. Expand a near miss to review the original log lines before deciding. **View all matching lines** opens its exact evidence in Events, where you can filter, inspect, export and return to that near miss. Rechecking invalidates the old selection rather than showing new or unrelated lines. Reviewing or saving those lines does not lower the threshold or make it a finding. Long previews offer a full download with known names and addresses hidden by default. One click lowers the threshold. In the stolen-credentials scenario this is how you notice the attacker's two failed logins before success.

### Hunt

Eight guided hunts for when no rule fired: rare user agents, accounts used from many places, sources touching many accounts, rare privileged programs, downloads from a shell, beaconing (timer-like outbound connections, scored within one recorded clock; its links open the exact supporting lines), rare cloud API calls, and hosts that went quiet. Each states its hypothesis, method, and innocent explanations. Every once-only cloud call, account used from several sources, and source touching three or more accounts is available, including later pages of long hunt results. Every result opens only its original supporting lines, which you can narrow or export and return to the hunt without losing the lead. When some hunts have leads, **Only leads** hides the empty questions until you turn it off; the count shows what is hidden. A lack of leads is not proof that nothing happened.

### ATT&CK coverage

A matrix of every technique the active rules (built-in, custom, Sigma) can detect, grouped by tactic. Techniques that fired are highlighted with their finding count. Select one to review just its findings; the search uses an exact technique ID (for example, `technique:=T1110.001`). Official technique links remain inside the findings. Tactics with no rule are named as gaps.

### Tuning

Every threshold is adjustable, rules can be switched off, and yearless syslog can be anchored to a year/UTC so it correlates with other sources. Settings persist locally.

## Investigating

### Workspace

Overview (storylines, activity histogram, top findings, case notes). Switch the activity chart between UTC, local dated and yearless timestamps when present; select a bar to see exactly its events. Select the count without a known timestamp to review those recognized events separately; unread lines remain under Coverage. Select a parser or timestamp group there to see its exact events. The other views: Findings by severity and review status (the Simple view names each one in a plain sentence), with multiword search by title, sentence, entity or technique (every word must match the same finding; raw logs and notes are not searched); Events table with a query language (an exact entity scope offers **Open source/account/host**, keeping the event query intact); Sources, accounts and hosts ranked by risk (findings marked benign do not add to the score; their evidence stays accessible). Select a table heading to sort it by name, risk, events or findings, with each table independent. Select its event count to see the exact recorded events; Back to entities restores the table filters and order. Select a nonzero finding count to open that entity’s exact findings first, including those reviewed as benign. The lists have independent pages of up to 200 matching entries in each group, a **Risk only** list filter (positive current finding score, relationship map unchanged) and **Clear filters** to restore every entity group without changing the investigation, linked entities and exact event filters (timelines keep UTC, unzoned, yearless and untimed logs separate); Coverage. **Priority review** lists only unreviewed high and critical findings (Important and Urgent in Simple view). **View evidence** opens the exact union of lines from the filtered findings, without duplicates. Narrow or export the selection in Events; Back to findings restores the original filters. Reviewing a finding does not silently expand the selected lines, and a rerun can only retain the same raw lines still supporting those findings. **Clear filters** restores all findings and clears the search without changing any reviews, notes or event filters.

### Pivots

Every finding answers the questions an analyst would ask next, straight from the case: *Did this source ever log in? What else did it do? Where else did this account log in from? What privileged activity did it perform? Were accounts changed? What happened next in the logs?* Open matching events in one click. These questions use the exact recorded account or address (including its spelling and punctuation) and open matches across the whole case. The next-event question compares only timestamps on the same clock (including whether the year is known) and links to the exact next recorded line. It does not assume that the absence of a later event means activity stopped.

### What happened, and what to do

Signal only infers a follow-on event or a handoff to another source when all relevant evidence has a comparable known clock. Each storyline links evidence to every step. Open the full proof in a replay, then use **Back to replay** to return to that exact paused step; a different analysis or a removed storyline clears the return. If all timestamps use one known clock, the steps are oldest first. If timestamps are mixed or unknown, both views list findings by importance without a duration, path or replay. The original times remain on their evidence lines. Below it, a draft response plan in four phases (preserve evidence, contain, remove what the attacker left, recover) built from the evidence: which addresses to block or isolate, which accounts to reset, which hosts to rebuild, where logging needs restoring. Steps for Linux, Windows, Cisco, AWS, Microsoft and Kubernetes have a **Show command** you can copy. Signal never runs anything, and shows no command when a name in the log looks unusual. Use **Proof** on any evidence-based step in Simple or Expert view to open its supporting findings; multiple citations are grouped, with none omitted. Completed response steps are saved with the case and exported to the Markdown report. If the plan changes, Signal keeps checkmarks only for matching actions, not old list positions; older saves need those steps reviewed again.

### Check newer logs

The last step of the plan opens the start page with the attacker's outside addresses, and any website their commands contacted, on your [known-bad list](#known-bad-list). Add logs from after the attack to see if they came back. Remove a site you use yourself before you start. Accounts and inside addresses aren't on the list.

### Password guessing that went nowhere

When strangers only guessed passwords, and none of their addresses logged in, the short answer says so. It names who did log in, so you can check them. Four or more findings from one rule share a row; open it to see them all.

### Who logged in

The Simple view groups successful login records by exact account name, including an unknown-account group. Select a row to open only its successful logins from all recorded addresses. **Flagged** counts the login records a finding of "worth checking" or higher points at directly. Earlier logins included only as context are not flagged; the full proof remains in the finding. **Ask the owner** has a question to read out to them, about up to three distinct flagged login records, prioritizing different sources and hosts. Each question links to its exact line; the panel says how many other lines still need checking and labels unknown year or time zone.

### Stop it next time

Up to three safeguards for each storyline, picked from its most serious findings and linked to them, such as turning off password logins or keeping a backup out of reach. They make a repeat harder, not impossible. Where the evidence identifies the relevant system, **Show checks** offers read-only commands for SSH, Windows LSA, email policies or S3. The logs cannot establish live settings, approved access or recovery access; review changes with the system owner. Findings you mark benign are left out. The report lists them too. Open a finding for its own applicable safeguard, even if no storyline formed. Undecided findings label it conditional; harmless findings show no safeguard.

### The path

The Simple view draws each storyline as a path: the addresses, accounts and computers used, in order, and what was done at each. Click a place to see its history, or a step to see its proof. Failed attempts are left out. If the times come from clocks that can't be compared, no path is drawn.

When a guessed password or a worn-down sign-in prompt worked, a line under the path says how long that took and how long activity went on after it. It's left out if something had already happened inside before that login. The attacker may have started earlier, or stayed longer, than the logs show.

### Replay

Press **Replay it** on a storyline with comparable timestamps to watch the attack one step at a time: when it happened, how long after the last step, what it means, and the log lines behind it. Pause it, step with the arrow keys, or jump to any step. It ends at the response plan. If your device asks for less motion, it waits for you to press Next.

### Relationship map

Sources → accounts → hosts, with links colored by recorded success, failure, both, or other/unknown only, and sized by event count. Select a link to see just its exact matching events (source/account links count authentication only). The link label includes other or unknown outcomes without treating them as successes or failures. Nodes grow with risk; select one to open it. Select an activity count inside an open source, account or host to see only that entity’s exact event type in Events. Related entities are ranked by shared event count; search or page through large relationship lists to see every recorded name. Select a name to open the entity, or its count to see only the lines that record both entities. Search and page through long entity finding lists; returning from a finding keeps the search and page. Page through a long timeline within each clock, or select its event count to open every matching line for that entity and clock. Select a timeline line to see its exact event table row; **Back to timeline** restores the clock pages, order and line focus. **Open source/account/host** returns to the entity. Select **Last first** to see the end of each clock’s events (or latest imported lines when no timestamp is known).

### Event inspector

Expert Events let you select an event type to narrow the current text, time and evidence filters without replacing them. An exact type filter already applied is shown as plain text. Expert Events include a clickable Host column when the matching logs record a host; the column stays in place across pages and does not invent missing host names. Use **Last lines first** to reverse imported line order without mixing timestamp clocks. Use **Line #** and **Go** to jump to a physical line anywhere in the import; unread lines open directly in the inspector. Click any line number to see exactly how Signal parsed it (type, fields, timestamp clock, parser) and which findings use it. Open a finding under **Used as evidence by**, then choose **Back to line** to return to that exact inspected line and its match position. The original line labels the time, addresses, account and other parts Signal read; a part stays unlabeled if its place in the line isn't certain. Unparsed lines say so plainly. Previous and Next line show nearby nonblank input, even when Signal could not read it. In filtered or reversed Events, Previous and Next match follow the full matching list across pages; Show in matches keeps the filter and opens the right page. Select a parsed field to filter events for that exact value. Account, host and source links use the recorded spelling, matching the entity group; a manual `:=` search can still ignore case. When inspecting a match in a filtered view, the field narrows the current results without clearing its text, time or evidence filters. **Related findings** show how many exact supporting lines they share, not their total proof count. **View evidence in Events** opens only that finding's supporting log lines, across every page; **5 min before/after** opens the surrounding events on the same clock when all evidence has comparable timestamps. This includes context, not additional proof. **Back to finding** reopens the original finding without clearing either view. **Evidence only** in Events shows the combined evidence from every finding without duplicate rows; clear the evidence filter to see the rest. A line opens its strongest finding that is not marked harmless. When all findings using the line are harmless, the warning stripe is replaced by a neutral link to the original finding; it stays in the evidence selection. **Save evidence…** downloads only that finding’s numbered lines, with names and addresses hidden by default. Uncheck that option for the exact original text. Review either file before sharing.

### Commands in plain English

A finding, and a single line, says what each recorded command does. It covers common Linux and Windows commands, encoded PowerShell and commands sent to a web shell. If Signal doesn't know every part of a command, it leaves the command unexplained. A logged command may still have failed.

### Timeline

Click any bar in the activity histogram to filter the event table to that time slice. **Clear filters** removes text, time and evidence filters together, keeping the chosen line order. Page through all matching events, 250 at a time. Evidence links jump directly to the right page and clear filters so the selected line and nearby events can be seen.

### Triage checklist

Six steps on the Overview that check themselves off as you work: read the blind spots, decide every critical and high finding, look at near misses, pivot through raw events, write down what happened, save or export. Saving here or downloading a case file or text report completes the last step; partial exports and opening a print dialog do not. Changing a case name, notes, decision, response step or rechecking the logs clears the saved step. Browsers that support leaving-page warnings may ask before a reload or navigation discards an unsaved investigation; save the case first. Checking newer logs warns if the current work is unsaved, even when an earlier version of the case was saved. Each open step links to where you do it. The critical/high step opens Priority review and the first unreviewed finding; Next or j stays in that queue. Choosing a verdict keeps your place beside the reasoning. **Next to review** opens the next matching unreviewed finding, keeping the current search and priority filter.

### Query language

In the Simple view, words also match the type and the sentence shown, so `failed login` works, and matches are marked. In the Expert view and in rules, words match only the raw line. Use `raw:"failed password"` to search the original text in either view. Open a matching line to see the matching words in its original text (and the displayed explanation in Simple view).

`src:203.0.113.42 user:=deploy cat:auth -type:web status:>=400 "free text"`: `field:` substring, `field:=` exact (ignores case), `field:==` exact (case-sensitive), `>`/`<` numeric, `-` negates. Fields: `raw` `src` `user` `type` `cat` `outcome` `host` `parser` `status` `path` `port` `cmd` `agent` `method` `event` `line` `dst` `action` `service` `dnsname` `dnstype` `alertname` `alertclass` `alertpriority` `alertseverity` `firewallpolicy` `paloconfigresult` `palorule` `paloapp` `paloserial` `palovsys` `palofromzone` `palotozone` `pfrule` `pftracker` `pfinterface` `pfdirection` `routeraccess` `substatus` `winstatus` `edgelocation` `edgeresult` `edgeresponse` `edgedetail` `mailqueue` `mailsubmission` `dbsession` `flowstatus` `awsinterface` `awssourceport` `awspacketsrc` `awspacketdst` `awsdirection` `targetstatus` `loadbalancer` `clock` (one of `abs`, `dated-local`, `yearless`, `untimed`). DNS name and record type appear in Events; selecting the inspector fields filters by exact parsed value, keeping existing scopes. Name matches include lookups and blocks, not routine replies; record type matches only events that record it, including Suricata lookups. Network monitor alert names, classifications and recorded numeric priorities work the same way, e.g. `alertpriority:=1`. An unnamed alert does not match a name filter. FortiGate IPS alerts support the same exact name filter and their own recorded severity (e.g. `alertseverity:=critical`, not a numeric priority). FortiGate traffic supports `firewallpolicy:=7`. Palo Alto configuration results are clickable exact filters; the configuration command also supports `cmd:`. Palo Alto traffic and threat records support clickable firewall rule, application, serial, virtual system and source/destination zone fields. Combine them to trace a single firewall and rule across its traffic and alerts. A zone name or rule alone does not identify the device. VPC Flow Logs support exact packet-source, packet-destination, source-port and flow-direction filters when recorded. The ordinary `src:` and `dst:` fields remain the interface-record addresses, not inferred original traffic ownership. pfSense/OPNsense traffic supports exact rule, tracker, interface and direction filters, e.g. `pftracker:=1766400112` or `pfinterface:=igb0`. These recorded values may repeat on other devices; combine them with a host filter when tracing one firewall. Direction is relative to the recorded interface, not proof that traffic was internet-bound. MikroTik login and logout events with a recorded access channel can be narrowed by selecting Access via (e.g. `routeraccess:=winbox`); this does not infer a channel for VPN sessions. IIS response substatus and Win32 status, and CloudFront edge location/result/response/detail, are exact clickable fields when recorded. Explicit zero differs from a missing field; HTTP 000 is not treated as success. Mail queue ID is the recorded identifier; selecting Submission line isolates one proven queue instance rather than every reuse of its ID. For PostgreSQL, Authorization line filters one recorded login and its session by the physical line number in this import, not by a reusable process number.

### Keyboard

`⌘/Ctrl+Enter` investigate · `1–6` views · `/` filter · `j`/`k` step through findings · `c`/`b`/`u` set verdict · `Esc` close.

## Your own rules

### Custom rules

Write your own detection in the Rules view: *count events matching a query, grouped by source/account/host, ≥ N within W minutes*, with a severity, tactic, and ATT&CK ID. Matches preview live as you type.

### Sigma import

Paste a [Sigma](https://sigmahq.io) rule and Signal compiles it: field modifiers (`contains`, `startswith`, `endswith`, `re`, `all`), keyword lists, and `and`/`or`/`not`/`1 of`/`all of` conditions. Severity, ATT&CK technique, tactic, and false positives come from the rule's `level`, `tags`, and `falsepositives`. Signal shows how each Sigma field was mapped onto its events and previews matches before you import. Aggregation conditions are rejected with an explanation instead of being silently ignored. Numeric modifiers (`gt`, `gte`, `lt`, `lte`) are supported, and an unsupported modifier is an error rather than a silent mismatch.

### Sigma export

Any query-based custom rule exports to Sigma YAML (copy or download), with field mapping, a filter block for negated terms, and a separate `event_count` correlation rule when the rule has a threshold or window. Whatever Sigma can't express is listed. Exported rules re-import and select the same events; a test checks this on every scenario.

### Detection lab

Every rule (built-in, custom, Sigma) runs against all training scenarios, shown as a matrix with the harmless scenario as the false-positive column and a verdict per rule. Drafts preview their training-data hits as you type. **Needs review** shows rules that errored, fired on harmless activity, or did not fire in any attack example. These are leads for checking the rule or adding missing test data, not proof of a broken rule.

## Saving and sharing

### Exports

**Copy summary** previews the short answer with recognized private details hidden by default. Uncheck the option for original text. Review before copying; if the clipboard is unavailable, copy the selected preview manually.

Export captures the analyzed case when you open the chooser, including its reviews and any selected lines. A desktop recheck cannot quietly replace that snapshot. Saved cases also keep the analyzed logs, not a later uninvestigated intake draft. A printable report, a one-page picture (.png) of the answer and the path, a Markdown report, a JSON case file (re-open it by adding that file alone; mixed imports skip case files and keep ordinary logs), and an indicator list. Marking a finding harmless removes it from the working attack path and response plan; the raw evidence and review stay inspectable. Checked response steps survive only if the same action and proof still apply. Share reports omit harmless findings unless included as review context; the indicator list always excludes them. JSON case files keep all review decisions, restoring them only when exact evidence still matches; older or redacted files require a fresh review, with analyst notes kept. Original JSON case files can optionally include the exact analyzed baseline and known-bad list for rechecking those findings. This option is off by default because those inputs may contain private details; redacted copies never include them. Reopened files use your current detection settings and do not install rules or change settings. Reports label UTC, unzoned and yearless times separately; findings with mixed or unknown clocks show separate windows and no inferred chronology. Optional **redaction** replaces recognized IPs, accounts, hosts and email addresses with stable pseudonyms (`ip-1`, `user-2`), including sender and recipient addresses found only in raw or unread log lines. Redacted exports also replace the case title and download filename with generic names. Explicitly labeled credential values (such as password, API key or access token assignments and Bearer/Basic authorization) also become aliases and are not restored in an AI answer. Unlabeled, unusual or encoded secrets may remain; review every export before sharing. A CSV event timeline has one row per event with the findings and verdicts it supports. Cases with separate log inputs include their anonymous input number next to the physical line number, even in filtered or redacted exports. From filtered Events, Export offers a CSV of just the matches across all pages; More formats → Matching log lines saves the same selection as numbered original text (.txt). Review raw exports before sharing, even when redacted. Real UTC times and unzoned or yearless local times have separate columns and clock groups, each sorted independently; unknown times come last. Spreadsheet headers, physical line numbers, parsed times and generated review labels stay exact in redacted copies. It defuses spreadsheet formulas, because log text is attacker-controlled. A printable report opens the print dialog, so you can save it as a PDF. Text and printable reports show read/unread counts by anonymous input when several inputs are present. Their unread-line preview is limited to 200 lines; the report says how many it leaves out. Save unread lines or export a JSON case file for the rest. The JSON case file also includes full input counts and each event’s input number for multi-input cases, with no filenames. The text report shows the first 200 input groups if there are more. Redaction applies to every format.

### Indicators

Addresses, URLs, dropped files, accounts of interest, and user agents pulled from findings you haven't marked benign. Select an indicator to see its exact supporting log lines in Events. Browse longer groups 50 at a time; Copy all and export still include every indicator, not only the displayed pages.

### ATT&CK Navigator

Export a case as a layer for [MITRE's ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), a free map of attack techniques. Each technique Signal found is colored by severity, with the log lines and your verdicts in its comment. **Download this map** in Coverage adds what Signal checked without finding and what it didn't check. Layers use ATT&CK 18 names.

### Solving an example yourself

Pick a kind of log above the examples to see just those, easiest first. Once you have solved a case, **Unsolved only** hides completed cases in the selected kind or difficulty without changing your progress. Tick **Hide the answer until I solve it** above the examples, or press **Solve it yourself** under an example's questions. You get only the log lines and the questions, and no rules run until you press **See what Signal found**. Use **Retry questions** to start just that example's questions over without clearing other practice progress. **Continue practice** opens a partially answered example first, or the easiest unfinished example if none are underway, and takes you to its first unanswered question. Continue and Next stay in the chosen kind of log; choose All logs to practice across kinds.

### Links to examples

Each example has its own address, like [`#example=breach`](https://x4b4.github.io/signal-log-investigator/#example=breach), and a Copy link button. Add `&replay` to [play the attack](https://x4b4.github.io/signal-log-investigator/#example=breach&replay) as soon as it opens, or press **Copy step link** in a replay to share one exact moment. Scrolling a long step pauses playback so you can read its evidence; **Play** resumes it, and the next step starts at the top. Copy link while solving an example shares a `&solve` link that opens with findings hidden, even if the recipient normally shows answers. Reloading keeps that visit’s choice until you reveal the findings. Back and Forward move between the start page and the open case. Links name only public examples, practice mode or a replay step, never your own logs.

### Saved cases

Opt-in. Save a case with its verdicts and notes to this browser and resume it from the start screen. Filter saved cases by name or **Needs review**, based on findings with unfinished or unverified decisions when saved; the search never reads log or note text. Press Enter to open a single match, or use Up/Down and Home/End on the results; Escape returns to the search. A case with no saved findings is not proof of safety. Starting a new investigation saves separately; reopening a saved case lets you update it. Choose **Save copy** to save your current notes and decisions in a separate case, keep the original unchanged, and continue working on the copy. If the saved case was changed or removed after you opened it, Save case will not overwrite that version or restore a deleted case. Save copy keeps the current work under a new ID; the saved list refreshes when another tab changes it. Rechecking after a settings change keeps decisions only when their exact evidence and finding details still match. Newly saved cases also check this on reopening; older case files without saved proof need their decisions checked again. Changed or removed findings no longer count as reviewed, but your reasoning is kept.

### Themes

Dark and light, following your system setting by default.

## Timestamps, honestly

Events carry a *clock*. Zoned ISO 8601, web logs, epoch times, and anchored syslog are absolute. Yearless syslog and dated but unzoned ISO have separate clocks. Shared threshold windows (password guessing, port sweeps, timed custom rules) keep them separate, as does sign-in prompt evidence. Untimed events cannot establish these windows. Common ISO and web-access dates that are impossible, or incomplete ISO time-zone suffixes, are left untimed or unread, rather than shifted to a different date.

## Desktop version

- **It asks every time you start it.** It reads only what you ticked, after you press Allow. Each log has an "Exactly what it reads" line.
- **It only reads.** It doesn't change your logs or ask for your password.
- **Nothing leaves your computer.** The page is blocked from contacting the internet. Logs are kept only if you press Save case.
- **It can keep checking.** "Check every 10 minutes" tells you when something new shows up, until you press Stop or close it. If a check cannot replace the open data (for example, while you type or when no records are returned), Signal labels the previous scan rather than treating it as current.
- **Locked logs.** On Windows, right-click `Start-Signal.bat` and pick **Run as administrator**. On Linux, your account may need to be in the `adm` or `systemd-journal` group. Signal says so when it can't read a log, or can read only part of it.
- **Days.** The day choice applies to system log tools. Plain log files use the newest saved lines and can contain older entries.

## AI second opinion (optional)

Signal's rules do the detecting. An AI model can act as a second analyst, but Signal treats its answer as one more piece of evidence to check:

- **Redacted by default.** Addresses, accounts, and hosts become pseudonyms before anything leaves the browser, and the answer is mapped back locally.
- **Least data.** By default only the lines behind findings are sent, along with the rule findings and your verdicts. You can opt into sending every line. The helper receives up to 2,000 lines, each capped at 2,000 characters, with up to 8,000 characters of rule context; shortened lines are marked and only transmitted text is checked.
- **Every paragraph is checked.** ✓ checks cited lines and recognized identifiers, not reasoning · ◐ names something absent from the cited lines (including invented IPs, emails or pseudonyms) · ✕ invalid or unsent line/range · ○ uncited prose, even short claims. Entire ranges must be verifiable; malformed, reversed or oversized ranges are never truncated into a green check. Only cited lines actually sent to the helper are clickable. Changing logs, checks or verdicts clears the old opinion and ignores delayed replies, so the Markdown report cannot attach old citations to new evidence.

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

If Claude Code warns that its own `/login` is expiring or has ended, run `/login` before going on. Otherwise Claude Code can switch to the `ant auth login` sign-in without asking, which sends that conversation to your Console organization and bills it there. If your browser blocks a public page from calling localhost, [run Signal locally](../README.md#run-and-test-it).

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
sw.js             keeps a copy of the page so it opens offline
js/archive.js     opens .zip, .tar.gz and .gz files
js/collect.js     how to get logs off your own computer; turns Windows XML into lines
js/recognize.js   names the kinds of log you pasted, before you press Investigate
js/evtx.js        opens Windows .evtx files
js/parse.js       parsers → normalized events, timestamp clocks, IP context
js/rules.js       detection rules (data + logic), scoring, storyline correlation
js/sigma.js       Sigma rule compiler (YAML subset, modifiers, conditions)
js/query.js       query language (shared by the event filter and custom rules)
js/commands.js    commands to copy for response-plan steps
js/explain.js     what a recorded command does
js/evidence.js    redaction and indicator extraction
js/report.js      Markdown / JSON export
js/cases.js       local case saving
js/navigator.js   ATT&CK Navigator layer export
js/logins.js      who logged in, for the Simple view
js/lineparts.js   labels on the parts of a log line
js/picture.js     The answer, path and steps as a PNG
js/route.js       links to examples and the Back button
js/practice.js    kinds of example, and questions answered in them (kept in this browser)
js/path.js        the path an attack took
js/replay.js      step-by-step replay of a storyline
js/plain.js       short answer, plain-English explanations, glossary
js/samples.js     training scenarios (synthetic; documentation and private IP ranges only)
js/app.js         workspace UI
tools/ai_helper.py  optional local AI helper (calls Claude via the anthropic SDK)
tools/bump-version.sh  cache-busting version bump
tests/            node:test suite
```
