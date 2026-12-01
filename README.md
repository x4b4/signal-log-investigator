# Signal — security investigation workspace

A browser-based learning project for reviewing security events. Paste or upload logs, analyze patterns, select a source to inspect its timeline, add notes, and download a text report. No server is needed for the rules. This is not a production SIEM or proof of compromise.

## Formats and detection

Signal recognizes common SSH authentication messages and sudo command entries with syslog or ISO 8601 timestamps, Common/Combined web access logs, and firewall deny entries containing `SRC=`. The coverage panel shows unrecognized lines. SSH failure bursts, success following failures, multiple accounts from a source, multiple sources targeting one account, and web request bursts use the selected time window. Web bursts use a fixed 20-request threshold. Firewall denies and sudo entries provide context. Rules are heuristics, and timestamps, formats, NAT, and incomplete logs can cause false positives or misses. Yearless syslog is treated as one assumed year and cannot correlate across New Year. Source timelines are sorted only when timestamp types can be compared. Commands without a source address are not automatically linked to a source.

## Optional AI analysis

GitHub Pages is static and cannot safely store an API key. To use the AI summary, download `ai_helper.py`, set `OPENAI_API_KEY` in your shell, and run `python3 ai_helper.py` on your own computer (Python 3.9+). Set `OPENAI_MODEL` to override the default `gpt-4.1-mini`. With the helper running, open the GitHub Pages site and click **Generate AI summary** after analyzing. The local helper sends the numbered logs to OpenAI; requests can incur charges. Sanitize logs first. The helper binds to localhost, accepts only the site or local preview origins, and reads the key from the environment. Do not expose it to the network.

The app checks whether cited line numbers exist, not whether they support the AI's claims. Verify every claim and citation. A browser may block requests from a public page to a localhost service; if so, serve the project locally with `python3 -m http.server 8765 --bind 127.0.0.1` and open `http://127.0.0.1:8765`.
