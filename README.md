# Signal — Security Log Investigator

A static security log investigation demo for GitHub Pages. It analyzes SSH-style authentication logs in the browser and shows evidence for simple heuristic findings. The included data is synthetic.

Open `index.html`, or publish these files to GitHub Pages. To deploy in a new repository, upload the files to its root, then select **Settings → Pages → Deploy from a branch → main / (root)**. The site URL appears in Pages settings after deployment.

Use **Copy AI prompt** to prepare numbered log lines for an AI assistant. The site does not call an AI service itself. Review and sanitize the prompt before sharing it. AI output may be wrong; check claims against the cited lines.

This is a learning project, not a production security monitor. The default rule flags 3 failures within 5 minutes automatically. You can adjust the threshold in Detection settings and reports can be downloaded as text. Rules detect failures within a configurable time window and display event and timestamp coverage. ISO 8601 timestamps require a time zone. Yearless syslog timestamps are compared within one assumed year, so events across New Year are not correlated. The rules may miss other log formats. A match does not establish compromise.
