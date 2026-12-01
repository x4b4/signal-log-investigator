# Signal — Security Log Investigator

A static security log investigation demo for GitHub Pages. It analyzes SSH-style authentication logs in the browser and shows evidence for simple heuristic findings. The included data is synthetic.

Open `index.html`, or publish these files to GitHub Pages. To deploy in a new repository, upload the files to its root, then select **Settings → Pages → Deploy from a branch → main / (root)**. The site URL appears in Pages settings after deployment.

Use **Copy AI prompt** to prepare numbered log lines for an AI assistant. The site does not call an AI service itself. Review and sanitize the prompt before sharing it. AI output may be wrong; check claims against the cited lines.

This is a learning project, not a production security monitor. The failure threshold is adjustable and reports can be downloaded as text. Rules group failures across the entire supplied log, do not perform time-window correlation, and may miss other log formats. A match does not establish compromise.
