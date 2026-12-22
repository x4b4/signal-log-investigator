#!/bin/sh
# Bump the cache-busting version in index.html (import map + stylesheet) and rebuild the module list.
cd "$(dirname "$0")/.." && python3 - <<'PY'
import os, re, json
h = open('index.html').read()
v = str(int(re.search(r'app\.css\?v=(\d+)', h).group(1)) + 1)
mods = sorted(f for f in os.listdir('js') if f.endswith('.js'))
imap = json.dumps({"imports": {f"./js/{m}": f"./js/{m}?v={v}" for m in mods}})
h = re.sub(r'app\.css\?v=\d+', f'app.css?v={v}', h)
h = re.sub(r'<script type="importmap">.*?</script>', f'<script type="importmap">{imap}</script>', h, flags=re.S)
open('index.html', 'w').write(h); print('version', v)
PY
