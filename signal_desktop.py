#!/usr/bin/env python3
"""Signal for your own computer. Opens Signal in your browser and, only after you
press Allow, reads the logs you ticked.

    python3 signal_desktop.py

What it does NOT do: change anything, ask for your password, save the logs, or send
them anywhere. It only listens on this computer, and it can only read the logs listed
in sources() below. Uses nothing but the Python standard library.
"""
from __future__ import annotations
import argparse, errno, hmac, json, mimetypes, os, secrets, shutil, stat, subprocess, sys, threading, webbrowser
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

ROOT = Path(__file__).resolve().parent
DAYS = (1, 3, 7)
MAX_BYTES = 15_000_000   # newest part of each log
MAX_LINES = 30_000
TIMEOUT = 240
PORT = 8767

WINDOWS_IDS = '4624,4625,4672,4688,4697,4720,4728,4732,4740,1102'
DEFENDER_IDS = '1116,1117,1118,1119,5001,5007,5010,5012'


def sources(system=sys.platform):
    """Everything Signal is able to read on this kind of computer. Nothing outside this list can be read."""
    def command(id, name, what, make, tool): return {'id': id, 'name': name, 'what': what, 'command': make, 'tool': tool}
    def files(id, name, what, *paths): return {'id': id, 'name': name, 'what': what, 'paths': paths}
    if system == 'darwin':
        def mac(rule): return lambda days: ['/usr/bin/log', 'show', '--last', f'{days}d', '--style', 'syslog', '--predicate', rule]
        return [
            command('mac-logins', 'Admin commands and remote logins', 'Who used sudo, and who logged in over SSH or screen sharing.',
                    mac('process == "sudo" OR process BEGINSWITH "sshd" OR (process == "screensharingd" AND eventMessage CONTAINS "Authentication:")'), '/usr/bin/log'),
            command('mac-approvals', 'Approvals for system changes', 'Which apps asked to change system settings or install something, and if it was allowed.',
                    mac('process == "authd" AND eventMessage CONTAINS "authorizing right"'), '/usr/bin/log'),
            files('web', 'Website visits', 'Only if you run a web server on this Mac.', '/var/log/apache2/access_log', '/opt/homebrew/var/log/nginx/access.log', '/usr/local/var/log/nginx/access.log'),
        ]
    if system.startswith('win'):
        shell = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
        def windows(log, ids): return lambda days: [shell, '-NoProfile', '-NonInteractive', '-Command',
                    "[Console]::OutputEncoding=[Text.Encoding]::UTF8; try { Get-WinEvent -FilterHashtable @{LogName='" + log + "'; Id=" + ids + "; StartTime=(Get-Date).AddDays(-" + str(days) + ")} "
                    "-MaxEvents 5000 -ErrorAction Stop | ForEach-Object { $_.ToXml() } } catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { exit 3 } else { exit 4 } }"]
        return [command('win-security', 'Logins and account changes', 'The Windows Security log: logins, new accounts and admin rights. Windows only shows this to administrators.', windows('Security', WINDOWS_IDS), shell),
                command('win-defender', 'Antivirus alerts', 'What Microsoft Defender found, and if it was switched off.', windows('Microsoft-Windows-Windows Defender/Operational', DEFENDER_IDS), shell)]
    tags = ['sshd', 'sshd-session', 'sudo', 'useradd', 'usermod', 'passwd', 'CRON']
    return [
        command('journal', 'Logins and admin commands', 'Who logged in, who used sudo, and account changes.',
                lambda days: ['journalctl', '--no-pager', '--since', f'{days} days ago', '-o', 'short-iso'] + [x for t in tags for x in ('-t', t)], 'journalctl'),
        files('auth', 'Login files', 'The older place for logins. It can repeat what the first one has, so you only need one of them.', '/var/log/auth.log', '/var/log/secure'),
        files('audit', 'Activity recording', 'Programs and changes recorded by auditd.', '/var/log/audit/audit.log'),
        files('firewall', 'Firewall', 'Connections your firewall blocked.', '/var/log/ufw.log'),
        files('mail', 'Email server', 'Only if you run an email server. It lists who emailed whom, not what they wrote.', '/var/log/mail.log', '/var/log/maillog'),
        files('web', 'Website visits', 'Only if you run a web server.', '/var/log/nginx/access.log', '/var/log/apache2/access.log', '/var/log/httpd/access_log'),
    ]


def describe(source):
    """What the permission screen shows. Looks at whether a log exists, never at what's inside."""
    what = source['what']
    if 'command' in source:
        found, shows = bool(shutil.which(source['tool'])), ' '.join(source['command'](1))
    else:
        here = [p for p in source['paths'] if os.path.lexists(p)]
        found, shows = bool(here), ', '.join(here or source['paths'])
        what += ' Reads the newest saved lines, which may be outside your selected days. Links and special files are skipped.'
    return {'id': source['id'], 'name': source['name'], 'what': what, 'reads': shows, 'found': found, 'suggested': found and source['id'] != 'auth'}


def newest(raw):
    """The last part of a log, cut at a line break."""
    cut = len(raw) > MAX_BYTES
    if cut: raw = raw[-MAX_BYTES:].split(b'\n', 1)[-1]
    lines = [x for x in raw.decode('utf-8', 'replace').lstrip('\ufeff').splitlines() if x.strip()]
    return lines[-MAX_LINES:], cut or len(lines) > MAX_LINES



class UnsafeLog(OSError):
    """A selected path is a link, non-regular file, or changed during inspection."""


def read_log_file(path):
    """Read only a regular selected file, never follow links or wait on a pipe.

    Walk the approved directory path with no-follow descriptors where supported so a
    parent symlink cannot redirect the scan. macOS's fixed /var and /tmp aliases are
    accepted only when they point at their standard /private directories.
    """
    path = os.path.abspath(path)
    if sys.platform == 'darwin':
        for alias in ('/var', '/tmp'):
            if path.startswith(alias + '/') and os.path.realpath(alias) == '/private' + alias:
                path = '/private' + path
                break
    flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
    folder = fd = None
    try:
        if os.open in os.supports_dir_fd and hasattr(os, 'O_DIRECTORY') and hasattr(os, 'O_NOFOLLOW'):
            parts = Path(path).parts
            directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            folder = os.open(parts[0], directory_flags)
            for part in parts[1:-1]:
                if not stat.S_ISDIR(os.stat(part, dir_fd=folder, follow_symlinks=False).st_mode):
                    raise UnsafeLog
                try: child = os.open(part, directory_flags, dir_fd=folder)
                except NotADirectoryError as error: raise UnsafeLog from error
                os.close(folder); folder = child
            name = parts[-1]
            before = os.stat(name, dir_fd=folder, follow_symlinks=False)
            if not stat.S_ISREG(before.st_mode): raise UnsafeLog
            fd = os.open(name, flags, dir_fd=folder)
        else:
            # No file sources use this fallback on Windows, but still reject redirected paths.
            before = os.lstat(path)
            if not stat.S_ISREG(before.st_mode) or os.path.normcase(os.path.realpath(path)) != os.path.normcase(path):
                raise UnsafeLog
            fd = os.open(path, flags)
        after = os.fstat(fd)
        if not stat.S_ISREG(after.st_mode) or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise UnsafeLog
        with os.fdopen(fd, 'rb') as f:
            fd = None
            size = f.seek(0, os.SEEK_END); f.seek(max(0, size - MAX_BYTES - 1))
            return f.read(MAX_BYTES + 1)
    except OSError as error:
        if error.errno == errno.ELOOP: raise UnsafeLog from error
        raise
    finally:
        if fd is not None: os.close(fd)
        if folder is not None: os.close(folder)

def read_source(source, days, run=subprocess.run):
    out = {'id': source['id'], 'name': source['name'], 'status': 'ok', 'lines': 0, 'shortened': False, 'text': ''}
    denied = 'Your account isn\'t allowed to read this one.'
    notices = []
    incomplete = None
    if 'command' in source:
        try: done = run(source['command'](days), stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT)
        except FileNotFoundError: return {**out, 'status': 'missing', 'message': 'This computer doesn\'t have it.'}
        except PermissionError: return {**out, 'status': 'denied', 'message': denied}
        except subprocess.TimeoutExpired: return {**out, 'status': 'error', 'message': 'It took too long. Try fewer days.'}
        raw, blocked = done.stdout, done.returncode == 4 or b'insufficient permissions' in done.stderr or b'not seeing messages from other users' in done.stderr
        if done.returncode not in (0, 3) and not raw.strip():
            return {**out, 'status': 'denied' if blocked else 'error', 'message': denied if blocked else 'The log tool stopped with an error.'}
        if blocked:
            incomplete = 'denied'
            notices.append('Your account can only see part of this log.')
        elif done.returncode not in (0, 3):
            incomplete = 'error'
            notices.append('The log tool stopped early. This may be only part of the log.')
        parts = [raw]
    else:
        parts, blocked, failed, unsafe = [], False, False, False
        for path in source['paths']:
            try: parts.append(read_log_file(path))
            except UnsafeLog: unsafe = True
            except (FileNotFoundError, NotADirectoryError, IsADirectoryError): continue
            except PermissionError: blocked = True
            except OSError: failed = True
        if not parts:
            if unsafe: return {**out, 'status': 'error', 'message': 'A selected log path was a link, special file or changed while reading. It was skipped.'}
            if failed: return {**out, 'status': 'error', 'message': 'The log file could not be read.'}
            return {**out, 'status': 'denied' if blocked else 'missing', 'message': denied if blocked else 'This computer doesn\'t have it.'}
        if blocked or failed or unsafe:
            incomplete = 'error' if failed or unsafe else 'denied'
            notices.append('Some of these files could not be read.')
        if unsafe: notices.append('Links, special files or paths changed while reading were skipped.')
        notices.append('Reads the newest saved lines, which may be outside your selected days.')
    lines = []
    for part in parts:
        got, cut = newest(part); out['shortened'] |= cut
        lines += [x for x in got if not x.startswith('Timestamp  ') and not x.startswith('-- ')]
    out.update(lines=len(lines), text='\n'.join(lines))
    # Keep valid lines, but make a skipped unsafe path visible in the desktop scan summary.
    if 'paths' in source and unsafe: out['status'] = 'error'
    if not lines:
        out['status'] = incomplete or 'empty'
        if not incomplete:
            notices.insert(0, 'No lines were found in the selected log files.' if 'paths' in source else 'Nothing was recorded in that time.')
    if notices: out['message'] = ' '.join(notices)
    return out


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != 'nt'  # on Windows this would let two copies share a port
    request_queue_size = 128  # the page asks for all its files at once
    def __init__(self, port=0, available=None):
        super().__init__(('127.0.0.1', port), Handler)
        self.key, self.available, self.busy = secrets.token_urlsafe(32), {s['id']: s for s in (sources() if available is None else available)}, threading.Lock()
    @property
    def origin(self): return f'http://127.0.0.1:{self.server_port}'
    @property
    def link(self): return f'{self.origin}/#desktop={self.key}'


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version = 'Signal', ''
    def log_message(self, *args): pass

    def reply(self, status, body, kind='application/json; charset=utf-8'):
        if not isinstance(body, bytes): body = json.dumps(body).encode()
        self.send_response(status)
        for k, v in {'Content-Type': kind, 'Content-Length': str(len(body)), 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
                     # The page itself can't contact the internet. 8766 is the optional AI helper on this computer.
                     'Content-Security-Policy': "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' http://127.0.0.1:8766; frame-src 'self' blob:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"}.items(): self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def trusted(self):
        """Only the page we opened knows the key, so other sites and programs can't ask for logs."""
        return self.headers.get('Host') == f'127.0.0.1:{self.server.server_port}' and hmac.compare_digest(self.headers.get('X-Signal-Key', '').encode(), self.server.key.encode())

    def do_GET(self):
        if self.headers.get('Host') != f'127.0.0.1:{self.server.server_port}': return self.reply(403, {'error': 'Not allowed.'})
        path = unquote(urlparse(self.path).path)
        if path == '/api/sources':
            if not self.trusted(): return self.reply(403, {'error': 'Not allowed.'})
            return self.reply(200, {'sources': [describe(s) for s in self.server.available.values()], 'days': DAYS})
        name = 'index.html' if path == '/' else path.lstrip('/')
        file = (ROOT / name).resolve()
        if not (name == 'index.html' or (name.startswith(('js/', 'css/')) and file.suffix in ('.js', '.css') and ROOT in file.parents)) or not file.is_file(): return self.reply(404, {'error': 'Not found.'})
        kind = {'.js': 'text/javascript', '.css': 'text/css', '.html': 'text/html'}[file.suffix]
        self.reply(200, file.read_bytes(), kind + '; charset=utf-8')

    def do_POST(self):
        if not self.trusted() or self.headers.get('Origin') != self.server.origin: return self.reply(403, {'error': 'Not allowed.'})
        if self.path != '/api/scan': return self.reply(404, {'error': 'Not found.'})
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size < 5000: raise ValueError
            ask = json.loads(self.rfile.read(size)); allow, days = ask['allow'], ask['days']
            if not isinstance(allow, list) or not allow or len(set(allow)) != len(allow) or any(a not in self.server.available for a in allow) or days not in DAYS or isinstance(days, bool): raise ValueError
        except (ValueError, KeyError, TypeError): return self.reply(400, {'error': 'Pick at least one log from the list.'})
        if not self.server.busy.acquire(blocking=False): return self.reply(409, {'error': 'Signal is already reading your logs.'})
        try:
            with ThreadPoolExecutor(3) as pool: results = list(pool.map(lambda a: read_source(self.server.available[a], days), allow))
        finally: self.server.busy.release()
        self.reply(200, {'results': results})


def main():
    args = argparse.ArgumentParser(description='Signal for your own computer')
    args.add_argument('--no-open', action='store_true', help="show the link instead of opening the browser")
    args = args.parse_args()
    # The same port each time, so saved cases and settings are still there next time.
    try: server = Server(PORT)
    except OSError: server = Server()
    print('Signal is running. It won\'t read any logs until you press Allow.\nKeep this window open while you use it. Close it, or press Ctrl+C, to stop.', flush=True)
    if args.no_open or not webbrowser.open(server.link): print('Open this link in your browser:\n' + server.link, flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()


if __name__ == '__main__': main()
