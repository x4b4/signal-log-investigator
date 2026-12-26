import http.client, json, os, subprocess, sys, tempfile, threading, types, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import signal_desktop as desk


class Desktop(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(); d = Path(self.dir.name)
        (d / 'yes.log').write_text('allowed line\n'); (d / 'no.log').write_text('SECRET LINE\n')
        self.server = desk.Server(0, [{'id': k, 'name': k, 'what': '', 'paths': (str(d / (k + '.log')),)} for k in ('yes', 'no', 'gone')])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True); self.thread.start()
    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join(); self.dir.cleanup()
    def ask(self, method, path, body=None, **headers):
        c = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=5)
        c.request(method, path, json.dumps(body) if body is not None else None, headers); r = c.getresponse(); data = r.read(); c.close(); return r, data
    def good(self): return {'X-Signal-Key': self.server.key, 'Origin': self.server.origin}

    def test_only_reads_what_was_allowed(self):
        r, data = self.ask('POST', '/api/scan', {'allow': ['yes'], 'days': 1}, **self.good())
        self.assertEqual(r.status, 200); self.assertIn(b'allowed line', data); self.assertNotIn(b'SECRET', data)
    def test_permission_screen_never_contains_log_text(self):
        r, data = self.ask('GET', '/api/sources', **self.good())
        self.assertEqual(r.status, 200); self.assertNotIn(b'SECRET', data); self.assertNotIn(b'allowed line', data)
        self.assertEqual([s['found'] for s in json.loads(data)['sources']], [True, True, False])
        self.assertIn('outside your selected days', json.loads(data)['sources'][0]['what'])
    def test_file_scan_discloses_scope(self):
        r, data = self.ask('POST', '/api/scan', {'allow': ['yes'], 'days': 1}, **self.good())
        self.assertEqual(r.status, 200)
        self.assertIn('outside your selected days', json.loads(data)['results'][0]['message'])
    def test_other_sites_and_programs_are_refused(self):
        body = {'allow': ['yes'], 'days': 1}
        for change in ({'X-Signal-Key': 'wrong'}, {'Origin': 'https://example.com'}, {'Host': 'evil.example'}, {'X-Signal-Key': '\u00e9'}):
            r, data = self.ask('POST', '/api/scan', body, **{**self.good(), **change}); self.assertEqual(r.status, 403, change); self.assertNotIn(b'allowed line', data)
        self.assertEqual(self.ask('POST', '/api/scan', body, **{'X-Signal-Key': self.server.key})[0].status, 403)
        self.assertEqual(self.ask('GET', '/api/sources')[0].status, 403); self.assertEqual(self.ask('GET', '/', Host='evil.example')[0].status, 403)
    def test_cannot_ask_for_anything_else(self):
        for body in ({'allow': ['/etc/passwd'], 'days': 1}, {'allow': [], 'days': 1}, {'allow': ['yes', 'yes'], 'days': 1}, {'allow': ['yes'], 'days': '1; ls'}, {'allow': ['yes'], 'days': 99}, {'allow': ['yes'], 'days': True}, {'allow': [['yes']], 'days': 1}, {'allow': 'yes', 'days': 1}, {}, [], 5):
            self.assertEqual(self.ask('POST', '/api/scan', body, **self.good())[0].status, 400, body)
    def test_serves_only_the_app_and_never_the_key(self):
        for path in ('/../signal_desktop.py', '/signal_desktop.py', '/js/../README.md', '/js/%2e%2e/README.md', '/.git/config', '/tests/test_desktop.py'):
            self.assertEqual(self.ask('GET', path)[0].status, 404, path)
        for path in ('/', '/js/app.js?v=1', '/css/app.css'):
            r, data = self.ask('GET', path); self.assertEqual(r.status, 200); self.assertNotIn(self.server.key.encode(), data)
        csp = r.getheader('Content-Security-Policy'); self.assertIn("default-src 'none'", csp); self.assertNotIn('https:', csp); self.assertIsNone(r.getheader('Access-Control-Allow-Origin'))
    @unittest.skipUnless(os.name == 'posix', 'requires POSIX links and FIFOs')
    def test_scan_never_follows_linked_or_special_log_paths(self):
        d = Path(self.dir.name)
        outside = d / 'outside'; outside.mkdir()
        (outside / 'other.log').write_text('SYNTHETIC_UNSELECTED_FILE\n')
        link = d / 'link.log'; link.symlink_to(outside / 'other.log')
        linked_directory = d / 'linked-dir'; linked_directory.symlink_to(outside, target_is_directory=True)
        fifo = d / 'pipe.log'; os.mkfifo(fifo)
        dangling = d / 'dangling.log'; dangling.symlink_to(d / 'not-present.log')
        def source(id, *paths):
            self.server.available[id] = {'id': id, 'name': id, 'what': '', 'paths': tuple(map(str, paths))}
        for id, path in [('link',link), ('parent',linked_directory/'other.log'), ('pipe',fifo), ('dangling',dangling), ('directory',outside)]:
            source(id,path)
            # The HTTP client has a timeout: a blocking FIFO read must not hang the test runner.
            r, data = self.ask('POST', '/api/scan', {'allow':[id], 'days':1}, **self.good())
            self.assertEqual(r.status,200,id)
            item = json.loads(data)['results'][0]
            self.assertEqual((item['status'],item['lines'],item['text']),('error',0,''),id)
            self.assertIn('skipped',item['message'],id)
            self.assertNotIn(b'SYNTHETIC_UNSELECTED_FILE',data,id)
        source('mixed',d/'yes.log',link,linked_directory/'other.log',fifo)
        r, data = self.ask('POST', '/api/scan', {'allow':['mixed'], 'days':1}, **self.good())
        self.assertEqual(r.status,200)
        item = json.loads(data)['results'][0]
        self.assertEqual((item['status'],item['lines'],item['text']),('error',1,'allowed line'))
        self.assertIn('skipped',item['message']); self.assertNotIn(b'SYNTHETIC_UNSELECTED_FILE',data)

    def test_only_listens_on_this_computer(self): self.assertEqual(self.server.server_address[0], '127.0.0.1')


class Reading(unittest.TestCase):
    def run_as(self, code=0, out=b'', err=b''):
        return desk.read_source({'id': 'x', 'name': 'X', 'what': '', 'tool': 'x', 'command': lambda d: ['x', str(d)]}, 1, run=lambda *a, **k: types.SimpleNamespace(returncode=code, stdout=out, stderr=err))
    def test_results_are_explained(self):
        self.assertEqual(self.run_as(0, b'Timestamp   (process)[PID]\n-- No entries --\n')['status'], 'empty')
        self.assertEqual(self.run_as(3)['status'], 'empty'); self.assertEqual(self.run_as(4)['status'], 'denied'); self.assertEqual(self.run_as(1)['status'], 'error')
        part = self.run_as(0, b'a line\n', b'Hint: You are currently not seeing messages from other users'); self.assertEqual((part['status'], part['lines']), ('ok', 1)); self.assertIn('part', part['message'])
        def slow(*a, **k): raise subprocess.TimeoutExpired('x', 1)
        def absent(*a, **k): raise FileNotFoundError
        s = {'id': 'x', 'name': 'X', 'command': lambda d: ['x']}
        self.assertEqual((desk.read_source(s, 1, slow)['status'], desk.read_source(s, 1, absent)['status']), ('error', 'missing'))
    def test_incomplete_command_scan_explains_partial_data(self):
        partial = self.run_as(1, b'a line\n', b'private command error')
        self.assertEqual((partial['status'], partial['lines']), ('ok', 1))
        self.assertIn('stopped early', partial['message'])
        self.assertNotIn('private command error', partial['message'])
        headers_only = self.run_as(1, b'Timestamp   (process)[PID]\n')
        self.assertEqual(headers_only['status'], 'error')
        denied = self.run_as(4, b'Timestamp   (process)[PID]\n')
        self.assertEqual(denied['status'], 'denied')

    def test_file_errors_are_not_reported_as_missing_or_empty(self):
        source = {'id': 'x', 'name': 'X', 'paths': ('broken',)}
        with patch.object(desk, 'read_log_file', side_effect=OSError('private path')):
            result = desk.read_source(source, 1)
        self.assertEqual(result['status'], 'error')
        self.assertNotIn('private path', result['message'])
        with tempfile.TemporaryDirectory() as tmp:
            valid = Path(tmp) / 'valid.log'
            valid.write_text('one event\n')
            source['paths'] += (str(valid),)
            real_read = desk.read_log_file
            def sometimes_fails(path):
                if path == 'broken': raise OSError('private path')
                return real_read(path)
            with patch.object(desk, 'read_log_file', side_effect=sometimes_fails):
                partial = desk.read_source(source, 1)
            self.assertEqual((partial['status'], partial['lines']), ('ok', 1))
            self.assertIn('Some of these files could not be read', partial['message'])
            self.assertIn('outside your selected days', partial['message'])
            valid.write_text('')
            with patch.object(desk, 'read_log_file', side_effect=sometimes_fails):
                empty = desk.read_source(source, 1)
            self.assertEqual(empty['status'], 'error')

    def test_changed_file_identity_is_not_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'safe.log'; path.write_text('approved synthetic log\n')
            st = path.stat()
            changed = types.SimpleNamespace(st_mode=st.st_mode, st_dev=st.st_dev, st_ino=st.st_ino + 1)
            with patch.object(desk.os, 'fstat', return_value=changed), patch.object(desk.os, 'fdopen') as reader:
                with self.assertRaises(desk.UnsafeLog): desk.read_log_file(path)
                reader.assert_not_called()

    def test_long_logs_keep_the_newest_lines(self):
        lines, cut = desk.newest(b''.join(b'line %d\n' % i for i in range(desk.MAX_LINES + 5))); self.assertTrue(cut); self.assertEqual((len(lines), lines[-1]), (desk.MAX_LINES, 'line %d' % (desk.MAX_LINES + 4)))
    def test_commands_only_read(self):
        for system in ('darwin', 'win32', 'linux'):
            found = desk.sources(system); self.assertTrue(found); self.assertEqual(len({s['id'] for s in found}), len(found))
            for s in found:
                if 'command' in s:
                    text = ' '.join(s['command'](7)); self.assertNotRegex(text, r'\brm\b|Remove-|Clear-|Set-|Out-File|>'); self.assertIsInstance(s['command'](7), list); self.assertNotIn('sudo', s['command'](7)[0])


if __name__ == '__main__': unittest.main()
