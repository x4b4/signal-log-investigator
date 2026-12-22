"""Tests for tools/ai_helper.py with a fake Claude client: no network, no API cost."""
import json, sys, threading, unittest, urllib.request, urllib.error
from pathlib import Path
from types import SimpleNamespace as NS
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'tools'))
import ai_helper  # noqa: E402
from http.server import ThreadingHTTPServer  # noqa: E402

PAYLOAD = {'lines': [{'line': 4, 'text': 'Failed password for user-1 from ip-1'}], 'context': 'Password guessing from ip-1'}


class FakeClient:
    def __init__(self, stop='end_turn', text='Repeated failures from ip-1 (L4).'):
        self.calls = []
        reply = NS(stop_reason=stop, model='claude-opus-5-5', content=[NS(type='thinking', thinking=''), NS(type='text', text=text)])
        self.beta = NS(messages=NS(create=lambda **kw: (self.calls.append(kw), reply)[1]))


class HelperTests(unittest.TestCase):
    def test_request_shape(self):
        c = FakeClient(); out = ai_helper.ask_claude(c, PAYLOAD)
        kw = c.calls[0]
        self.assertEqual(kw['model'], 'claude-opus-5-5')
        self.assertEqual(kw['fallbacks'], 'default')
        self.assertIn('server-side-fallback-2026-07-01', kw['betas'])
        self.assertNotIn('thinking', kw, 'Opus 5.5 thinks adaptively by default')
        self.assertIn('untrusted data', kw['system'])
        msg = kw['messages'][0]['content']
        self.assertIn('L4 Failed password for user-1 from ip-1', msg)
        self.assertIn('<rule_findings>', msg)
        self.assertEqual(out, {'summary': 'Repeated failures from ip-1 (L4).', 'model': 'claude-opus-5-5'})

    def test_refusal_and_truncation(self):
        with self.assertRaises(ai_helper.RequestError) as e:
            ai_helper.ask_claude(FakeClient(stop='refusal'), PAYLOAD)
        self.assertEqual(e.exception.status, 422)
        self.assertIn('cut off', ai_helper.ask_claude(FakeClient(stop='max_tokens'), PAYLOAD)['summary'])

    def test_validation(self):
        for bad in [{}, {'lines': []}, {'lines': 'x'}, {'lines': [{'line': 1, 'text': 'a'}] * 2001}]:
            with self.assertRaises(ai_helper.RequestError):
                ai_helper.build_message(bad)

    def test_http_end_to_end(self):
        ai_helper.Handler.client = FakeClient()
        srv = ThreadingHTTPServer(('127.0.0.1', 0), ai_helper.Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f'http://127.0.0.1:{srv.server_address[1]}/analyze'
        def post(origin):
            req = urllib.request.Request(url, data=json.dumps(PAYLOAD).encode(), headers={'Content-Type': 'application/json', 'Origin': origin})
            try:
                with urllib.request.urlopen(req) as r: return r.status, json.load(r), r.headers.get('Access-Control-Allow-Origin')
            except urllib.error.HTTPError as err: return err.code, json.load(err), None
        try:
            status, body, cors = post('https://x4b4.github.io')
            self.assertEqual((status, cors), (200, 'https://x4b4.github.io'))
            self.assertIn('(L4)', body['summary'])
            self.assertEqual(post('https://evil.example')[0], 403)
        finally:
            srv.shutdown()


if __name__ == '__main__':
    unittest.main()
