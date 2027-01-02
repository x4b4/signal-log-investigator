"""Reject oversized pasted current and comparison logs without replacing a case."""
import os
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from playwright.sync_api import expect, sync_playwright


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *_):
        pass


def exercise(page, url, mobile):
    dialogs, errors, outside = [], [], []
    page.on('dialog', lambda d: (dialogs.append((d.type, d.message)), d.accept()))
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('request', lambda r: outside.append(r.url) if not r.url.startswith(url) else None)

    def activate(selector):
        button = page.locator(selector)
        if mobile:
            button.tap()
        else:
            button.focus()
            button.press('Enter')

    first = 'Dec 30 02:00:00 training sshd[10]: Accepted publickey for student from 192.0.2.1 port 1234 ssh2'
    second = first.replace('192.0.2.1', '192.0.2.2')
    excess = 'x\n' * 100001
    page.goto(url)
    logs = page.locator('#logs')
    baseline = page.locator('#baselineLogs')
    logs.fill(first)
    activate('#baselineBox summary')
    baseline.fill(first)
    activate('#analyze')
    expect(page.locator('#workspace')).to_be_visible()
    page.locator('#caseNotes').fill('Original fictional investigation')
    previous = page.locator('#caseMeta').inner_text()
    activate('#backBtn')
    expect(page.locator('#intake')).to_be_visible()

    before = page.evaluate('({length:history.length, state:JSON.stringify(history.state), url:location.href})')
    # Simulate pasting one large payload; avoid sending every line through
    # Playwright's text-entry protocol (the page still handles an input event).
    def paste_large(field):
        field.evaluate("el => { el.value = 'x\\n'.repeat(100001); el.dispatchEvent(new InputEvent('input', {bubbles:true,inputType:'insertFromPaste'})); }")

    # Adding a file that takes the combined logs over the limit leaves the
    # current draft and baseline untouched, with an explicit refusal.
    page.locator('#file').set_input_files({'name': 'oversized.log', 'mimeType': 'text/plain',
                                          'buffer': ('x\n' * 100000).encode()})
    expect(page.locator('#intakeNote')).to_contain_text('100,000 lines per case. Your current logs were kept.')
    assert logs.input_value() == first and baseline.input_value() == first
    assert page.evaluate('({length:history.length, state:JSON.stringify(history.state), url:location.href})') == before
    assert not dialogs
    page.locator('#file').set_input_files({'name': 'valid.log', 'mimeType': 'text/plain', 'buffer': second.encode()})
    expect(logs).to_have_value(first + '\n# Signal: separate log input\n' + second)
    assert baseline.input_value() == first

    # Error comes before the replacement confirmation or a route change.
    paste_large(logs)
    activate('#analyze')
    assert dialogs == [('alert', 'Signal handles up to 100,000 lines per case in the browser.')]
    expect(logs).to_be_focused()
    expect(page.locator('#intake')).to_be_visible()
    assert logs.input_value() == excess and baseline.input_value() == first
    assert page.evaluate('({length:history.length, state:JSON.stringify(history.state), url:location.href})') == before

    logs.evaluate("(el, value) => { el.value = value; el.dispatchEvent(new Event('input', {bubbles:true})); }", second)
    paste_large(baseline)
    activate('#baselineBox summary')  # closed; rejected baseline should reopen
    activate('#analyze')
    assert dialogs[-1] == ('alert', 'Signal handles up to 100,000 baseline lines.')
    assert len(dialogs) == 2
    expect(baseline).to_be_visible()
    expect(baseline).to_be_focused()
    assert baseline.input_value() == excess and logs.input_value() == second
    assert page.evaluate('({length:history.length, state:JSON.stringify(history.state), url:location.href})') == before
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')

    page.go_forward()
    expect(page.locator('#workspace')).to_be_visible()
    assert page.locator('#caseMeta').inner_text() == previous
    expect(page.locator('#caseNotes')).to_have_value('Original fictional investigation')
    activate('#backBtn')
    expect(page.locator('#intake')).to_be_visible()
    assert baseline.input_value() == excess
    baseline.evaluate("(el, value) => { el.value = value; el.dispatchEvent(new Event('input', {bubbles:true})); }", first)
    activate('#analyze')
    expect(page.locator('#workspace')).to_be_visible()
    assert len(dialogs) == 3 and dialogs[-1][0] == 'confirm'
    expect(page.locator('#caseNotes')).to_have_value('')
    activate('[data-view=expert]')
    activate('#tab-events')
    expect(page.locator('#row-1')).to_contain_text('192.0.2.2')
    assert not errors and not outside, (errors, outside)


if __name__ == '__main__':
    root = Path(__file__).resolve().parents[1]
    with ThreadingHTTPServer(('127.0.0.1', 0), partial(Quiet, directory=root)) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.getenv('SIGNAL_CHROMIUM') or None)
            for width, height, theme in ((1440, 1000, 'light'), (320, 720, 'dark')):
                mobile = width == 320
                page = browser.new_page(viewport={'width': width, 'height': height}, color_scheme=theme,
                                        is_mobile=mobile, has_touch=mobile, reduced_motion='reduce')
                exercise(page, f'http://127.0.0.1:{server.server_port}/', mobile)
                page.close()
                print(f'{width}px {theme}: preflight and retained investigation passed')
            browser.close()
        server.shutdown()
