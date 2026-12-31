"""Find recorded indicator proof without losing the search or exact log line."""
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
    errors, outside = [], []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('request', lambda r: outside.append(r.url) if not r.url.startswith(url) else None)

    def activate(locator):
        if mobile:
            locator.tap()
        else:
            locator.focus()
            locator.press('Enter')

    page.goto(url)
    ips = [f'203.0.113.{i}' for i in range(1, 76)]
    lines = [f'2026-12-30T02:{i//60:02d}:{i%60:02d}Z training sshd[10]: Accepted publickey for training from {ip} port 1234 ssh2'
             for i, ip in enumerate(ips)]
    page.locator('#logs').fill('\n'.join(lines))
    activate(page.locator('#badListBox summary'))
    page.locator('#badList').fill('\n'.join(ips))
    activate(page.locator('#analyze'))
    activate(page.locator('[data-view="expert"]'))
    activate(page.locator('#tab-entities'))
    group = page.locator('[data-ioc-group="addresses"]')
    rows = group.locator('[data-ioc-item]')
    search = group.locator('input')
    expect(rows).to_have_count(50)
    expect(group.locator('h3 .pill')).to_have_text('75')
    search.fill('203.0.113.')
    activate(group.get_by_role('button', name='Next External addresses page'))
    expect(rows).to_have_count(25)
    expect(group.get_by_role('status')).to_have_text('51–75 of 75')
    search.fill(' 203.0.113.75 ')
    expect(rows).to_have_count(1)
    expect(rows.first).to_have_text(ips[-1])
    expect(group.get_by_role('status')).to_have_text('1–1 of 1')
    assert group.locator('h3 .pill').inner_text() == '75'
    activate(rows.first)
    expect(page.locator('#queryCount')).to_have_text('1 of 1')
    expect(page.locator('#row-75')).to_be_visible()
    expect(page.locator('#row-75')).to_contain_text(ips[-1])
    activate(page.locator('#returnToIndicator'))
    expect(search).to_have_value(' 203.0.113.75 ')
    expect(rows.first).to_be_focused()
    search.fill('not recorded')
    expect(rows).to_have_count(0)
    expect(group.get_by_role('status')).to_have_text('No matches')
    search.fill('')
    expect(rows).to_have_count(50)
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    assert not errors, errors
    assert not outside, outside


if __name__ == '__main__':
    root = Path(__file__).resolve().parents[1]
    with ThreadingHTTPServer(('127.0.0.1', 0), partial(Quiet, directory=root)) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.getenv('SIGNAL_CHROMIUM') or None)
            for width, height, theme in ((1440, 1000, 'light'), (320, 720, 'dark')):
                page = browser.new_page(viewport={'width': width, 'height': height}, color_scheme=theme,
                                        is_mobile=width == 320, has_touch=width == 320, reduced_motion='reduce')
                exercise(page, f'http://127.0.0.1:{server.server_port}/', width == 320)
                page.close()
                print(f'{width}px {theme}: searchable indicator proof checks passed')
            browser.close()
        server.shutdown()
