"""Verify exact proof text even when recorded usernames look like markup."""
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
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    def activate(el):
        if mobile:
            el.tap()
        else:
            el.focus()
            el.press('Enter')
    page.goto(url)
    line = 'Dec 30 10:00:00 example sshd[10]: Failed password for mark from 192.0.2.21 port 1234 ssh2'
    page.locator('#logs').fill('\n'.join([line]*18))
    activate(page.locator('#analyze'))
    activate(page.locator('[data-view=expert]'))
    activate(page.locator('#tab-findings'))
    activate(page.locator('#view-findings [data-finding]').first)
    proof = page.locator('#drawerBody .evidence .ev code').first
    expect(proof).to_have_text(line)
    expect(proof.locator('mark')).to_have_text(['mark','192.0.2.21'])
    expect(proof.locator('mark mark')).to_have_count(0)
    assert not errors, errors

if __name__ == '__main__':
    root = Path(__file__).resolve().parents[1]
    with ThreadingHTTPServer(('127.0.0.1',0), partial(Quiet, directory=root)) as server:
        threading.Thread(target=server.serve_forever,daemon=True).start()
        url = f'http://127.0.0.1:{server.server_port}/'
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.getenv('SIGNAL_CHROMIUM') or None)
            for width,height,theme in ((1440,1000,'light'),(320,720,'dark')):
                mobile=width==320
                page=browser.new_page(viewport={'width':width,'height':height},color_scheme=theme,
                    is_mobile=mobile,has_touch=mobile,reduced_motion='reduce')
                exercise(page,url,mobile)
                page.close()
                print(f'{width}px {theme}: exact finding proof and highlights passed')
            browser.close()
        server.shutdown()
