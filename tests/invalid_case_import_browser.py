"""A failed saved/portable case import leaves the current draft and review available."""
import json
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
    errors, dialogs, outside = [], [], []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('dialog', lambda d: (dialogs.append((d.type, d.message)), d.accept()))
    page.on('request', lambda r: outside.append(r.url) if not r.url.startswith(url) else None)
    page.goto(url)

    def activate(selector):
        control = page.locator(selector)
        if mobile:
            control.tap()
        else:
            control.focus()
            control.press('Enter')

    first = 'Dec 30 02:00:00 training sshd[10]: Accepted publickey for student from 192.0.2.1 port 1234 ssh2'
    draft = first.replace('192.0.2.1', '192.0.2.2')
    baseline = first.replace('192.0.2.1', '192.0.2.3')
    excess = 'unread\n' * 100001
    page.evaluate("""([raw, excess]) => localStorage.setItem('signal.cases.v1', JSON.stringify([
      {id:'bad-baseline', name:'Oversized saved baseline', saved:Date.now(), raw, baseline:excess, findings:0, lines:1},
      {id:'empty-saved', name:'Empty saved case', saved:Date.now(), raw:'  ', findings:0, lines:0}
    ]))""", [first, excess])

    page.locator('#logs').fill(first)
    activate('#analyze')
    expect(page.locator('#workspace')).to_be_visible()
    page.locator('#caseName').fill('Original investigation')
    page.locator('#caseNotes').fill('Original fictional note')
    activate('#backBtn')
    expect(page.locator('#intake')).to_be_visible()
    page.locator('#logs').fill(draft)
    activate('#baselineBox summary')
    page.locator('#baselineLogs').fill(baseline)
    activate('#badListBox summary')
    page.locator('#badList').fill('192.0.2.4')
    before = page.evaluate('({length:history.length, state:JSON.stringify(history.state), url:location.href})')

    def assert_draft():
        expect(page.locator('#intake')).to_be_visible()
        expect(page.locator('#workspace')).to_be_hidden()
        assert page.locator('#logs').input_value() == draft
        assert page.locator('#baselineLogs').input_value() == baseline
        assert page.locator('#badList').input_value() == '192.0.2.4'
        assert page.evaluate('({length:history.length, state:JSON.stringify(history.state), url:location.href})') == before

    def portable(raw, name):
        data = json.dumps({'tool':'Signal','log':raw,'findings':[],'case':name})
        page.locator('#file').set_input_files({'name':name+'.json','mimeType':'application/json','buffer':data.encode()})

    portable(excess, 'Too large')
    expect(page.locator('#intakeNote')).to_contain_text('100,000')
    assert_draft()
    assert dialogs == []
    portable('  \n ', 'Empty file')
    expect(page.locator('#intakeNote')).to_contain_text('no log text')
    assert_draft()
    assert dialogs == []

    activate('[data-open-case="bad-baseline"]')
    assert dialogs == [('alert', 'Signal handles up to 100,000 baseline lines.')]
    assert_draft()
    activate('[data-open-case="empty-saved"]')
    assert dialogs[-1] == ('alert', 'This case has no log text.')
    assert len(dialogs) == 2
    assert_draft()

    page.go_forward()
    expect(page.locator('#workspace')).to_be_visible()
    expect(page.locator('#caseName')).to_have_value('Original investigation')
    expect(page.locator('#caseNotes')).to_have_value('Original fictional note')
    activate('#backBtn')
    assert_draft()

    # A valid file still opens normally, with the unsaved-work confirmation.
    portable(first + '\r\n' + draft, 'Valid case')
    expect(page.locator('#workspace')).to_be_visible()
    expect(page.locator('#caseName')).to_have_value('Valid case')
    assert len(dialogs) == 3 and dialogs[-1][0] == 'confirm'
    activate('[data-view=expert]')
    activate('#tab-events')
    expect(page.locator('#row-1')).to_contain_text('192.0.2.1')
    expect(page.locator('#row-2')).to_contain_text('192.0.2.2')
    # The JSON may have earlier findings whose supporting baseline was not
    # included. A browser save must keep that important limitation with it.
    activate('#backBtn')
    data = json.dumps({'tool':'Signal','log':first,'case':'Incomplete earlier case',
                       'findings':[{'id':'baseline-login:student','rule':'baseline-login'}]})
    page.locator('#file').set_input_files({'name':'earlier.json','mimeType':'application/json','buffer':data.encode()})
    expect(page.locator('#workspace')).to_be_visible()
    caveat = 'Earlier baseline not restored. Add the original inputs to recheck.'
    expect(page.locator('#reviewNotice')).to_contain_text(caveat)
    activate('#saveCase')
    expect(page.locator('#saveCase')).to_contain_text('Saved')
    page.reload()
    expect(page.locator('#intake')).to_be_visible()
    saved = page.get_by_role('button', name='Incomplete earlier case', exact=True)
    saved.click()
    expect(page.locator('#reviewNotice')).to_contain_text(caveat)
    activate('#saveCaseCopy')
    expect(page.locator('#saveCaseCopy')).to_contain_text('Saved')
    activate('#backBtn')
    page.get_by_role('button', name='Incomplete earlier case (copy)', exact=True).click()
    expect(page.locator('#reviewNotice')).to_contain_text(caveat)
    activate('#backBtn')
    portable(first, 'Fresh case')
    expect(page.locator('#workspace')).to_be_visible()
    expect(page.locator('#reviewNotice')).to_be_hidden()
    assert not errors and not outside, (errors, outside)
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')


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
                print(f'{width}px {theme}: failed case imports preserve draft and prior review')
            browser.close()
        server.shutdown()
