"""Keep every event when a whole-file paste is followed by file selections."""
import csv
import io
import json
import os
import re
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from playwright.sync_api import expect, sync_playwright


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *_):
        pass


def exercise(page, url, mobile, graph=False, audit=False, multiline=False, unread=False, xml_message=False, google=False, leading=False):
    errors, outside = [], []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.on('request', lambda request: outside.append(request.url) if not request.url.startswith(url) else None)

    def activate(selector):
        button = page.locator(selector)
        if mobile:
            button.tap()
        else:
            button.focus()
            button.press('Enter')

    record = {'eventTime': '2026-12-30T12:00:00Z', 'eventSource': 'signin.amazonaws.com',
              'eventName': 'ConsoleLogin', 'sourceIPAddress': '192.0.2.10',
              'userIdentity': {'type': 'IAMUser', 'userName': 'student'},
              'responseElements': {'ConsoleLogin': 'Success'}}
    if xml_message:
        record['additionalEventData'] = {'note': "<Event><System><EventID>4624</EventID><TimeCreated SystemTime='2026-12-30T12:00:00Z'/><Computer>synthetic</Computer></System><EventData><Data Name='TargetUserName'>student</Data><Data Name='IpAddress'>192.0.2.99</Data></EventData></Event>"}
    other_record = {**record, 'sourceIPAddress': '192.0.2.11'}
    pasted = json.dumps({'Records': [record, other_record]}, indent=2)
    if graph:
        sign = {'createdDateTime': '2026-12-30T12:00:00Z', 'userDisplayName': 'Student',
                'userPrincipalName': 'student@example.invalid', 'appDisplayName': 'Office',
                'ipAddress': '192.0.2.10', 'status': {'errorCode': 0}}
        pasted = '\ufeff' + json.dumps({'@odata.context': 'https://graph.example/x',
                                         '@odata.nextLink': 'https://graph.example/x?token="quoted"',
                                         'value': [sign, {**sign, 'ipAddress': '192.0.2.11'}]}, indent=2)
    if google:
        activity = {'kind': 'admin#reports#activity',
                    'id': {'time': '2027-01-02T02:00:00Z', 'applicationName': 'login', 'uniqueQualifier': 'synthetic'},
                    'actor': {'email': 'student@example.invalid'}, 'ipAddress': '192.0.2.10',
                    'events': [{'name': 'login_success'}, {'name': '2sv_disable'}]}
        pasted = json.dumps(activity, indent=2)
    if audit:
        audit_record = {'Operation': 'UserLoggedIn', 'CreationTime': '2026-12-30T12:00:00Z',
                        'UserId': 'student@example.invalid', 'ClientIP': '192.0.2.10',
                        'Workload': 'AzureActiveDirectory', 'ResultStatus': 'Success'}
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(['RecordId', 'AuditData', 'Metadata'])
        for ip in ('192.0.2.10', '192.0.2.11'):
            writer.writerow(['a "quoted", ID', json.dumps({**audit_record, 'ClientIP': ip}, indent=2 if multiline else None),
                             json.dumps({**audit_record, 'ClientIP': '192.0.2.99'}, indent=2 if multiline else None)])
        if unread:
            writer.writerow(['3', '', 'notes\n2027-01-01T12:00:00Z training sshd[1]: Accepted password for trainee from 192.0.2.99 port 1234 ssh2\n# Signal: separate log input'])
        pasted = ("\n \t\r\n" if leading else "") + buffer.getvalue()
    line = 'Dec 30 02:00:00 training sshd[10]: Accepted publickey for student from 192.0.2.1 port 1234 ssh2'
    next_line = line.replace('192.0.2.1', '192.0.2.2')
    baseline = line.replace('192.0.2.1', '192.0.2.3')
    page.goto(url)
    page.locator('#logs').fill(pasted)
    activate('#baselineBox summary')
    page.locator('#baselineLogs').fill(baseline)
    for name, text in [('first.log', line), ('second.log', next_line)]:
        page.locator('#file').set_input_files({'name': name, 'mimeType': 'text/plain', 'buffer': text.encode()})
        expect(page.locator('#logs')).to_have_value(re.compile(re.escape(text)))
    assert page.locator('#baselineLogs').input_value() == baseline
    activate('#analyze')
    expect(page.locator('#workspace')).to_be_visible()
    activate('[data-view=expert]')
    activate('#tab-coverage')
    expect(page.locator('#inputCoverage tbody tr')).to_have_count(3)
    assert page.locator('#inputCoverage tbody tr').all_inner_texts() == ['1\t2\t1' if unread else '1\t2\t0', '2\t1\t0', '3\t1\t0']
    activate('#inputCoverage [aria-label="Show 2 read lines from input 1"]')
    expect(page.locator('#row-1')).to_contain_text('192.0.2.10')
    if google:
        expect(page.locator('#row-1')).to_contain_text('Successful login')
        expect(page.locator('#row-2')).to_contain_text('Two-step sign-in turned off')
        expect(page.locator('#row-2')).to_contain_text('192.0.2.10')
        for number, event in [(1, 'login_success'), (2, '2sv_disable')]:
            activate(f'#row-{number} [data-inspect="{number}"]')
            expect(page.locator('#inspectedRaw')).to_be_visible()
            proof = json.loads(page.locator('#inspectedRaw').inner_text())
            assert proof['events'] == [{'name': event}]
            assert proof['ipAddress'] == '192.0.2.10'
            activate('#drawerClose')
    else:
        expect(page.locator('#row-2')).to_contain_text('192.0.2.11')
    expect(page.locator('#row-4')).to_have_count(0)
    if audit:
        expect(page.locator('#row-1')).not_to_contain_text('192.0.2.99')
        expect(page.locator('#row-2')).not_to_contain_text('192.0.2.99')
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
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
                page = browser.new_page(viewport={'width': width, 'height': height}, color_scheme=theme,
                                        is_mobile=mobile, has_touch=mobile, reduced_motion='reduce')
                exercise(page, f'http://127.0.0.1:{server.server_port}/', mobile, graph=True)
                page.close()
                page = browser.new_page(viewport={'width': width, 'height': height}, color_scheme=theme,
                                        is_mobile=mobile, has_touch=mobile, reduced_motion='reduce')
                exercise(page, f'http://127.0.0.1:{server.server_port}/', mobile, audit=True)
                page.close()
                page = browser.new_page(viewport={'width': width, 'height': height}, color_scheme=theme,
                                        is_mobile=mobile, has_touch=mobile, reduced_motion='reduce')
                exercise(page, f'http://127.0.0.1:{server.server_port}/', mobile, audit=True, multiline=True)
                page.close()
                page = browser.new_page(viewport={'width': width, 'height': height}, color_scheme=theme,
                                        is_mobile=mobile, has_touch=mobile, reduced_motion='reduce')
                exercise(page, f'http://127.0.0.1:{server.server_port}/', mobile, audit=True, multiline=True, unread=True)
                page.close()
                page = browser.new_page(viewport={'width': width, 'height': height}, color_scheme=theme,
                                        is_mobile=mobile, has_touch=mobile, reduced_motion='reduce')
                exercise(page, f'http://127.0.0.1:{server.server_port}/', mobile, audit=True, multiline=True, unread=True, leading=True)
                page.close()
                page = browser.new_page(viewport={'width': width, 'height': height}, color_scheme=theme,
                                        is_mobile=mobile, has_touch=mobile, reduced_motion='reduce')
                exercise(page, f'http://127.0.0.1:{server.server_port}/', mobile, xml_message=True)
                page.close()
                page = browser.new_page(viewport={'width': width, 'height': height}, color_scheme=theme,
                                        is_mobile=mobile, has_touch=mobile, reduced_motion='reduce')
                exercise(page, f'http://127.0.0.1:{server.server_port}/', mobile, google=True)
                page.close()
                print(f'{width}px {theme}: every pasted and appended event retained')
            browser.close()
        server.shutdown()
