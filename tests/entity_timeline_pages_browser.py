"""Browse all recorded entity events without mixing separate clocks."""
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

    lines = [
        f'2026-12-30T02:{i//60:02d}:{i%60:02d}+00:00 TRAIN{i:03d} EventID=4624 LogonType=3 TargetUserName=svc_training IpAddress=10.0.2.15'
        for i in range(105)
    ] + [
        f'2026-12-30T03:{i//60:02d}:{i%60:02d} TRAIN01 EventID=4624 LogonType=3 TargetUserName=svc_training IpAddress=10.0.2.15'
        for i in range(104)
    ] + [
        f'Dec 30 04:00:{i:02d} TRAIN01 sshd[123]: Accepted password for svc_training from 10.0.2.15 port 2222 ssh2'
        for i in range(7)
    ] + ['2026-12-30T02:00:00+00:00 TRAIN02 EventID=4624 LogonType=3 TargetUserName=other_training IpAddress=10.0.2.16']
    page.goto(url)
    page.locator('#logs').fill('\n'.join(lines))
    activate(page.locator('#analyze'))
    activate(page.locator('[data-view="expert"]'))
    activate(page.locator('#tab-entities'))
    activate(page.locator('#entityResults [data-entity="user:svc_training"]'))
    expect(page.locator('#drawerBody h2')).to_have_text('svc_training')
    utc = page.locator('[data-clock-id="abs"]')
    local = page.locator('[data-clock-id="dated-local"]')
    yearless = page.locator('[data-clock-id="yearless"]')

    def ids(group):
        return [int(v[1:]) for v in group.locator('.timeline [data-line]').all_inner_texts()]

    assert ids(utc) == list(range(1, 67))
    assert ids(local) == list(range(106, 172))
    assert ids(yearless) == list(range(210, 217))
    expect(yearless.get_by_role('group')).to_have_count(0)
    activate(utc.get_by_role('button', name='Next timeline page'))
    expect(utc.get_by_role('status')).to_have_text('67–105 of 105')
    expect(utc.get_by_role('button',name='Previous timeline page')).to_be_focused()
    assert ids(utc) == list(range(67, 106))
    assert ids(local) == list(range(106, 172))
    activate(local.get_by_role('button',name='Next timeline page'))
    expect(local.get_by_role('status')).to_have_text('67–104 of 104')
    assert ids(local) == list(range(172, 210))
    assert ids(utc) == list(range(67, 106))
    activate(page.locator('#entityReverse'))
    assert ids(utc) == list(range(105, 39, -1))
    assert ids(local) == list(range(209, 143, -1))
    assert ids(yearless) == list(range(216, 209, -1))
    activate(utc.get_by_role('button',name='Next timeline page'))
    assert ids(utc) == list(range(39, 0, -1))
    assert ids(local) == list(range(209, 143, -1))
    assert page.locator('#drawer').evaluate('e => e.scrollWidth <= e.clientWidth + 1')
    activate(utc.locator('[data-line="1"]'))
    expect(page.locator('#row-1')).to_be_visible()
    expect(page.locator('#row-1 [data-inspect]')).to_be_focused()
    return_button = page.locator('#returnToEntityTimeline')
    expect(return_button).to_be_visible()
    activate(return_button)
    expect(page.locator('#drawerBody h2')).to_have_text('svc_training')
    expect(page.locator('#entityReverse')).to_have_attribute('aria-pressed','true')
    assert ids(utc) == list(range(39, 0, -1))
    assert ids(local) == list(range(209, 143, -1))
    assert ids(yearless) == list(range(216, 209, -1))
    expect(utc.locator('[data-line="1"]')).to_be_focused()
    activate(local.get_by_role('button',name='Next timeline page'))
    assert ids(local) == list(range(143, 105, -1))
    activate(local.locator('[data-line="106"]'))
    expect(page.locator('#row-106')).to_be_visible()
    activate(return_button)
    assert ids(utc) == list(range(39, 0, -1))
    assert ids(local) == list(range(143, 105, -1))
    expect(local.locator('[data-line="106"]')).to_be_focused()
    # Opening a clock's event count is a filtered view, not a new entity.
    clock_button = utc.locator('.clock-count')
    activate(clock_button)
    expect(page.locator('#queryCount')).to_have_text('105 of 217')
    expect(return_button).to_have_text('← Back to entity')
    activate(return_button)
    expect(clock_button).to_be_focused()
    assert ids(utc) == list(range(39, 0, -1))
    assert ids(local) == list(range(143, 105, -1))
    # A related-entity count returns to the same search and later page.
    hosts = page.locator('[data-related-group="host"]')
    search = hosts.locator('input')
    search.fill('TRAIN0')
    activate(hosts.get_by_role('button', name='Next related hosts page'))
    expect(hosts.get_by_role('status')).to_contain_text('31–60')
    count = hosts.locator('.related-count').first
    pivot = count.get_attribute('data-entity-type-filter')
    activate(count)
    expect(page.locator('#query')).to_have_value(pivot)
    expect(return_button).to_have_text('← Back to entity')
    activate(return_button)
    expect(search).to_have_value('TRAIN0')
    expect(hosts.get_by_role('status')).to_contain_text('31–60')
    expect(count).to_have_attribute('data-entity-type-filter', pivot)
    expect(count).to_be_focused()
    assert ids(utc) == list(range(39, 0, -1))
    # Opening a related name keeps the parent entity and its exact search page.
    host = hosts.locator('[data-entity]').first
    host_ref = host.get_attribute('data-entity')
    host_name = host_ref.split(':', 1)[1]
    activate(host)
    expect(page.locator('#drawerBody h2')).to_have_text(host_name)
    related_back = page.locator('#backToRelatedEntity')
    expect(related_back).to_have_accessible_name('Back to svc_training')
    # A linked entity can itself be followed, then return one step at a time.
    user = page.locator('[data-related-group="user"] [data-entity="user:svc_training"]')
    activate(user)
    expect(page.locator('#drawerBody h2')).to_have_text('svc_training')
    expect(related_back).to_have_accessible_name('Back to ' + host_name)
    activate(related_back)
    expect(page.locator('#drawerBody h2')).to_have_text(host_name)
    expect(user).to_be_focused()
    # The child's event pivot restores the same parent link as well.
    activate(page.locator('#drawerBody > .row [data-filter]'))
    activate(return_button)
    expect(page.locator('#drawerBody h2')).to_have_text(host_name)
    expect(related_back).to_have_accessible_name('Back to svc_training')
    activate(related_back)
    expect(page.locator('#drawerBody h2')).to_have_text('svc_training')
    expect(search).to_have_value('TRAIN0')
    expect(hosts.get_by_role('status')).to_contain_text('31–60')
    expect(host).to_have_attribute('data-entity', host_ref)
    expect(host).to_be_focused()
    assert ids(utc) == list(range(39, 0, -1))
    assert ids(local) == list(range(143, 105, -1))
    expect(related_back).to_have_count(0)
    # Type count and all-events shortcuts also return to the entity.
    type_button = page.locator('#drawerBody > .chips > [data-entity-type-filter]').first
    activate(type_button)
    activate(return_button)
    expect(type_button).to_be_focused()
    all_button = page.locator('#drawerBody > .row > [data-filter]')
    activate(all_button)
    expect(page.locator('#queryCount')).to_have_text('216 of 217')
    activate(return_button)
    expect(all_button).to_be_focused()
    expect(search).to_have_value('TRAIN0')
    expect(hosts.get_by_role('status')).to_contain_text('31–60')
    # New explicit jump replaces the timeline breadcrumb rather than
    # returning to a stale prior entity line.
    activate(local.locator('[data-line="106"]'))
    page.locator('#lineJumpInput').fill('217')
    activate(page.locator('#lineJump button'))
    expect(page.locator('#row-217')).to_be_visible()
    expect(return_button).to_have_count(0)
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth + 1')
    assert not errors, errors
    assert not outside, outside


if __name__ == '__main__':
    root = Path(__file__).resolve().parents[1]
    with ThreadingHTTPServer(('127.0.0.1', 0), partial(Quiet, directory=root)) as server:
        threading.Thread(target=server.serve_forever,daemon=True).start()
        url=f'http://127.0.0.1:{server.server_port}/'
        with sync_playwright() as p:
            browser=p.chromium.launch(executable_path=os.getenv('SIGNAL_CHROMIUM') or None)
            for width,height,theme in ((1440,1000,'light'),(320,720,'dark')):
                mobile=width==320
                with browser.new_context(viewport={'width':width,'height':height},color_scheme=theme,is_mobile=mobile,has_touch=mobile,reduced_motion='reduce') as context:
                    exercise(context.new_page(),url,mobile)
                print(f'{width}px {theme}: independent timeline pages and exact line passed')
            browser.close()
        server.shutdown()
