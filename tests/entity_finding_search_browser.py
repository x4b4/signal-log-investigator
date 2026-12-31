"""Long finding lists stay searchable and restore the exact entity view."""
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
    page.on("pageerror", lambda e: errors.append(str(e)))

    def activate(loc):
        if mobile:
            loc.tap()
        else:
            loc.focus()
            loc.press("Enter")

    lines = [f"Dec 30 10:00:0{j} example sshd[10]: Failed password for user{i} from 192.0.2.{i+1} port 1234 ssh2"
             for i in range(20) for j in range(9)]
    page.goto(url)
    page.locator("#logs").fill("\n".join(lines))
    activate(page.locator("#analyze"))
    activate(page.locator("[data-view=expert]"))
    activate(page.locator("#tab-entities"))
    activate(page.locator('#entityResults [data-entity="host:example"]'))
    drawer = page.locator('#drawerBody')
    search = drawer.locator('#entityFindingSearch')
    count = drawer.locator('#entityFindingCount')
    rows = drawer.locator('#entityFindingList [data-finding]')
    expect(count).to_have_text('1–12 of 20')
    expect(rows).to_have_count(12)
    search.fill('failed password')
    expect(count).to_have_text('1–12 of 20')
    activate(drawer.get_by_role('button', name='Next entity findings page'))
    expect(count).to_have_text('13–20 of 20')
    expect(rows).to_have_count(8)
    target = drawer.locator('#entityFindingList [data-finding="brute-force:192.0.2.20"]')
    activate(target)
    expect(drawer.locator('.evidence .ev')).to_have_count(9)
    activate(drawer.locator('#backToFindingEntity'))
    expect(search).to_have_value('failed password')
    expect(count).to_have_text('13–20 of 20')
    expect(target).to_be_focused()
    search.fill('user19')
    expect(count).to_have_text('1 of 1 · 20 total')
    expect(rows).to_have_count(1)
    activate(target)
    activate(drawer.locator('[data-verdict="benign"]'))
    activate(drawer.locator('#backToFindingEntity'))
    expect(search).to_have_value('user19')
    expect(target).to_be_focused()
    expect(target).to_contain_text('benign')
    search.fill('not-a-match')
    expect(count).to_have_text('0 of 20')
    expect(drawer.locator('#entityFindingList')).to_contain_text('No matching findings.')
    search.fill('')
    expect(count).to_have_text('1–12 of 20')
    short = drawer.locator('[data-related-group="src"] [data-entity="src:192.0.2.1"]')
    activate(short)
    expect(drawer.locator('#entityFindingSearch')).to_have_count(0)
    expect(rows).to_have_count(1)
    activate(drawer.locator('#backToRelatedEntity'))
    expect(short).to_be_focused()
    expect(count).to_have_text('1–12 of 20')
    assert drawer.evaluate("el => el.scrollWidth <= el.clientWidth + 1")
    assert not errors, errors


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    with ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=root)) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/"
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.getenv("SIGNAL_CHROMIUM") or None)
            for width, height, theme in ((1440, 1000, "light"), (320, 720, "dark")):
                mobile = width == 320
                page = browser.new_page(viewport={"width": width, "height": height}, color_scheme=theme,
                    is_mobile=mobile, has_touch=mobile, reduced_motion="reduce")
                exercise(page, url, mobile)
                page.close()
                print(f"{width}px {theme}: entity finding search, pagination and Back passed")
            browser.close()
        server.shutdown()
