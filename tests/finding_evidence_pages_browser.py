"""Real browser: all finding evidence remains directly readable in paged form."""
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
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("request", lambda r: outside.append(r.url) if not r.url.startswith(url) else None)

    def activate(loc):
        if mobile:
            loc.tap()
        else:
            loc.focus()
            loc.press("Enter")

    lines = [f"Nov 30 08:22:41 h sudo: eve : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/cat /tmp/example-{i % 3}" for i in range(85)]
    page.goto(url)
    page.locator("#logs").fill("\n".join(lines))
    activate(page.locator("#analyze"))
    activate(page.locator("[data-view=expert]"))
    activate(page.locator("#tab-findings"))
    activate(page.locator('#view-findings [data-finding="priv-denied:eve"]'))
    box = page.locator("#findingEvidencePage")
    prev = box.get_by_role("button", name="Previous evidence lines")
    nex = box.get_by_role("button", name="Next evidence lines")
    def verify(start, end):
        expect(box.get_by_role("status")).to_have_text(f"{start + 1}–{end} of 85")
        expect(box.locator(".ev button")).to_have_text([f"L{i+1}" for i in range(start,end)])
        expect(box.locator(".ev code")).to_have_text(lines[start:end])
    verify(0, 40)
    expect(prev).to_be_disabled()
    activate(nex)
    verify(40, 80)
    activate(nex)
    verify(80, 85)
    expect(nex).to_be_disabled()
    expect(prev).to_be_focused()
    assert box.evaluate("(el) => el.scrollWidth <= el.clientWidth + 1")
    activate(prev)
    verify(40, 80)
    activate(page.locator("#drawerBody [data-verdict=benign]"))
    verify(40, 80)
    activate(nex)
    verify(80, 85)
    activate(box.locator('[data-line="85"]'))
    expect(page.locator("#drawer")).to_have_attribute("aria-hidden", "true")
    expect(page.locator("#view-events")).to_be_visible()
    expect(page.locator('#row-85 [data-inspect="85"]')).to_be_focused()
    activate(page.locator('#returnToFinding'))
    verify(80, 85)
    expect(box.locator('[data-line="85"]')).to_be_focused()
    activate(box.locator('[data-line="85"]'))
    expect(page.locator('#row-85 [data-inspect="85"]')).to_be_focused()
    # An intentional new line jump must not carry a stale return link.
    page.locator('#lineJumpInput').fill('1')
    activate(page.locator('#lineJump button'))
    expect(page.locator('#row-1 [data-inspect="1"]')).to_be_focused()
    expect(page.locator('#returnToFinding')).to_have_count(0)
    assert not errors, errors
    assert not outside, outside


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    with ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=root)) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/"
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.getenv("SIGNAL_CHROMIUM") or None)
            for width, height, theme in ((1440,1000,"light"),(320,720,"dark")):
                mobile = width == 320
                with browser.new_context(viewport={"width":width,"height":height}, color_scheme=theme, is_mobile=mobile, has_touch=mobile, reduced_motion="reduce") as context:
                    exercise(context.new_page(), url, mobile)
                print(f"{width}px {theme}: all exact evidence pages, verdict and line navigation passed")
            browser.close()
        server.shutdown()
