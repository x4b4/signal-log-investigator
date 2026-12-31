"""Real browser: secondary prevention guidance keeps compact defaults and exact proof."""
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

    page.goto(url)
    sample = page.evaluate("async () => (await import('./js/samples.js')).SCENARIOS.find(s => s.id === 'ransomware').text")
    page.locator("#logs").fill(sample)
    activate(page.locator("#analyze"))
    for view in ("simple", "expert"):
        activate(page.locator(f"[data-view={view}]"))
        more = page.locator(".more-safeguards")
        expect(more).to_have_count(1)
        expect(more.locator("summary")).to_have_text("Show 1 more safeguard")
        expect(more.locator("ul")).to_be_hidden()
        expect(page.locator(".prevent").first.locator(":scope > li")).to_have_count(3)
        activate(more.locator("summary"))
        expect(more.locator("ul li")).to_have_count(1)
        expect(more.locator("li")).to_contain_text("Turn on tamper protection in Microsoft Defender.")
        assert more.evaluate("(el) => el.scrollWidth <= el.clientWidth + 1")
    activate(more.locator('[data-finding="defender-off:frontdesk"]'))
    expect(page.locator("#drawer")).to_have_attribute("aria-hidden", "false")
    expect(page.locator("#drawerBody .evidence .ev")).not_to_have_count(0)
    evidence = page.locator("#drawerBody .evidence .ev code").first.inner_text()
    assert evidence in sample
    activate(page.locator("#drawerBody [data-verdict=benign]"))
    page.keyboard.press("Escape")
    expect(page.locator(".more-safeguards")).to_have_count(0)
    expect(page.locator(".prevent").first.locator(":scope > li")).to_have_count(3)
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
                with browser.new_context(viewport={"width":width,"height":height},color_scheme=theme,
                                         is_mobile=mobile,has_touch=mobile,reduced_motion="reduce") as context:
                    exercise(context.new_page(),url,mobile)
                print(f"{width}px {theme}: extra prevention, exact proof and harmless exclusion passed")
            browser.close()
        server.shutdown()
