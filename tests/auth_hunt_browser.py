"""Optional real-browser regression: long login-account and source hunts."""
import os
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from playwright.sync_api import expect, sync_playwright

class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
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
    def line(user, ip):
        return f"Dec 30 10:00:00 example sshd[10]: Accepted password for {user} from {ip} port 1234 ssh2"
    def review(hunt, count, name, excluded):
        activate(page.locator("#tab-hunt"))
        detail = page.locator(f"[data-hunt-id={hunt}]")
        if detail.get_attribute("open") is None:
            activate(detail.locator("summary"))
        expect(detail.locator("summary .hunt-n")).to_have_text(str(count))
        rows = detail.locator("tbody tr")
        expect(rows).to_have_count(15)
        activate(detail.get_by_role("button", name="Next hunt page"))
        expect(rows).to_have_count(count - 15)
        expect(detail.get_by_role("status")).to_have_text(f"16–{count} of {count}")
        proof = detail.get_by_role("button", name=f"View all 3 supporting lines: {name}")
        activate(proof)
        expect(page.locator("#view-events")).to_be_visible()
        expect(page.locator("#view-events")).to_contain_text(name)
        expect(page.locator("#view-events")).not_to_contain_text(excluded)
        activate(page.locator("#returnToHunt"))
        expect(detail).to_be_visible()
        expect(rows).to_have_count(count - 15)
        expect(proof).to_be_focused()
    lines = [line(f"tester{i:02d}", f"192.0.2.{j}")
        for i in range(1,22) for j in range(1,4)]
    page.locator("#logs").fill("\n".join(lines))
    activate(page.locator("#analyze"))
    activate(page.locator("[data-view=expert]"))
    review("many-sources", 21, "tester21", "tester20")
    activate(page.locator("#saveCase"))
    activate(page.locator("#backBtn"))
    lines = [line(f"tester{j:02d}", f"192.0.2.{i}")
        for i in range(1,22) for j in range(1,4)]
    page.locator("#logs").fill("\n".join(lines))
    activate(page.locator("#analyze"))
    review("wide-sources", 21, "192.0.2.21", "192.0.2.20")
    assert not errors, errors
    assert not outside, outside

if __name__ == "__main__":
    root=Path(__file__).resolve().parents[1]
    with ThreadingHTTPServer(("127.0.0.1",0),partial(Quiet,directory=root)) as server:
        threading.Thread(target=server.serve_forever,daemon=True).start()
        url=f"http://127.0.0.1:{server.server_port}/"
        with sync_playwright() as p:
            browser=p.chromium.launch(executable_path=os.getenv("SIGNAL_CHROMIUM") or None)
            for width,height,theme in ((1440,1000,"light"),(320,720,"dark")):
                mobile=width==320
                page=browser.new_page(viewport={"width":width,"height":height},color_scheme=theme,
                    is_mobile=mobile,has_touch=mobile,reduced_motion="reduce")
                exercise(page,url,mobile)
                page.close()
                print(f"{width}px {theme}: login hunt pages and proof passed")
            browser.close()
        server.shutdown()
