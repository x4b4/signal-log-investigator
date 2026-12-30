"""Optional real-browser regression: long cloud-call hunts."""
import json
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
    def line(i):
        return json.dumps({"eventTime":"2026-12-21T10:00:00Z","eventSource":"s3.amazonaws.com","eventName":"ListBuckets",
            "sourceIPAddress":"192.0.2.31", "userIdentity":{"type":"IAMUser","userName":f"tester{i:02d}","arn":f"arn:aws:iam::1:user/tester{i:02d}"}})
    page.locator("#logs").fill("\n".join(line(i) for i in range(1, 35)))
    activate(page.locator("#analyze"))
    activate(page.locator("[data-view=expert]"))
    activate(page.locator("#tab-hunt"))
    detail = page.locator("[data-hunt-id=rare-api]")
    activate(detail.locator("summary"))
    expect(detail.locator("summary .hunt-n")).to_have_text("34")
    rows = detail.locator("tbody tr")
    expect(rows).to_have_count(15)
    expect(rows.first).to_contain_text("tester01")
    expect(rows.last).to_contain_text("tester15")
    expect(detail.get_by_role("status")).to_have_text("1–15 of 34")
    activate(detail.get_by_role("button", name="Next hunt page"))
    expect(rows.first).to_contain_text("tester16")
    expect(rows.last).to_contain_text("tester30")
    activate(detail.get_by_role("button", name="Next hunt page"))
    expect(rows).to_have_count(4)
    expect(detail.get_by_role("status")).to_have_text("31–34 of 34")
    proof = detail.get_by_role("button", name="View all 1 supporting lines: tester34 · s3:ListBuckets")
    activate(proof)
    expect(page.locator("#view-events")).to_be_visible()
    expect(page.locator("#view-events")).to_contain_text("tester34")
    expect(page.locator("#view-events")).not_to_contain_text("tester33")
    activate(page.locator("#returnToHunt"))
    expect(detail).to_be_visible()
    expect(rows).to_have_count(4)
    expect(proof).to_be_focused()
    activate(detail.get_by_role("button", name="Previous hunt page"))
    activate(detail.get_by_role("button", name="Previous hunt page"))
    expect(rows.first).to_contain_text("tester01")
    # A new short case should not have paging controls or retain the old page.
    activate(page.locator("#saveCase"))
    activate(page.locator("#backBtn"))
    page.locator("#logs").fill("\n".join(line(i) for i in range(1, 4)))
    activate(page.locator("#analyze"))
    activate(page.locator("#tab-hunt"))
    activate(detail.locator("summary"))
    expect(rows).to_have_count(3)
    expect(detail.locator("[data-hunt-page]")).to_have_count(0)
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
                print(f"{width}px {theme}: cloud hunt pages and proof passed")
            browser.close()
        server.shutdown()
