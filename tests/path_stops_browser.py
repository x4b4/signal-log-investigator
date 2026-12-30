"""Browse every recorded path stop without widening the evidence."""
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

    def activate(locator):
        if mobile:
            locator.tap()
        else:
            locator.focus()
            locator.press("Enter")

    lines = [f"2026-12-30T02:04:0{i}+00:00 JUMP01 EventID=4625 LogonType=10 TargetUserName=svc_training IpAddress=203.0.113.88" for i in range(7)]
    lines += ["2026-12-30T02:05:30+00:00 JUMP01 EventID=4624 LogonType=10 TargetUserName=svc_training IpAddress=203.0.113.88", *[
        f"2026-12-30T02:14:{i:02d}+00:00 TRAIN{i:02d} EventID=4624 LogonType=3 TargetUserName=svc_training IpAddress=10.0.2.15" for i in range(1,23)]]
    page.goto(url)
    page.locator("#logs").fill("\n".join(lines))
    activate(page.locator("#analyze"))
    extra = page.locator("#view-overview .path-more")
    expect(extra).to_have_count(1)
    expect(extra.locator("summary")).to_have_text("Show 18 more computers")
    expect(extra.locator(".stop")).to_have_count(0)
    assert page.locator("#view-overview .path [data-entity^='host:TRAIN']").count() == 4
    activate(extra.locator("summary"))
    expect(extra.locator(".stop")).to_have_count(15)
    expect(extra.get_by_role("status")).to_have_text("1–15 of 18")
    visible = extra.locator("[data-entity^='host:TRAIN']").all_inner_texts()
    assert visible == [f"TRAIN{i:02d}" for i in range(5,20)]
    nxt = extra.get_by_role("button", name="Next stops")
    prev = extra.get_by_role("button", name="Previous stops")
    activate(nxt)
    expect(extra.get_by_role("status")).to_have_text("16–18 of 18")
    assert extra.locator("[data-entity^='host:TRAIN']").all_inner_texts() == ["TRAIN20","TRAIN21","TRAIN22"]
    expect(prev).to_be_focused()
    assert extra.evaluate("e => e.scrollWidth <= e.clientWidth + 1")
    activate(extra.locator("[data-entity='host:TRAIN22']"))
    expect(page.locator("#drawerBody h2")).to_have_text("TRAIN22")
    expect(page.locator("#drawerBody")).to_contain_text("Successful login")
    assert not errors, errors
    assert not outside, outside
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    with ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=root)) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/"
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.getenv("SIGNAL_CHROMIUM") or None)
            for width,height,theme in ((1440,1000,"light"),(320,720,"dark")):
                mobile=width==320
                with browser.new_context(viewport={"width":width,"height":height},color_scheme=theme,is_mobile=mobile,has_touch=mobile,reduced_motion="reduce") as context:
                    exercise(context.new_page(),url,mobile)
                print(f"{width}px {theme}: compact path and every recorded host passed")
            browser.close()
        server.shutdown()
