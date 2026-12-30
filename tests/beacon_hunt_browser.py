"""Optional real-browser regression: every recorded connection timing lead."""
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
    def line(host, second, *, local=False, inbound=False, denied=False):
        return (f"2026-12-30T10:00:{second:02d}{'' if local else 'Z'} example kernel: "
            f"[UFW {'BLOCK' if denied else 'ALLOW'}] IN={'eth0' if inbound else ''} "
            f"OUT={'' if inbound else 'eth0'} SRC=192.0.2.{host} DST=198.51.100.20 "
            "PROTO=TCP SPT=51000 DPT=443")

    page.goto(url)
    lines = [line(host, second) for host in range(1, 22)
        for second in ((0, 1, 2, 3) if host == 21 else (0, 2, 4, 8))]
    lines += [line(20, 10, inbound=True), line(20, 12, denied=True),
        line(20, 15, local=True), line(20, 17, local=True),
        line(22, 0), line(22, 1), line(22, 2)]
    page.locator("#logs").fill("\n".join(lines))
    activate(page.locator("#analyze"))
    activate(page.locator("[data-view=expert]"))
    activate(page.locator("#tab-hunt"))
    detail = page.locator("[data-hunt-id=beacons]")
    activate(detail.locator("summary"))
    expect(detail.locator("summary .hunt-n")).to_have_text("21")
    rows = detail.locator("tbody tr")
    expect(rows).to_have_count(15)
    expect(rows.first).to_contain_text("192.0.2.21 → 198.51.100.20:443")
    expect(rows.last).to_contain_text("192.0.2.14 → 198.51.100.20:443")
    expect(detail.get_by_role("status")).to_have_text("1–15 of 21")
    activate(detail.get_by_role("button", name="Next hunt page"))
    expect(detail.get_by_role("status")).to_have_text("16–21 of 21")
    expect(rows).to_have_count(6)
    expect(rows.last).to_contain_text("192.0.2.20 → 198.51.100.20:443")
    proof = detail.get_by_role("button", name="View all 4 supporting lines: 192.0.2.20 → 198.51.100.20:443 · UTC")
    activate(proof)
    expect(page.locator("#view-events")).to_be_visible()
    expect(page.locator("#queryCount")).to_have_text("4 of 4")
    assert page.locator("#eventRows tr").evaluate_all("rows => rows.map(r => r.id)") == [
        "row-77", "row-78", "row-79", "row-80"]
    activate(page.locator("#returnToHunt"))
    expect(detail).to_be_visible()
    expect(rows).to_have_count(6)
    expect(proof).to_be_focused()
    activate(detail.get_by_role("button", name="Previous hunt page"))
    expect(rows).to_have_count(15)
    assert not errors, errors
    assert not outside, outside

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    with ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=root)) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/"
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.getenv("SIGNAL_CHROMIUM") or None)
            for width, height, theme in ((1440, 1000, "light"), (320, 720, "dark")):
                mobile = width == 320
                page = browser.new_page(viewport={"width":width,"height":height},color_scheme=theme,
                    is_mobile=mobile, has_touch=mobile, reduced_motion="reduce")
                exercise(page, url, mobile)
                page.close()
                print(f"{width}px {theme}: all connection timing leads and exact proof passed")
            browser.close()
        server.shutdown()
