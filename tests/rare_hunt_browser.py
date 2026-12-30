"""Real browser: browse all rare-frequency groups and return to the same page."""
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

    def web(agent):
        return f'192.0.2.5 - - [30/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "{agent}"'

    def sudo(command):
        return f'2026-12-30T10:00:00Z example sudo: user : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND={command}'

    lines = []
    for i in range(1, 22):
        lines.extend([web(f'TrainingAgent-{i:02d}'), sudo(f'/opt/training-{i:02d}')])
    lines.extend([web('TrainingAgent-01'), web('TrainingAgent-01'), sudo('/opt/training-01 arg'), sudo('/opt/training-01 other')])
    page.goto(url)
    page.locator("#logs").fill("\n".join(lines))
    activate(page.locator("#analyze"))
    activate(page.locator("[data-view=expert]"))
    activate(page.locator("#tab-hunt"))
    for hunt, label, evidence in (
        ("rare-agents", "TrainingAgent-01", ["row-1", "row-43", "row-44"]),
        ("rare-commands", "/opt/training-01", ["row-2", "row-45", "row-46"]),
    ):
        detail = page.locator(f"[data-hunt-id={hunt}]")
        if not detail.evaluate("(d) => d.open"):
            activate(detail.locator("summary"))
        expect(detail.locator("summary .hunt-n")).to_have_text("21")
        expect(detail.locator("tbody tr")).to_have_count(15)
        expect(detail.get_by_role("status")).to_have_text("1–15 of 21")
        activate(detail.get_by_role("button", name="Next hunt page"))
        expect(detail.get_by_role("status")).to_have_text("16–21 of 21")
        expect(detail.locator("tbody tr")).to_have_count(6)
        expect(detail.locator("tbody tr").last).to_contain_text(label)
        proof = detail.get_by_role("button", name=f"View all 3 supporting lines: {label}", exact=True)
        activate(proof)
        expect(page.locator("#queryCount")).to_have_text("3 of 3")
        assert page.locator("#eventRows tr").evaluate_all("rows=>rows.map(r=>r.id)") == evidence
        activate(page.locator("#returnToHunt"))
        expect(detail.get_by_role("status")).to_have_text("16–21 of 21")
        expect(proof).to_be_focused()
        activate(detail.get_by_role("button", name="Previous hunt page"))
        expect(detail.locator("tbody tr")).to_have_count(15)
        query = detail.locator("[data-hunt-query]")
        expect(query).to_have_value("")
        query.fill("THREE-NOT-FOUND")
        expect(detail.get_by_role("status")).to_have_text("0 of 21 leads")
        expect(detail.locator("[data-hunt-rows]")).to_contain_text("No matching leads")
        term = label.upper() + (" 3 request(s)" if hunt == "rare-agents" else " 3 run(s)")
        query.fill(term)
        expect(detail.get_by_role("status")).to_have_text("1 of 21 leads")
        expect(detail.locator("tbody tr")).to_have_count(1)
        activate(proof)
        expect(page.locator("#queryCount")).to_have_text("3 of 3")
        assert page.locator("#eventRows tr").evaluate_all("rows=>rows.map(r=>r.id)") == evidence
        activate(page.locator("#returnToHunt"))
        expect(query).to_have_value(term)
        expect(proof).to_be_focused()
        query.fill("")
        expect(detail.get_by_role("status")).to_have_text("1–15 of 21")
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
            for width, height, theme in ((1440, 1000, "light"), (320, 720, "dark")):
                mobile = width == 320
                with browser.new_context(viewport={"width": width, "height": height}, color_scheme=theme,
                    is_mobile=mobile, has_touch=mobile, reduced_motion="reduce") as context:
                    exercise(context.new_page(), url, mobile)
                print(f"{width}px {theme}: frequency groups and exact proof passed")
            browser.close()
        server.shutdown()
