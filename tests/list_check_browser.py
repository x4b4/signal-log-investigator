"""Optional browser regression for local known-bad list search (Chromium)."""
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

    def activate(selector):
        button = page.locator(selector)
        if mobile:
            button.tap()
        else:
            button.focus()
            button.press("Enter")

    page.goto(url)
    page.locator("#logs").fill("\n".join(
        f"2026-12-30T01:00:0{i}Z example sshd[10]: Accepted publickey for student from 203.0.113.{ip} port 1234 ssh2"
        for i, ip in enumerate((7, 42))))
    activate("#badListBox summary")
    page.locator("#badList").fill("\n".join(f"203.0.113.{i}" for i in range(1, 61)))
    activate("#analyze")
    activate("[data-view=expert]")
    activate("#tab-coverage")
    activate("#listCoverage summary")
    rows = page.locator("#listCoverageRows tbody tr")
    search = page.locator("#listCoverageQuery")
    toggle = page.locator("#listCoverageMatched")
    expect(page.locator("#listCoverage summary")).to_contain_text("2 of 60 matched")
    expect(rows).to_have_count(50)
    activate('[data-list-step="1"]')
    expect(rows).to_have_count(10)
    search.fill("203.0.113.59")
    expect(rows).to_have_count(1)
    expect(rows.first).to_contain_text("203.0.113.59")
    expect(rows.first).to_contain_text("No match")
    expect(page.locator("#listCoverageCount")).to_have_text("1 of 60 entries")
    search.fill(" 203.0.113.42 ")
    expect(rows).to_have_count(1)
    expect(rows.first).to_contain_text("1 line")
    activate('#listCoverageRows [data-finding]')
    expect(page.locator("#drawer")).to_have_attribute("aria-hidden", "false")
    expect(page.locator("#drawerBody")).to_contain_text("203.0.113.42")
    activate("#drawerClose")
    search.fill("")
    activate("#listCoverageMatched")
    expect(toggle).to_have_attribute("aria-pressed", "true")
    expect(rows).to_have_count(2)
    expect(page.locator("#listCoverageCount")).to_have_text("2 of 60 entries")
    search.fill("203.0.113.59")
    expect(rows).to_have_count(0)
    expect(page.locator("#listCoverageRows")).to_contain_text("No matching list entries.")
    expect(page.locator("#listCoverage summary")).to_contain_text("2 of 60 matched")
    activate("#listCoverageMatched")
    expect(rows).to_have_count(1)
    expect(rows.first).to_contain_text("No match")
    search.fill("")
    activate("#listCoverageMatched")
    # Changing the check state should not reinterpret the unmatched list as safe.
    activate("#tab-rules")
    rule = page.locator('[data-rule="on-list"]')
    rule.uncheck()
    activate("#tab-coverage")
    expect(page.locator("#listCoverage summary")).to_contain_text("Not checked")
    expect(toggle).to_have_count(0)
    search.fill("203.0.113.42")
    expect(rows).to_have_count(1)
    expect(rows.first).to_contain_text("Not checked")
    expect(page.locator("#listCoverageRows [data-finding]")).to_have_count(0)
    # A short replacement list has no extra search controls.
    activate("#saveCase")
    activate("#backBtn")
    expect(page.locator("#intake")).to_be_visible()
    if page.locator("#badListBox").get_attribute("open") is None:
        activate("#badListBox summary")
    page.locator("#badList").fill("203.0.113.7")
    activate("#analyze")
    activate("#tab-coverage")
    activate("#listCoverage summary")
    expect(rows).to_have_count(1)
    expect(rows.first).to_contain_text("203.0.113.7")
    expect(search).to_have_count(0)
    expect(toggle).to_have_count(0)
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
                page = browser.new_page(viewport={"width": width, "height": height}, color_scheme=theme,
                    is_mobile=mobile, has_touch=mobile, reduced_motion="reduce")
                exercise(page, url, mobile)
                page.close()
                print(f"{width}px {theme}: known-bad list search passed")
            browser.close()
        server.shutdown()
