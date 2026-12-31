"""Saved-case search keyboard regression, using only fictional logs."""
import os
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from playwright.sync_api import sync_playwright


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def exercise(page, url, mobile):
    errors, dialogs = [], []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
    page.goto(url)

    def activate(selector):
        node = page.locator(selector)
        if mobile:
            node.tap()
        else:
            node.focus()
            node.press("Enter")

    for name in ("Alpha practice case", "Beta practice case", "Bravo practice case"):
        page.locator("#logs").fill("Dec 30 01:00:00 example sshd[10]: Accepted password for test from 192.0.2.1 port 1234 ssh2")
        activate("#analyze")
        page.wait_for_selector("#workspace")
        page.locator("#caseName").fill(name)
        page.wait_for_function("!document.getElementById('saveCase').disabled")
        activate("#saveCase")
        activate("#backBtn")
        page.wait_for_selector("#intake")

    search = page.locator("#savedSearch")
    buttons = page.locator("#savedList [data-open-case]")
    search.fill("practice")
    assert buttons.count() == 3
    search.press("Enter")
    assert page.locator("#intake").is_visible()
    search.press("ArrowDown")
    assert buttons.nth(0).evaluate("(el) => document.activeElement === el")
    page.keyboard.press("End")
    assert buttons.nth(2).evaluate("(el) => document.activeElement === el")
    page.keyboard.press("ArrowUp")
    assert buttons.nth(1).evaluate("(el) => document.activeElement === el")
    page.keyboard.press("Home")
    assert buttons.nth(0).evaluate("(el) => document.activeElement === el")
    page.keyboard.press("Escape")
    assert search.evaluate("(el) => document.activeElement === el")
    search.fill("missing")
    search.press("Enter")
    assert buttons.count() == 0 and page.locator("#intake").is_visible()
    search.fill("Beta")
    search.press("Enter")
    page.wait_for_selector("#workspace")
    assert page.locator("#caseName").input_value() == "Beta practice case"
    assert page.locator("#tab-overview").evaluate("(el) => document.activeElement === el")

    # The new shortcut must not bypass the usual unsaved-work warning.
    page.locator("#caseNotes").fill("Unsaved fictional note")
    activate("#backBtn")
    page.wait_for_selector("#intake")
    search.fill("Alpha")
    search.press("Enter")
    assert page.locator("#intake").is_visible()
    assert any("isn't saved" in msg for msg in dialogs)
    page.go_forward()
    page.wait_for_selector("#workspace")
    assert page.locator("#caseNotes").input_value() == "Unsaved fictional note"
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert not errors, errors


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    with ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=root)) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.getenv("SIGNAL_CHROMIUM") or None)
            for width, height, theme in ((1440, 1000, "light"), (320, 720, "dark")):
                page = browser.new_page(viewport={"width": width, "height": height}, color_scheme=theme,
                    is_mobile=width == 320, has_touch=width == 320, reduced_motion="reduce")
                exercise(page, f"http://127.0.0.1:{server.server_port}/", width == 320)
                page.close()
                print(f"{width}px {theme}: saved-case keyboard checks passed")
            browser.close()
        server.shutdown()
