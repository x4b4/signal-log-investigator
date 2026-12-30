"""Optional browser regression for the native unsaved-case warning.

Run with Python Playwright and Chromium. SIGNAL_CHROMIUM selects an installed
binary if needed. New contexts use only synthetic examples.
"""
import os
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from playwright.sync_api import Error, TimeoutError, sync_playwright


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def exercise(page, url, mobile):
    dialogs, errors = [], []
    approve = False
    page.on("pageerror", lambda e: errors.append(str(e)))

    def dialog(d):
        dialogs.append(d.type)
        d.accept() if approve else d.dismiss()

    page.on("dialog", dialog)

    def activate(selector):
        button = page.locator(selector)
        if mobile:
            button.tap()
        else:
            button.focus()
            button.press("Enter")

    def navigate(n, blocked=False):
        target = f"{url}?page={n}"
        before = len(dialogs)
        try:
            page.goto(target, wait_until="domcontentloaded")
        except Error as e:
            assert blocked and "ERR_ABORTED" in str(e), e
        if blocked:
            assert len(dialogs) == before + 1 and dialogs[-1] == "beforeunload", (target, page.url, dialogs, before, mobile)
            assert page.url != target
        else:
            assert page.url == target
            assert len(dialogs) == before

    page.goto(url)
    navigate(1)  # first visit has no case to lose
    activate("#example")
    page.wait_for_selector("#workspace")
    navigate(2)  # untouched example can be replaced freely
    activate("#example")
    page.wait_for_selector("#workspace")
    activate("#caseNotes") if mobile else page.locator("#caseNotes").click()
    page.locator("#caseNotes").fill("Unsaved fictional example note")
    assert page.evaluate("navigator.userActivation.hasBeenActive")
    navigate(3, blocked=True)
    assert page.locator("#caseNotes").input_value() == "Unsaved fictional example note"

    # Native reload also protects the same note.
    before = len(dialogs)
    try:
        page.reload(wait_until="domcontentloaded", timeout=2000)
    except Error as e:
        # Chromium may report canceled reload as a navigation timeout. The
        # dialog and the exact surviving note below establish the cancellation.
        assert isinstance(e, TimeoutError) or "ERR_ABORTED" in str(e)
    assert len(dialogs) == before + 1 and dialogs[-1] == "beforeunload"
    assert page.locator("#caseNotes").input_value() == "Unsaved fictional example note"

    activate("#saveCase")
    navigate(4)  # a saved case does not keep the warning attached
    activate("#savedList [data-open-case]")
    page.wait_for_selector("#workspace")
    activate("#caseNotes") if mobile else page.locator("#caseNotes").click()
    page.locator("#caseNotes").fill("Unsaved update to saved case")
    activate("#backBtn")
    page.wait_for_selector("#intake")
    navigate(5, blocked=True)  # Back has not discarded the old investigation
    page.go_forward()
    page.wait_for_selector("#workspace")
    assert page.locator("#caseNotes").input_value() == "Unsaved update to saved case"
    activate("#saveCase")
    navigate(6)

    # Own unsaved log investigation is protected even before adding notes.
    page.locator("#logs").fill("Dec 30 01:00:00 example sshd[10]: Accepted password for test from 192.0.2.1 port 1234 ssh2")
    activate("#analyze")
    page.wait_for_selector("#workspace")
    navigate(7, blocked=True)
    assert page.locator("#workspace").is_visible()
    approve = True
    before = len(dialogs)
    page.goto(url + "?left=1", wait_until="domcontentloaded")
    assert page.url.endswith("?left=1")
    assert len(dialogs) == before + 1 and dialogs[-1] == "beforeunload"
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
                page = browser.new_page(
                    viewport={"width": width, "height": height}, color_scheme=theme,
                    is_mobile=mobile, has_touch=mobile, reduced_motion="reduce",
                )
                exercise(page, url, mobile)
                page.close()
                print(f"{width}px {theme}: case exit warning checks passed")
            browser.close()
        server.shutdown()
