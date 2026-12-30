"""Optional real-browser regression; run with Python Playwright and Chromium installed.

Set SIGNAL_CHROMIUM for a non-default Chromium executable. No user logs are used.
"""
import os
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from playwright.sync_api import sync_playwright


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def check(page, url, mobile):
    dialogs, errors, outside = [], [], []
    approve = False

    def dialog(d):
        dialogs.append(d.message)
        d.accept() if approve else d.dismiss()

    page.on("dialog", dialog)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda r: outside.append(r.url) if not r.url.startswith(url) else None)

    def activate(selector):
        button = page.locator(selector).first
        if mobile:
            button.tap()
        else:
            button.focus()
            button.press("Enter")

    def back():
        activate("#backBtn")
        page.wait_for_selector("#intake")

    def notes():
        return page.locator("#caseNotes").input_value()

    page.goto(url)
    # Establish genuine unfinished practice progress.
    activate("#example")
    page.wait_for_selector("#workspace")
    activate("#quiz summary")
    page.locator("#q0").fill("203.0.113.42")
    back()
    assert page.locator("#practiceResume").is_visible()
    page.locator("#logs").fill(
        "Dec 30 02:00:00 test sshd[10]: Accepted password for student from 192.0.2.1 port 1234 ssh2"
    )
    activate("#analyze")
    page.wait_for_selector("#workspace")
    assert not dialogs
    page.locator("#caseNotes").fill("Fictional unsaved original")
    back()
    page.locator("#logs").fill("A separate fictional draft")
    for count, selector in enumerate(("#example", "#scenarioList [data-scenario]", "#practiceResume"), 1):
        activate(selector)
        assert len(dialogs) == count and "isn't saved" in dialogs[-1]
        assert page.locator("#intake").is_visible()
    assert page.locator("#logs").input_value() == "A separate fictional draft"
    page.go_forward()
    page.wait_for_selector("#workspace")
    assert notes() == "Fictional unsaved original"
    back()
    approve = True
    activate("#example")
    page.wait_for_selector("#workspace")
    assert len(dialogs) == 4 and notes() == ""
    back()
    activate("#example")
    page.wait_for_selector("#workspace")
    assert len(dialogs) == 4  # untouched examples are replaceable
    page.locator("#caseNotes").fill("Unsaved example edit")
    back()
    approve = False
    activate("#example")
    assert len(dialogs) == 5 and page.locator("#intake").is_visible()
    page.go_forward()
    page.wait_for_selector("#workspace")
    assert notes() == "Unsaved example edit"
    activate("#saveCase")
    back()
    activate("#example")
    page.wait_for_selector("#workspace")
    assert len(dialogs) == 5  # saved case is replaceable

    # The in-case Next button also replaces the investigation.
    quiz = page.locator("#quiz details")
    if quiz.get_attribute("open") is None:
        activate("#quiz summary")
    for i, value in enumerate(("203.0.113.42", "deploy", "sysupdate", "/var/log/auth.log.1")):
        page.locator("#q" + str(i)).fill(value)
    page.locator("#caseNotes").fill("Keep note when moving to next example")
    activate("#quizDone [data-next-case]")
    assert len(dialogs) == 6
    assert notes() == "Keep note when moving to next example"
    assert quiz.get_attribute("open") is not None
    approve = True
    activate("#quizDone [data-next-case]")
    assert len(dialogs) == 7 and notes() == ""
    assert not errors, errors
    assert not outside, outside


def main():
    root = Path(__file__).resolve().parents[1]
    with ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=root)) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/"
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.getenv("SIGNAL_CHROMIUM") or None)
            for width, height, theme in ((1440, 1000, "light"), (320, 720, "dark")):
                mobile = width == 320
                page = browser.new_page(
                    viewport={"width": width, "height": height}, has_touch=mobile,
                    is_mobile=mobile, color_scheme=theme, reduced_motion="reduce",
                )
                check(page, url, mobile)
                page.close()
                print(f"{width}px {theme}: example replacement checks passed")
            browser.close()
        server.shutdown()


if __name__ == "__main__":
    main()
