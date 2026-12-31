"""Real browser: extra distinct explanations stay available and unknowns are counted."""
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

    commands = [f"/bin/cat /tmp/example-{i}" for i in range(19)]
    lines = [f"Nov 30 08:22:41 h sudo: eve : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND={c}" for c in commands + [commands[0], "/opt/unknown-training-program"]]
    page.goto(url)
    page.locator("#logs").fill("\n".join(lines))
    activate(page.locator("#analyze"))
    activate(page.locator("[data-view=expert]"))
    activate(page.locator("#tab-findings"))
    activate(page.locator('#view-findings [data-finding="priv-denied:eve"]'))
    box = page.locator("#commandExplanations")
    expect(box.locator("dt")).to_have_count(8)
    expect(box.locator("dt button")).to_have_text([f"L{i}" for i in range(1,9)])
    expect(box.get_by_role("status")).to_have_text("1–8 of 19")
    expect(page.locator("#drawerBody")).to_contain_text("1 distinct command Signal could not explain.")
    prev = box.get_by_role("button",name="Previous explanations")
    nex = box.get_by_role("button",name="Next explanations")
    expect(prev).to_be_disabled()
    activate(nex)
    expect(box.get_by_role("status")).to_have_text("9–16 of 19")
    activate(nex)
    expect(box.get_by_role("status")).to_have_text("17–19 of 19")
    expect(box.locator("dt")).to_have_count(3)
    expect(box.locator("dt code").last).to_have_text(commands[-1])
    expect(box.locator("dt button")).to_have_text(["L17", "L18", "L19"])
    expect(nex).to_be_disabled()
    expect(prev).to_be_focused()
    assert box.evaluate("(el) => el.scrollWidth <= el.clientWidth + 1")
    activate(prev)
    expect(box.get_by_role("status")).to_have_text("9–16 of 19")
    activate(page.locator("#drawerBody [data-verdict=benign]"))
    expect(box.get_by_role("status")).to_have_text("9–16 of 19")
    expect(page.locator("#drawerBody .evidence .ev")).to_have_count(21)
    activate(nex)
    activate(box.get_by_role("button", name="Show command evidence, line 19"))
    expect(page.locator("#drawer")).to_have_attribute("aria-hidden", "true")
    expect(page.locator("#view-events")).to_be_visible()
    expect(page.locator('#row-19 [data-inspect="19"]')).to_be_focused()
    activate(page.locator('#returnToFinding'))
    expect(box.get_by_role("status")).to_have_text("17–19 of 19")
    expect(box.get_by_role("button", name="Show command evidence, line 19")).to_be_focused()
    activate(box.get_by_role("button", name="Show command evidence, line 19"))
    expect(page.locator('#row-19 [data-inspect="19"]')).to_be_focused()
    activate(page.locator('#row-19 [data-inspect="19"]'))
    expect(page.locator("#drawerBody")).to_contain_text(lines[18])
    assert not errors, errors
    assert not outside, outside


def long_command(page, url, mobile):
    errors, outside = [], []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("request", lambda r: outside.append(r.url) if not r.url.startswith(url) else None)

    def activate(loc):
        if mobile:
            loc.tap()
        else:
            loc.focus()
            loc.press("Enter")

    command = "/usr/bin/curl -H 'X-Training: " + "a" * 175 + "<b>exercise</b>&' https://example.test/training"
    short = "/bin/cat /tmp/example"
    lines = [f"Nov 30 08:22:41 h sudo: eve : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND={c}" for c in [command, short, short]]
    page.goto(url)
    page.locator("#logs").fill("\n".join(lines))
    activate(page.locator("#analyze"))
    activate(page.locator("[data-view=expert]"))
    activate(page.locator("#tab-findings"))
    activate(page.locator('#view-findings [data-finding="priv-denied:eve"]'))
    box = page.locator("#commandExplanations")
    expect(box.locator("dt")).to_have_count(2)
    expect(box.locator("dt").first.locator("code").first).to_have_text(command[:157] + "…")
    details = box.locator("details.command-full")
    expect(details).to_have_count(1)
    expect(details).not_to_have_attribute("open", "")
    expect(details.locator("code")).not_to_be_visible()
    activate(details.locator("summary"))
    expect(details.locator("code")).to_have_text(command)
    expect(details.locator("code b")).to_have_count(0)
    assert box.evaluate("el => el.scrollWidth <= el.clientWidth + 1")
    activate(details.locator("summary"))
    expect(details.locator("code")).not_to_be_visible()
    activate(box.get_by_role("button", name="Show command evidence, line 1"))
    expect(page.locator('#row-1 [data-inspect="1"]')).to_be_focused()
    activate(page.locator('#row-1 [data-inspect="1"]'))
    expect(page.locator("#drawerBody")).to_contain_text(lines[0])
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
                with browser.new_context(viewport={"width":width,"height":height}, color_scheme=theme, is_mobile=mobile, has_touch=mobile, reduced_motion="reduce") as context:
                    exercise(context.new_page(), url, mobile)
                    long_command(context.new_page(), url, mobile)
                print(f"{width}px {theme}: distinct command explanations and raw evidence passed")
            browser.close()
        server.shutdown()
