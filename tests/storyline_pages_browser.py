"""Real browser: all existing attack storylines are reachable with exact proof and plans."""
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

    lines = []
    for i in range(7):
        lines.extend(f"Dec 30 10:00:{j:02d} demo{i} sshd[10]: Failed password for user{i} from 192.0.2.{i+20} port 1234 ssh2" for j in range(12))
        lines.append(f"Dec 30 10:01:00 demo{i} sshd[10]: Accepted password for user{i} from 192.0.2.{i+20} port 1234 ssh2")
    page.goto(url)
    page.locator("#logs").fill("\n".join(lines))
    activate(page.locator("#analyze"))
    activate(page.locator("[data-view=simple]"))
    shortcut = page.locator("[data-all-storylines]")
    expect(shortcut).to_have_text("All 7 storylines (Expert)")
    activate(shortcut)
    expect(page.locator("#storylinesHeading")).to_be_focused()
    box = page.locator("#expertStorylines")
    prev = box.get_by_role("button", name="Previous storylines")
    nex = box.get_by_role("button", name="Next storylines")
    def verify(start, end):
        expect(box.get_by_role("status")).to_have_text(f"{start + 1}–{end} of 7")
        expect(box.locator(".story h3")).to_have_text([f"192.0.2.{i+20}" for i in range(start,end)])
        expect(box.locator(".story [data-replay]")).to_have_count(end-start)
        assert box.locator(".story [data-replay]").evaluate_all("els => els.map(e => +e.dataset.replay)") == list(range(start,end))
    verify(0, 3)
    expect(prev).to_be_disabled()
    activate(nex)
    verify(3, 6)
    activate(nex)
    verify(6, 7)
    expect(nex).to_be_disabled()
    expect(prev).to_be_focused()
    assert box.evaluate("(el) => el.scrollWidth <= el.clientWidth + 1")
    last = box.locator(".story")
    activate(last.locator("[data-replay]"))
    replay = page.locator("#replay")
    expect(replay).to_be_visible()
    expect(replay.locator(".evidence .ev code").first).to_have_text(lines[78])
    activate(replay.locator('[data-r="next"]'))
    expect(replay.locator('[data-r="count"]')).to_have_text("Step 2 of 2")
    line = replay.locator(".evidence .ev code").first.inner_text()
    activate(replay.locator('[data-r="proof"]'))
    expect(replay).to_be_hidden()
    expect(page.locator("#drawerBody .evidence .ev code").first).to_have_text(line)
    activate(page.locator("#drawerBody [data-verdict=confirmed]"))
    activate(page.locator("#backToReplay"))
    expect(replay).to_be_visible()
    expect(replay.locator('[data-r="count"]')).to_have_text("Step 2 of 2")
    expect(replay.locator('[data-r="play"]')).to_have_text("Play again")
    expect(replay.locator(".evidence .ev code").first).to_have_text(line)
    activate(replay.locator('[data-r="plan"]'))
    expect(replay).to_be_hidden()
    expect(last.locator("details.brief > summary")).to_be_focused()
    plan = last.locator("[data-plan]").first
    plan_key = plan.get_attribute("data-plan")
    assert plan_key.startswith("192.0.2.26:")
    plan.check()
    activate(prev)
    verify(3, 6)
    activate(nex)
    verify(6, 7)
    activate(last.locator("details.brief > summary"))
    expect(last.locator(f'[data-plan="{plan_key}"]')).to_be_checked()
    activate(last.locator('[data-finding="brute-force:192.0.2.26"]').first)
    expect(page.locator("#drawerBody .evidence .ev code").first).to_have_text(lines[78])
    expect(page.locator("#backToReplay")).to_have_count(0)
    activate(page.locator("#drawerBody [data-verdict=confirmed]"))
    verify(6, 7)
    page.keyboard.press("Escape")
    activate(prev)
    verify(3, 6)
    activate(nex)
    verify(6, 7)
    activate(last.locator("[data-replay]"))
    activate(replay.locator('[data-r="next"]'))
    activate(replay.locator('[data-r="proof"]'))
    expect(page.locator("#backToReplay")).to_be_visible()
    activate(page.locator("#drawerBody [data-verdict=benign]"))
    expect(page.locator("#backToReplay")).to_have_count(0)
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
                print(f"{width}px {theme}: all storyline pages, absolute indexes, plans and exact proof passed")
            browser.close()
        server.shutdown()
