"""Related findings identify exact shared proof without replacing the full finding."""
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
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))

    def activate(loc):
        if mobile:
            loc.tap()
        else:
            loc.focus()
            loc.press("Enter")

    lines = [f"Dec 30 10:00:0{i} example sshd[10]: Failed password for user{i} from 192.0.2.21 port 1234 ssh2" for i in range(9)]
    lines.append("Dec 30 10:00:09 example sshd[10]: Accepted password for user8 from 192.0.2.21 port 1234 ssh2")
    page.goto(url)
    page.locator("#logs").fill("\n".join(lines))
    activate(page.locator("#analyze"))
    activate(page.locator("[data-view=expert]"))
    activate(page.locator("#tab-findings"))
    spray = page.locator('#view-findings [data-finding="spray:192.0.2.21"]')
    expect(spray.locator(".fr-meta")).to_contain_text("9 lines")
    expect(spray.locator(".fr-meta")).not_to_contain_text("shared")
    activate(spray)
    related = page.locator("#drawerBody .related-findings")
    expect(related.locator("button")).to_have_count(2)
    success = related.locator('[data-finding="success-after-fail:192.0.2.21"]')
    expect(success.locator(".fr-meta")).to_contain_text("9 shared lines")
    expect(related.locator('[data-finding="brute-force:192.0.2.21"] .fr-meta')).to_contain_text("9 shared lines")
    assert related.evaluate("(el) => el.scrollWidth <= el.clientWidth + 1")
    activate(success)
    expect(page.locator("#drawerBody .evidence .ev")).to_have_count(10)
    expect(page.locator("#drawerBody .related-findings [data-finding='spray:192.0.2.21'] .fr-meta")).to_contain_text("9 shared lines")
    # Open the same finding via a related entity, preserving its parent trail.
    activate(page.locator('#drawerClose'))
    activate(page.locator('#tab-entities'))
    activate(page.locator('#entityResults [data-entity="host:example"]'))
    entity_link = page.locator('#drawerBody [data-related-group="src"] [data-entity="src:192.0.2.21"]')
    activate(entity_link)
    expect(page.locator('#drawerBody h2')).to_have_text('192.0.2.21')
    expect(page.locator('#backToRelatedEntity')).to_have_accessible_name('Back to example')
    from_entity = page.locator('#entityFindingList [data-finding="spray:192.0.2.21"]')
    activate(from_entity)
    back = page.locator('#backToFindingEntity')
    expect(back).to_have_accessible_name('Back to 192.0.2.21')
    activate(page.locator('#drawerBody [data-verdict="benign"]'))
    expect(back).to_be_visible()
    # Both full evidence and a physical line preserve the source entity.
    activate(page.locator('#showFindingEvidence'))
    activate(page.locator('#returnToFinding'))
    expect(page.locator('#showFindingEvidence')).to_be_focused()
    expect(back).to_be_visible()
    activate(page.locator('#findingEvidencePage [data-line="9"]'))
    expect(page.locator('#row-9 [data-inspect]')).to_be_focused()
    activate(page.locator('#returnToFinding'))
    expect(page.locator('#findingEvidencePage [data-line="9"]')).to_be_focused()
    expect(back).to_be_visible()
    activate(page.locator('#showFindingContext'))
    activate(page.locator('#returnToFinding'))
    expect(page.locator('#showFindingContext')).to_be_focused()
    expect(back).to_be_visible()
    activate(back)
    expect(page.locator('#drawerBody h2')).to_have_text('192.0.2.21')
    expect(from_entity).to_be_focused()
    expect(from_entity).to_contain_text('benign')
    activate(page.locator('#backToRelatedEntity'))
    expect(page.locator('#drawerBody h2')).to_have_text('example')
    expect(entity_link).to_be_focused()
    # Opening a finding directly, rather than from an entity, has no stale Back.
    activate(page.locator('#drawerClose'))
    activate(page.locator('#tab-findings'))
    activate(spray)
    expect(back).to_have_count(0)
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
                page = browser.new_page(viewport={"width": width, "height": height}, color_scheme=theme,
                    is_mobile=mobile, has_touch=mobile, reduced_motion="reduce")
                exercise(page, url, mobile)
                page.close()
                print(f"{width}px {theme}: related proof exact shared counts passed")
            browser.close()
        server.shutdown()
