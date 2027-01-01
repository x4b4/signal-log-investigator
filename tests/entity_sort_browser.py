"""Sort entity tables independently, without changing risk or evidence."""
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

    lines = [f"Dec 30 10:00:0{i} lab-a sshd[10]: Failed password for alice from 192.0.2.10 port 1234 ssh2" for i in range(9)]
    lines += [f"Dec 30 10:01:{i:02d} lab-b sshd[10]: Accepted password for bob from 192.0.2.20 port 1234 ssh2" for i in range(15)]
    lines += [f"Dec 30 10:02:0{i} lab-c sshd[10]: Accepted password for carol from 192.0.2.30 port 1234 ssh2" for i in range(2)]
    page.goto(url)
    page.locator("#logs").fill("\n".join(lines))
    activate(page.locator("#analyze"))
    activate(page.locator("[data-view=expert]"))
    activate(page.locator("#tab-entities"))
    source = page.locator('#entityResults section').filter(has=page.get_by_role('heading', name='Sources', exact=True))
    accounts = page.locator('#entityResults section').filter(has=page.get_by_role('heading', name='Accounts', exact=True))
    hosts = page.locator('#entityResults section').filter(has=page.get_by_role('heading', name='Hosts', exact=True))
    def names(section):
        return section.locator("tbody [data-entity]").all_inner_texts()
    assert names(source) == ["192.0.2.10", "192.0.2.20", "192.0.2.30"]
    assert names(accounts) == ["alice", "bob", "carol"]
    assert names(hosts) == ["lab-a", "lab-b", "lab-c"]
    by_events = source.get_by_role("button", name="Sort sources by events")
    activate(by_events)
    expect(by_events).to_be_focused()
    expect(by_events.locator("..")).to_have_attribute("aria-sort", "descending")
    assert names(source) == ["192.0.2.20", "192.0.2.10", "192.0.2.30"]
    assert names(accounts) == ["alice", "bob", "carol"]
    activate(hosts.get_by_role("button", name="Sort hosts by events"))
    assert names(hosts) == ["lab-b", "lab-a", "lab-c"]
    activate(page.locator("#entityRiskOnly"))
    assert names(source) == ["192.0.2.10"]
    activate(page.locator("#clearEntityFilters"))
    assert names(source) == ["192.0.2.20", "192.0.2.10", "192.0.2.30"]
    first = source.locator('tbody [data-entity="src:192.0.2.20"]')
    activate(first)
    drawer = page.locator("#drawerBody")
    expect(drawer.locator("h2")).to_have_text("192.0.2.20")
    expect(drawer.locator("#entityTimeline .tl")).to_have_count(15)
    activate(drawer.get_by_role("button", name="Show in event table"))
    expect(page.locator("#queryCount")).to_have_text("15 of 26")
    activate(page.locator("#returnToEntityTimeline"))
    expect(drawer.locator("h2")).to_have_text("192.0.2.20")
    activate(page.locator("#drawerClose"))
    activate(page.locator("#tab-entities"))
    assert names(source) == ["192.0.2.20", "192.0.2.10", "192.0.2.30"]
    activate(source.get_by_role("button", name="Sort sources by findings"))
    assert names(source) == ["192.0.2.10", "192.0.2.20", "192.0.2.30"]
    # A nonzero count opens the exact entity findings at the top of the
    # existing drawer; zero is plain text. Close restores the count even
    # after a review redraws the source table.
    ref = 'src:192.0.2.10'
    original = source.locator(f'[data-entity="{ref}"]')
    activate(original)
    findings = drawer.locator('#entityFindingList [data-finding]')
    expected_ids = findings.evaluate_all("buttons => buttons.map(b => b.dataset.finding)")
    assert expected_ids
    activate(page.locator('#drawerClose'))
    finding_count = source.locator(f'[data-entity-findings="{ref}"]')
    expect(finding_count).to_have_text(str(len(expected_ids)))
    expect(source.locator('[data-entity-findings="src:192.0.2.30"]')).to_have_count(0)
    activate(finding_count)
    heading = drawer.locator('#entityFindingHeading')
    expect(heading).to_be_focused()
    assert heading.evaluate("(h) => h.compareDocumentPosition(document.querySelector('[data-related-group]')) & Node.DOCUMENT_POSITION_FOLLOWING")
    assert findings.evaluate_all("buttons => buttons.map(b => b.dataset.finding)") == expected_ids
    activate(findings.first)
    activate(drawer.locator('[data-verdict="benign"]'))
    activate(drawer.locator('#backToFindingEntity'))
    expect(findings.first).to_be_focused()
    expect(findings.first).to_contain_text('benign')
    assert findings.evaluate_all("buttons => buttons.map(b => b.dataset.finding)") == expected_ids
    assert heading.evaluate("(h) => h.compareDocumentPosition(document.querySelector('[data-related-group]')) & Node.DOCUMENT_POSITION_FOLLOWING")
    activate(page.locator('#drawerClose'))
    expect(finding_count).to_be_focused()
    for section, ref in [(accounts, 'user:alice'), (hosts, 'host:lab-a')]:
        count = section.locator(f'[data-entity-findings="{ref}"]')
        activate(count)
        expect(heading).to_be_focused()
        assert findings.count() == int(count.inner_text())
        activate(page.locator('#drawerClose'))
        expect(count).to_be_focused()
    # Restore the original review state before checking risk-only behavior.
    activate(finding_count)
    activate(findings.first)
    activate(drawer.locator('[data-verdict=""]'))
    activate(drawer.locator('#backToFindingEntity'))
    activate(page.locator('#drawerClose'))
    expect(finding_count).to_be_focused()
    name_button = source.get_by_role("button", name="Sort sources by name")
    activate(name_button)
    expect(name_button.locator("..")).to_have_attribute("aria-sort", "ascending")
    assert names(hosts) == ["lab-b", "lab-a", "lab-c"]
    search = page.locator("#entitySearch")
    search.fill("192.0.2.")
    assert names(source) == ["192.0.2.10", "192.0.2.20", "192.0.2.30"]
    # An exact count pivots directly, keeping the search and independent orders.
    activate(source.get_by_role("button", name="Sort sources by events"))
    count = source.get_by_role("button", name="Show 15 events for 192.0.2.20")
    activate(count)
    expect(page.locator("#queryCount")).to_have_text("15 of 26")
    assert page.locator("#eventRows tr").evaluate_all("rows => rows.map(r => r.id)") == [f"row-{i}" for i in range(10, 25)]
    activate(page.locator("#returnToEntityList"))
    expect(count).to_be_focused()
    expect(search).to_have_value("192.0.2.")
    assert names(source) == ["192.0.2.20", "192.0.2.10", "192.0.2.30"]
    search.fill("")
    assert names(hosts) == ["lab-b", "lab-a", "lab-c"]
    host_count = hosts.get_by_role("button", name="Show 9 events for lab-a")
    activate(host_count)
    expect(page.locator("#queryCount")).to_have_text("9 of 26")
    activate(page.locator("#returnToEntityList"))
    expect(host_count).to_be_focused()
    account_count = accounts.get_by_role("button", name="Show 2 events for carol")
    activate(account_count)
    expect(page.locator("#queryCount")).to_have_text("2 of 26")
    activate(page.locator("#clearEventFilters"))
    expect(page.locator("#returnToEntityList")).to_have_count(0)
    expect(page.locator("#queryCount")).to_have_text("26 of 26")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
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
                print(f"{width}px {theme}: entity table order and exact evidence passed")
            browser.close()
        server.shutdown()
