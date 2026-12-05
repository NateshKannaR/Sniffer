"""Real Chromium desktop and narrow-viewport acceptance checks."""

import os
import tempfile
import threading
import unittest
from pathlib import Path

from sentinel.server import WebServer, digest
from sentinel.store import Store


@unittest.skipUnless(
    os.environ.get("SENTINEL_BROWSER"), "Set SENTINEL_BROWSER to a Chromium executable"
)
class BrowserInvestigation(unittest.TestCase):
    def test_demo_investigation(self):
        from playwright.sync_api import expect, sync_playwright

        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "events.sqlite3")
            store.seed()
            token = "fixture-operator-access-" + "0" * 32
            with WebServer(
                ("127.0.0.1", 0), store, {"operator": digest(token)}, mode="demo"
            ) as server:
                worker = threading.Thread(target=server.serve_forever)
                worker.start()
                self.addCleanup(worker.join)
                self.addCleanup(server.shutdown)
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch(
                        executable_path=os.environ["SENTINEL_BROWSER"],
                        args=["--no-sandbox"],
                    )
                    page = browser.new_page(
                        viewport={"width": 1440, "height": 900}, reduced_motion="reduce"
                    )
                    errors = []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    page.goto(f"http://127.0.0.1:{server.server_port}/#token={token}")
                    page.get_by_role(
                        "heading", name="Unusual outbound connection"
                    ).wait_for()
                    edge = page.get_by_role(
                        "button", name="Flagged connection: 203.0.113.77 port 4444"
                    )
                    edge.focus()
                    page.keyboard.press("Enter")
                    expect(page.get_by_text("PID 4821", exact=False)).to_be_visible()
                    expect(
                        page.get_by_text("High domain label entropy", exact=True)
                    ).to_be_visible()
                    screenshot = os.environ.get("SENTINEL_SCREENSHOT")
                    if screenshot:
                        page.screenshot(path=screenshot, full_page=True)
                    page.get_by_role("button", name="2D", exact=True).click()
                    expect(edge).to_have_attribute("aria-pressed", "true")
                    page.get_by_role("button", name="Flows", exact=True).click()
                    table = page.get_by_role(
                        "table", name="Connections in the current view"
                    )
                    flagged = table.get_by_role(
                        "button", name="Flagged flow: 203.0.113.77 port 4444"
                    )
                    expect(flagged).to_have_attribute("aria-pressed", "true")
                    page.get_by_role("combobox", name="Protocol filter").select_option(
                        "UDP"
                    )
                    expect(flagged).to_have_count(0)
                    dns = table.get_by_role("button", name="Flow: 1.1.1.1 port 53")
                    dns.focus()
                    page.keyboard.press("Enter")
                    expect(dns).to_have_attribute("aria-pressed", "true")
                    page.get_by_role("combobox", name="Protocol filter").select_option(
                        ""
                    )
                    flagged.click()
                    page.get_by_role("button", name="TCP 203.0.113.77:4444").click()
                    expect(
                        page.get_by_role("complementary", name="Evidence inspector")
                    ).to_be_focused()
                    page.get_by_role("button", name="2D", exact=True).click()
                    expect(edge).to_have_attribute("aria-pressed", "true")
                    cursor = page.get_by_role("slider", name="Replay cursor")
                    cursor.focus()
                    cursor.press("Home")
                    expect(
                        page.get_by_text("This selection has no evidence", exact=False)
                    ).to_be_visible()
                    page.get_by_role("button", name="Ask analyst").click()
                    expect(
                        page.get_by_text("No matching event", exact=False)
                    ).to_be_visible()
                    page.get_by_role("button", name="Jump to next alert").click()
                    page.get_by_role("button", name="What changed?").click()
                    expect(
                        page.get_by_text("First matching observation", exact=False)
                    ).to_be_visible()
                    page.get_by_role("button", name="Response", exact=True).last.click()
                    page.get_by_role("button", name="Draft simulation").click()
                    expect(
                        page.get_by_text("Deny outbound IP", exact=True)
                    ).to_be_visible()
                    page.get_by_role("button", name="Approve simulation").click()
                    page.get_by_role("textbox", name="Operator reason").fill(
                        "Investigate the flagged outbound connection"
                    )
                    page.get_by_role("button", name="Confirm", exact=True).click()
                    expect(
                        page.get_by_text("apply · active · 203.0.113.77", exact=True)
                    ).to_be_visible()
                    page.get_by_role("button", name="Roll back simulation").click()
                    page.get_by_role("textbox", name="Operator reason").fill(
                        "Investigation complete"
                    )
                    page.get_by_role("button", name="Confirm", exact=True).click()
                    expect(
                        page.get_by_text(
                            "rollback · rolled_back · 203.0.113.77", exact=True
                        )
                    ).to_be_visible()
                    page.get_by_role(
                        "button", name="Return to latest", exact=True
                    ).click()
                    with page.expect_download() as export:
                        page.get_by_role("button", name="Export report").click()
                    self.assertNotIn("203.0.113.77", export.value.path().read_text())
                    page.set_viewport_size({"width": 390, "height": 844})
                    page.get_by_role("button", name="Processes", exact=True).click()
                    page.get_by_role("textbox", name="Find device or process").fill(
                        "node"
                    )
                    process = page.get_by_role("button", name="node PID 4821")
                    expect(process).to_be_visible()
                    process.focus()
                    page.keyboard.press("Enter")
                    expect(process).to_have_attribute("aria-pressed", "true")
                    self.assertTrue(
                        page.evaluate(
                            "document.documentElement.scrollWidth <= innerWidth"
                        )
                    )
                    self.assertTrue(
                        page.evaluate("""() => {
                      const inspector = document.getElementById('inspector');
                      const timeline = document.getElementById('timeline');
                      return inspector.getBoundingClientRect().bottom <= timeline.getBoundingClientRect().top;
                    }""")
                    )
                    mobile_screenshot = os.environ.get("SENTINEL_MOBILE_SCREENSHOT")
                    if mobile_screenshot:
                        page.screenshot(path=mobile_screenshot, full_page=True)
                    self.assertEqual(errors, [])
                    browser.close()


if __name__ == "__main__":
    unittest.main()
