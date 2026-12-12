"""Optional smoke test with Python Playwright and a local Chromium build."""
import os
import shutil
import subprocess
from contextlib import nullcontext
from pathlib import Path

from playwright.sync_api import sync_playwright


def check(browser, origin, mode):
    page = browser.new_page(viewport={"width": 390, "height": 844})
    page.set_default_timeout(12000)
    page.route("https://**", lambda route: route.abort())
    if mode == "static":
        page.route("**/api/demo-config", lambda route: route.fulfill(
            status=200, content_type="text/html", body="<html></html>"
        ))
    page.goto(origin)
    page.wait_for_selector("#agentes")
    if mode == "static":
        assert not page.locator("#agentes input").is_visible()
    else:
        page.wait_for_selector("#agentes input")
        assert page.locator("#agentes input").input_value() == origin + "/agent/mcp"
    if mode == "native":
        result = page.evaluate("""async () => {
            const context = document.modelContext;
            if (!context?.getTools || !context?.executeTool) return 'UNSUPPORTED';
            const catalog = await context.getTools();
            const tool = catalog.find(t => t.name === 'scriptkitty_status');
            return [catalog.length, JSON.parse(await context.executeTool(tool, {})).structuredContent.mode];
        }""")
        assert result == [8, "LAB"], result
    def agent_request(response):
        return response.url.endswith("/agent/mcp") and response.request.method == "POST"

    with page.expect_response(agent_request) if mode != "static" else nullcontext():
        page.locator(".agent-case button").click()
    page.wait_for_function("document.querySelector('#agentes output').innerText.includes('3/3')")
    assert page.evaluate("document.documentElement.scrollWidth") == 390
    page.select_option("#select-lang", "en")
    if mode == "native":
        assert page.evaluate("async () => (await document.modelContext.getTools()).length") == 8
    if mode == "http":
        page.goto(origin + "/console/?lang=pt")
        page.wait_for_function("window.__PATCHCAT_CONTROLLER__?.getState().connectionMode === 'LIVE_MCP_HTTP'")
        assert not page.locator("#input-mcp-token").count()
        page.locator('[data-fixture="payments-lab/unsafe-rollout"]').click()
        page.wait_for_function("window.__PATCHCAT_CONTROLLER__.getState().policyVerification?.status === 'VERIFIED_IN_LAB'")
        page.locator("#btn-pr-suggest").click()
        page.wait_for_function("""() => {
          const state = window.__PATCHCAT_CONTROLLER__.getState();
          return state.connectionMode === 'LIVE_MCP_HTTP' &&
              state.prSuggestion?.policyVerification?.releaseDecision === 'PENDING_HUMAN_APPROVAL';
        }""")
    print(mode, "OK")


if __name__ == "__main__":
    server = subprocess.Popen(
        ["node", "scripts/serve-public-demo.mjs"],
        cwd=Path(__file__).resolve().parents[2], stdout=subprocess.PIPE, text=True,
        env={**os.environ, "HOST": "127.0.0.1", "PORT": "0", "MCP_PORT": "0", "CERBERUS_MODE": "all"},
    )
    try:
        port = int(server.stdout.readline().split()[-1])
        with sync_playwright() as driver:
            for mode in ["http", "static", "native"]:
                flags = ["--enable-experimental-web-platform-features"] if mode == "native" else []
                browser = driver.chromium.launch(executable_path=shutil.which("chromium"), args=flags)
                try:
                    check(browser, f"http://127.0.0.1:{port}", mode)
                finally:
                    browser.close()
    finally:
        server.terminate()
        server.wait(timeout=10)
