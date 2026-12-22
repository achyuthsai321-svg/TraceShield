from playwright.sync_api import sync_playwright

secret = dict(l.split("=", 1) for l in open(".env").read().splitlines())
with sync_playwright() as pw:
    b = pw.chromium.launch()
    p = b.new_page(viewport={"width": 1440, "height": 960})
    p.set_default_timeout(5500)
    p.on("pageerror", lambda e: print("error", e))
    p.on("response", lambda r: print(r.status, r.url) if r.status >= 400 else None)

    def shot(n):
        p.wait_for_timeout(900)
        p.screenshot(path="docs/screenshots/" + n + ".png")

    def click(name):
        p.get_by_role("button", name=name, exact=True).first.click()

    def login(u):
        p.goto("http://127.0.0.1:8000")
        p.locator("input[name=name]").fill(u)
        p.locator("input[name=password]").fill(secret["TS_" + u.upper() + "_PASSWORD"])
        click("Sign in")
        p.get_by_text("Investigation queue").wait_for()

    login("l1")
    shot("overview")
    click("Inspect")
    shot("case")
    click("Relationships")
    shot("graph")
    click("Evidence")
    shot("integrity")
    click("Detections")
    shot("detections")
    click("Summarize evidence & show playbook")
    p.get_by_text("Deterministic evidence outline").wait_for()
    shot("summary")
    for n, out in [
        ("Event explorer", "events"),
        ("Alerts", "alerts"),
        ("Detection rules", "rules"),
        ("ATT&CK coverage", "coverage"),
        ("Reports", "reports"),
        ("Replay lab", "labs"),
    ]:
        click(n)
        shot(out)
    p.get_by_role("button", name="Start lab").nth(10).click()
    click("Pause")
    click("Step")
    shot("replay")
    click("Sign out")
    p.locator("input[name=name]").wait_for()
    login("admin")
    click("Administration")
    shot("admin")
    b.close()
