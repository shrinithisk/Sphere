import os
import time
from playwright.sync_api import sync_playwright

DEMO_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_URL = "http://localhost:5174/"
REPO_URL = "https://github.com/shrinithisk/demo_app"
WEB_URL = "https://example.com"

CURSOR_INIT_SCRIPT = """
(() => {
  const initCursor = () => {
    if (document.getElementById('sphere-demo-cursor')) return;
    const cursor = document.createElement('div');
    cursor.id = 'sphere-demo-cursor';
    cursor.style.cssText = [
      'position: fixed',
      'width: 20px',
      'height: 20px',
      'border-radius: 50%',
      'background: rgba(82, 125, 165, 0.85)',
      'border: 2px solid #ffffff',
      'box-shadow: 0 2px 8px rgba(0,0,0,0.35)',
      'pointer-events: none',
      'z-index: 999999',
      'transform: translate(-50%, -50%)',
      'left: 960px',
      'top: 540px',
      'transition: transform 0.08s ease'
    ].join(';');
    document.body.appendChild(cursor);
    window.addEventListener('mousemove', (e) => {
      cursor.style.left = e.clientX + 'px';
      cursor.style.top = e.clientY + 'px';
    });
    window.addEventListener('mousedown', () => {
      cursor.style.transform = 'translate(-50%, -50%) scale(0.75)';
    });
    window.addEventListener('mouseup', () => {
      cursor.style.transform = 'translate(-50%, -50%) scale(1)';
    });
  };
  if (document.body) initCursor();
  else window.addEventListener('DOMContentLoaded', initCursor);
})();
"""


def move_and_click(page, locator):
    box = locator.bounding_box()
    if box:
        x = box["x"] + box["width"] / 2
        y = box["y"] + box["height"] / 2
        page.mouse.move(x, y, steps=25)
        time.sleep(0.15)
    locator.click()


def smooth_scroll(page, pixels=450, pause=1.5):
    page.evaluate(f"window.scrollBy({{ top: {pixels}, behavior: 'smooth' }})")
    time.sleep(pause)


def click_nav(page, label):
    btn = page.locator(f"aside button:has-text('{label}')").first
    if btn.count() > 0:
        move_and_click(page, btn)
        time.sleep(2.0)


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(
            viewport={"width": 1920, "height": 1080},
            record_video_dir=DEMO_DIR,
            record_video_size={"width": 1920, "height": 1080},
        )
        page = context.new_page()
        page.add_init_script(CURSOR_INIT_SCRIPT)

        # 1. Landing / Sign-In
        page.goto(BASE_URL, wait_until="networkidle")
        time.sleep(2.0)

        if page.locator("input[type='password']").count() > 0:
            user_input = page.locator("input:not([type='password'])").first
            pass_input = page.locator("input[type='password']").first
            move_and_click(page, user_input)
            user_input.fill("")
            user_input.type("demo_panel", delay=60)
            move_and_click(page, pass_input)
            pass_input.fill("")
            pass_input.type("DemoPass123!", delay=60)
            submit_btn = page.locator("button[type='submit']").first
            move_and_click(page, submit_btn)
            time.sleep(2.0)

        page.wait_for_selector("text=Overview", timeout=15000)
        time.sleep(1.5)

        # 2. Overview -> New Scan
        new_scan_btn = page.get_by_role("button", name="New Scan").first
        if new_scan_btn.count() > 0:
            move_and_click(page, new_scan_btn)
            time.sleep(0.5)

        url_input = page.locator("input[placeholder*='github.com']").last
        move_and_click(page, url_input)
        url_input.fill("")
        url_input.type(REPO_URL, delay=60)
        time.sleep(0.4)

        scan_btn = page.get_by_role("button", name="Scan Repository").first
        if scan_btn.count() == 0:
            scan_btn = page.locator("button:has-text('Scan')").last
        move_and_click(page, scan_btn)

        try:
            page.wait_for_selector("text=Top Security Findings", timeout=25000)
        except Exception:
            pass
        time.sleep(2.0)
        smooth_scroll(page, 450, 2.0)
        smooth_scroll(page, 450, 2.0)
        page.evaluate("window.scrollTo({ top: 0, behavior: 'smooth' })")
        time.sleep(1.0)

        # 3. ML Model
        click_nav(page, "ML Model")
        smooth_scroll(page, 400, 1.5)
        page.evaluate("window.scrollTo({ top: 0, behavior: 'smooth' })")

        # 4. Suggest Workflow
        click_nav(page, "Suggest Workflow")
        smooth_scroll(page, 300, 1.5)
        page.evaluate("window.scrollTo({ top: 0, behavior: 'smooth' })")

        # 5. Remediation
        click_nav(page, "Remediation")
        smooth_scroll(page, 450, 2.0)
        page.evaluate("window.scrollTo({ top: 0, behavior: 'smooth' })")

        # 6. Attack Surface
        click_nav(page, "Attack Surface")
        reach_btn = page.locator("button:has-text('Reachable Only')").first
        if reach_btn.count() > 0:
            move_and_click(page, reach_btn)
            time.sleep(1.5)
        smooth_scroll(page, 350, 1.5)
        page.evaluate("window.scrollTo({ top: 0, behavior: 'smooth' })")

        # 7. Web Applications
        click_nav(page, "Web Applications")
        web_input = page.locator("input[placeholder*='example.com']").first
        if web_input.count() > 0:
            move_and_click(page, web_input)
            web_input.fill("")
            web_input.type(WEB_URL, delay=60)
            auth_cb = page.locator("input[type='checkbox']").first
            if auth_cb.count() > 0:
                move_and_click(page, auth_cb)
            start_btn = page.locator("button:has-text('Start Assessment')").first
            if start_btn.count() > 0:
                move_and_click(page, start_btn)
                try:
                    page.wait_for_selector("text=Web Vulnerability Intelligence Graph", timeout=15000)
                except Exception:
                    pass
                time.sleep(2.0)
                smooth_scroll(page, 450, 2.0)
                smooth_scroll(page, 450, 2.0)
                page.evaluate("window.scrollTo({ top: 0, behavior: 'smooth' })")

        # 8. Agent Activity
        click_nav(page, "Agent Activity")
        smooth_scroll(page, 300, 1.5)

        # 9. Security Reports
        click_nav(page, "Security Reports")
        smooth_scroll(page, 350, 2.0)

        # 10. Settings
        click_nav(page, "Settings")
        smooth_scroll(page, 350, 2.0)

        video_path = page.video.path() if page.video else None
        context.close()
        browser.close()
        print("RECORDED_VIDEO:", video_path)


if __name__ == "__main__":
    main()
