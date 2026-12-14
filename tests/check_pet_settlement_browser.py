"""Chrome acceptance of the public offline report. Run with a generated .html path."""
from hashlib import sha256
from pathlib import Path
import shutil
import sys
from playwright.sync_api import sync_playwright


def check(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def exercise(page, path, width):
    errors, requests = [], []
    page.on("request", lambda r: requests.append(r.url))
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.set_default_timeout(5000)
    page.goto(path.as_uri())
    labels = ["宠物独立参战", "玩家骑乘出手", "连续培养 · 第一战", "连续培养 · 第二战"]
    outcomes = ["2 级 · 1/6", "1 级 · 1/2", "1 级 · 1/2", "2 级 · 0/6"]
    card = page.locator("article:visible")
    check(card.count() == 1 and page.locator("input").count() == 4, "default selection")
    if width in (1100, 390):
        page.screenshot(path=path.parent / f"review-{width}.png", full_page=True)
    for i in (0, 1, 2, 3, 3, 1, 0, 2):
        page.locator("label").nth(i).click()
        check(card.count() == 1 and card.locator("h2").inner_text() == labels[i], "selection")
        text = card.inner_text()
        check(("宠物经验 +3" if i == 0 else "宠物经验 +1") in text and outcomes[i] in text, "award")
        check(("宠物攻击" if i == 0 else "玩家攻击") in text, "actor")
        check(("记录伤害 1　" if i == 0 else "记录伤害 148") in text and "实际扣血 1" in text, "HP")
        card.locator("summary").click()
        origin = card.locator("code")
        check(origin.is_visible() and origin.inner_text().endswith("/battle_events/" + ("2" if i == 0 else "0")),
              "source pointer")
        check(page.evaluate("document.documentElement.scrollWidth") <= width, f"overflow at {width}")
        card.locator("summary").click()
    page.locator("input").nth(2).focus()
    page.keyboard.press("ArrowDown")
    check(card.locator("h2").inner_text() == labels[3], "keyboard selection")
    growth = page.locator(".growth")
    check(growth.locator("tbody td").all_inner_texts() ==
          ["106", "127", "106", "143", "95", "127", "111", "153"], "growth columns")
    growth.locator("summary").click()
    check("22 → 30" in growth.inner_text() and "21 → 29" in growth.inner_text(), "max HP")
    proof = page.locator(".delivery:not(.growth)")
    check("8 条有效通知" in proof.inner_text(), "eight settlements")
    check(proof.is_visible() and "两版复验通过" in proof.inner_text(), "verified delivery summary")
    check(proof.locator(".counts strong").all_inner_texts() == ["8 次", "8 次", "15 次", "23 次"],
          "per-run totals")
    proof.locator("summary").click()
    check(len(set(proof.locator("code").all_inner_texts())) == 2, "distinct run IDs")
    check(page.evaluate("document.documentElement.scrollWidth") <= width, "delivery overflow")
    page.emulate_media(media="print")
    check(card.count() == 4, "print all observations")
    check(requests == [path.as_uri()] and not errors, f"unexpected request or error {requests} {errors}")
    print(width, "8 selections with source lookup, keyboard, print, offline OK")


def main():
    path = Path(sys.argv[1]).resolve()
    executable = shutil.which("google-chrome") or shutil.which("chromium")
    check(executable, "Chrome or Chromium required")
    before = path.read_bytes()
    with sync_playwright() as driver:
        with driver.chromium.launch(executable_path=executable, headless=True) as browser:
            print("Browser", browser.version)
            for width in (1100, 821, 390, 320):
                page = browser.new_page(viewport={"width": width, "height": 960}, offline=True)
                exercise(page, path, width)
                page.close()
    check(path.read_bytes() == before, "file changed during review")
    print("Offline review SHA-256", sha256(before).hexdigest())


if __name__ == "__main__":
    main()
