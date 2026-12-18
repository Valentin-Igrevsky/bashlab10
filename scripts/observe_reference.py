"""Read public authentication UI; do not submit forms or create accounts."""
import json
from datetime import datetime, timezone
from pathlib import Path
from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
import time
import sys

OUT = Path(__file__).resolve().parents[1] / "evidence" / "reference"
OUT.mkdir(parents=True, exist_ok=True)
observations = []
targets = {
    "login": "https://www.tripadvisor.com/RegistrationController",
    "recovery": "https://www.tripadvisor.com/MemberForgotPassword",
    "help": "https://www.tripadvisorsupport.com/en-US/hc/traveler/articles/510",
}
if len(sys.argv) > 1:
    targets = {"help-" + url.rstrip("/").rsplit("/", 1)[-1]: url for url in sys.argv[1:]}
options = webdriver.ChromeOptions()
options.binary_location = "/usr/bin/chromium"
for arg in ("--headless=new", "--no-sandbox", "--disable-dev-shm-usage", "--window-size=1365,900"):
    options.add_argument(arg)
with webdriver.Chrome(service=Service("/usr/bin/chromedriver"), options=options) as browser:
    browser.set_page_load_timeout(20)
    for name, url in targets.items():
        record = {"name": name, "requested_url": url,
                  "observed_at": datetime.now(timezone.utc).isoformat()}
        try:
            browser.get(url)
            time.sleep(4)
            record.update(url=browser.current_url, title=browser.title)
            (OUT / f"{name}.txt").write_text(browser.find_element(By.TAG_NAME, "body").text, encoding="utf-8")
            browser.save_screenshot(str(OUT / f"{name}.png"))
            record["inputs"] = browser.execute_script(
                "return [...document.querySelectorAll('input')].map(e => ({type:e.type,name:e.name,placeholder:e.placeholder}))")
            record["links"] = browser.execute_script(
                "return [...document.querySelectorAll('a')].map(e => ({text:e.innerText,url:e.href})).filter(e => /sign|password|member|profile|recover/i.test(e.text))")
        except Exception as exc:
            record["error"] = str(exc)
        observations.append(record)
existing = json.loads((OUT / "observations.json").read_text()) if (OUT / "observations.json").exists() else []
merged = {record["name"]: record for record in existing + observations}
(OUT / "observations.json").write_text(
    json.dumps(list(merged.values()), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(observations, ensure_ascii=False, indent=2))
