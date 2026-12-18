"""Check consistency of the submitted analytical evidence, not product security."""
import csv
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
checks = []

def check(name, passed, detail):
    checks.append({"check": name, "passed": bool(passed), "detail": detail})

def read_json(path):
    return json.loads((ROOT / path).read_text())

report = (ROOT / "report-lab10.md").read_text()
risks = read_json("evidence/risk-register.json")["risks"]
ids = [r["id"] for r in risks]
check("risk IDs", ids == [f"R{i:02}" for i in range(1, 18)], "17 unique, stable project risks")
check("score arithmetic", all(r["score"] == r["likelihood"] * r["impact"] and
      r["residual_score"] == r["residual_likelihood"] * r["residual_impact"] and
      all(1 <= r[k] <= 5 for k in ("likelihood", "impact", "residual_likelihood", "residual_impact"))
      for r in risks), "5x5 scales and products")
check("risk accountability", all(all(r[k] for k in ("strategy", "owner", "controls", "due", "review",
      "effectiveness_criterion", "vector_and_rationale", "business_impact")) for r in risks),
      "Each risk has rationale, business effect, strategy, owner, due date and acceptance criterion")
check("residual targets", all(r["residual_score"] <= 9 and "требуют приемки" in r["status"] for r in risks),
      "Targets are limited and explicitly unverified in a live product")
with (ROOT / "evidence/risk-register.csv").open(encoding="utf-8-sig", newline="") as f:
    csv_rows = list(csv.DictReader(f))
check("CSV matches JSON", len(csv_rows) == len(risks) and all(
      all(row[k] == str(r[k]) for k in r) for row, r in zip(csv_rows, risks)), "All exported fields match")
matrix = (ROOT / "evidence/risk-matrix.md").read_text().strip()
check("report matrix", matrix in report and all(f"| {rid} |" in matrix for rid in ids),
      "The standalone and report matrices contain identical rows")
check("assignment coverage", all(re.search(rf"^## Задание {i}:", report, re.M) for i in range(1, 9)) and
      all(re.search(rf"^### 7\.{i}\.", report, re.M) for i in range(1, 9)), "8 tasks and 8 analytical sections")
check("chosen tools", all(name in report for name in (
      "Semgrep", "Checkov", "Bandit", "Horusec", "cdxgen", "Dependency-Track", "Trivy", "TruffleHog",
      "Gitleaks", "ZAP", "sqlmap", "Wapiti", "Katana", "OSA")), "Full requested toolchain is present")

summary = read_json("evidence/cve-summary.json")
records = summary["records"]
check("published CVEs in period", len(records) >= 3 and all(r["state"] == "PUBLISHED" and
      summary["selection_start"] <= r["published"][:10] <= summary["selection_end"] for r in records),
      "All selected CVEs were published within the assessment year")
check("CVE IDs and primary records", len({r["id"] for r in records}) == 4 and all(
      read_json(r["local_record"])["cveMetadata"]["cveId"] == r["id"] for r in records),
      "4 distinct primary CVE records")
check("KEV matches", all(r["kev"] and r["kev"]["cveID"] == r["id"] for r in records),
      "All 4 CVEs are present in the saved official KEV catalog")

def version(v):
    return tuple(map(int, (v.split(".") + ["0", "0"])[:3]))

target = version(summary["selected_cms_version"])
affected = []
for r in records:
    for product in r["affected"]:
        for item in product["versions"]:
            if item["status"] != "affected":
                continue
            start = version(item["version"])
            if "lessThan" in item:
                matches = start <= target < version(item["lessThan"])
            elif "lessThanOrEqual" in item:
                matches = start <= target <= version(item["lessThanOrEqual"])
            else:
                matches = target == start
            if matches:
                affected.append(r["id"])
check("target CMS applicability", not affected, f"WordPress 7.2 outside selected record ranges; affected={affected}")
check("vendor version snapshot", "Download WordPress 7.2" in
      (ROOT / "evidence/sources/wordpress-download.html").read_text(), "Saved vendor page names 7.2")
sources = read_json("evidence/sources.json")["sources"]
bad_hashes = [s["file"] for s in sources if not (ROOT / s["file"]).exists() or
              hashlib.sha256((ROOT / s["file"]).read_bytes()).hexdigest() != s["sha256"]]
check("source snapshot hashes", not bad_hashes, {"checked": len(sources), "mismatches": bad_hashes})
observations = {o["name"]: o for o in read_json("evidence/reference/observations.json")}
check("reference limitations documented", not observations["login"]["inputs"] and
      not observations["recovery"]["inputs"] and "не отобразили форму" in report,
      "Unavailable direct forms are not presented as observed login behavior")
check("reference help evidence", "Continue with email" in
      (ROOT / "evidence/reference/help-498.txt").read_text() and
      "password reset email" in (ROOT / "evidence/reference/help-520.txt").read_text(),
      "Registration and recovery descriptions captured from official help in a browser")
poc = read_json("evidence/poc-results.json")["cases"]
by_cwe = {case["cwe"]: case for case in poc}
check("three local PoCs", len(poc) == 3 and all(p["passed"] for p in poc) and
      by_cwe["CWE-89"]["after"] == [] and by_cwe["CWE-89"]["normal_after"] == [[1]] and
      by_cwe["CWE-1336"]["before"] == "<p>49</p>" and
      by_cwe["CWE-1336"]["after"] == "<p>{{7*7}}</p>" and
      by_cwe["CWE-639"]["after"] is None and by_cwe["CWE-639"]["own_booking_after"] == [1, 101],
      "Attacks blocked after fixes; normal SQL and authorized object access retained")

prepublish = "--prepublish" in sys.argv
pending = {"evidence/repository.json", "evidence/gist.json"} if prepublish else set()
missing = []
for file in ("report-lab10.md", "README.md"):
    text = (ROOT / file).read_text()
    check(f"Markdown fences: {file}", sum(line.startswith("```") for line in text.splitlines()) % 2 == 0,
          "Balanced code fences")
    for target_link in re.findall(r"\]\(([^\s)]+)\)", text):
        target_link = unquote(target_link)
        prefix = "https://github.com/Valentin-Igrevsky/bashlab10/"
        if target_link.startswith(prefix):
            tail = target_link[len(prefix):]
            match = re.match(r"(?:blob|tree)/develop/(.*)", tail)
            if match:
                path = match[1].split("#", 1)[0]
            else:
                continue
        elif "://" in target_link or target_link.startswith("#"):
            continue
        else:
            path = target_link.split("#", 1)[0]
        if path not in pending and path != "evidence/verification.json" and not (ROOT / path).exists():
            missing.append(path)
check("repository artifact links", not missing, {"missing": sorted(set(missing)), "pending_publication": sorted(pending)})
if not prepublish:
    repository, gist = read_json("evidence/repository.json"), read_json("evidence/gist.json")
    check("publication metadata", repository["name"] == "bashlab10" and
          repository["defaultBranchRef"]["name"] == "develop" and gist["id"] and
          gist["url"].startswith("https://gist.github.com/"), "Actual repository and Gist metadata saved")
    check("published report snapshot", gist.get("verified_report_sha256") ==
          hashlib.sha256((ROOT / "report-lab10.md").read_bytes()).hexdigest(),
          "Local report matches the downloaded Gist revision at the recorded verification time")

result = {"verified_at": datetime.now(timezone.utc).isoformat(),
          "mode": "prepublication" if prepublish else "complete",
          "passed": all(c["passed"] for c in checks), "checks": checks}
(ROOT / "evidence/verification.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
for c in checks:
    print(f"{'PASS' if c['passed'] else 'FAIL'} {c['check']}")
print(f"{sum(c['passed'] for c in checks)}/{len(checks)} checks passed")
sys.exit(0 if result["passed"] else 1)
