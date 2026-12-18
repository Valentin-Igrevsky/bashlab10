"""Summarize saved primary records; this script does not use the network."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "evidence"
SRC = OUT / "sources"
catalog = json.loads((SRC / "cisa-kev.json").read_text())
kev = {entry["cveID"]: entry for entry in catalog["vulnerabilities"]}
records = []
sources = []
for path in sorted(SRC.glob("CVE-*.json")):
    data = json.loads(path.read_text())
    cna = data["containers"]["cna"]
    meta = data["cveMetadata"]
    metrics = [{"provider": cna["providerMetadata"]["shortName"], **m}
               for m in cna.get("metrics", []) if any(k.startswith("cvss") for k in m)]
    for adp in data["containers"].get("adp", []):
        metrics.extend({"provider": adp["providerMetadata"]["shortName"], **m}
                       for m in adp.get("metrics", []) if any(k.startswith("cvss") for k in m))
    records.append({"id": meta["cveId"], "state": meta["state"],
        "published": meta["datePublished"], "updated": meta["dateUpdated"],
        "assigner": meta["assignerShortName"], "description": cna["descriptions"][0]["value"],
        "affected": cna["affected"], "metrics_in_record": metrics,
        "kev": kev.get(meta["cveId"]), "references": cna["references"],
        "target": "WordPress 7.2", "target_assessment": "outside listed affected ranges; assessment limited to this CVE",
        "local_record": str(path.relative_to(ROOT))})
    year, number = meta["cveId"].split("-")[1:]
    sources.append({"url": f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{number[:-3]}xxx/{meta['cveId']}.json",
                    "file": str(path.relative_to(ROOT)), "kind": "CVE primary record"})

sources.extend([
    {"url": "https://wordpress.org/download/", "file": "evidence/sources/wordpress-download.html", "kind": "vendor version page"},
    {"url": "https://tripadvisor.mediaroom.com/us-privacy-policy", "file": "evidence/sources/tripadvisor-privacy.html", "kind": "reference privacy statement"},
    {"url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "file": "evidence/sources/cisa-kev.json", "kind": "CISA KEV primary catalog"},
])
observations = json.loads((OUT / "reference" / "observations.json").read_text())
for observation in observations:
    name = observation["name"]
    for suffix in ("txt", "png"):
        file = f"evidence/reference/{name}.{suffix}"
        if (ROOT / file).exists():
            sources.append({"url": observation["requested_url"], "file": file,
                            "kind": "local browser observation", "observed_at": observation["observed_at"]})
for source in sources:
    path = ROOT / source["file"]
    source.update(sha256=hashlib.sha256(path.read_bytes()).hexdigest(), bytes=path.stat().st_size)

summary = {"assessment_date": "2026-12-18", "selection_start": "2025-12-18", "selection_end": "2026-12-18",
           "selected_cms_version": "7.2", "kev_catalog_version": catalog["catalogVersion"],
           "kev_released_at": catalog["dateReleased"], "records": records,
           "cvss_note": "CVE-2026-87902 vendor advisory additionally gives CVSS v4.0 9.2; CISA-ADP gives v3.1 8.1. Do not mix the scales."}
(OUT / "cve-summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
(OUT / "sources.json").write_text(json.dumps({"indexed_at": datetime.now(timezone.utc).isoformat(),
    "scope": "Downloaded records and local observations; hashes fix this laboratory snapshot, not remote authenticity",
    "sources": sources}, ensure_ascii=False, indent=2) + "\n")
print(f"Summarized {len(records)} published CVEs; {sum(r['kev'] is not None for r in records)} in saved KEV; {len(sources)} source artifacts")
