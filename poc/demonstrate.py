"""Three in-memory teaching examples. No web server or external requests."""
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from jinja2 import Environment
import jinja2

db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE bookings (id INTEGER, owner_id INTEGER, restaurant TEXT)")
db.executemany("INSERT INTO bookings VALUES (?, ?, ?)",
               [(1, 101, "Cafe A"), (2, 202, "Cafe B")])

def vulnerable_sql(value):
    return db.execute(f"SELECT id FROM bookings WHERE owner_id = '{value}'").fetchall()

def fixed_sql(value):
    return db.execute("SELECT id FROM bookings WHERE owner_id = ?", (value,)).fetchall()

sql_payload = "101' OR '1'='1"
sql_before = vulnerable_sql(sql_payload)
sql_after = fixed_sql(sql_payload)
sql_control = fixed_sql("101")
assert sql_before == [(1,), (2,)] and sql_after == [] and sql_control == [(1,)]

env = Environment(autoescape=True)
template_payload = "{{7*7}}"
ssti_before = env.from_string("<p>" + template_payload + "</p>").render()
ssti_after = env.from_string("<p>{{ review }}</p>").render(review=template_payload)
assert ssti_before == "<p>49</p>" and ssti_after == "<p>{{7*7}}</p>"

def vulnerable_booking(booking_id, actor_id):
    return db.execute("SELECT id, owner_id FROM bookings WHERE id = ?", (booking_id,)).fetchone()

def fixed_booking(booking_id, actor_id):
    return db.execute("SELECT id, owner_id FROM bookings WHERE id = ? AND owner_id = ?",
                      (booking_id, actor_id)).fetchone()

idor_before = vulnerable_booking(2, 101)
idor_after = fixed_booking(2, 101)
idor_control = fixed_booking(1, 101)
assert idor_before == (2, 202) and idor_after is None and idor_control == (1, 101)

result = {
    "executed_at": datetime.now(timezone.utc).isoformat(),
    "scope": "in-memory teaching models, not WordPress exploits or production findings",
    "runtime": {"python": sys.version.split()[0], "jinja2": jinja2.__version__, "sqlite": sqlite3.sqlite_version},
    "cases": [
        {"cwe": "CWE-89", "payload": sql_payload, "before": sql_before,
         "after": sql_after, "normal_after": sql_control, "passed": True},
        {"cwe": "CWE-1336", "payload": template_payload, "before": ssti_before,
         "after": ssti_after, "autoescape_enabled": True, "passed": True},
        {"cwe": "CWE-639", "actor_id": 101, "requested_booking": 2,
         "before": idor_before, "after": idor_after, "own_booking_after": idor_control, "passed": True},
    ],
}
out = Path(__file__).resolve().parents[1] / "evidence" / "poc-results.json"
out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
db.close()
print("PASS CWE-89: injected query returned 2 bookings; fixed query returned 0; owner query returned 1")
print("PASS CWE-1336: autoescape alone evaluated 7*7; fixed template preserved literal {{7*7}}")
print("PASS CWE-639: foreign booking exposed before; denied after; own booking remains accessible")
