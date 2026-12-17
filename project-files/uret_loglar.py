"""Egitim amacli SENTETIK guvenlik loglari uretir. Gercek saldiri kaydi degildir."""
import json, random
from datetime import datetime, timedelta, timezone
random.seed(42)
TZ = timezone(timedelta(hours=3))
START = datetime(2026, 12, 10, tzinfo=TZ)
USERS = ["ayse", "mehmet", "zeynep", "can", "elif"]
PCS = {u: f"10.0.0.{21+i}" for i, u in enumerate(USERS)}
events = []

def add(t, scenario, category, action, outcome, src, dst, port, user=None, msg=""):
    e = {"@timestamp": t.isoformat(timespec="seconds"),
         "event": {"category": category, "action": action, "outcome": outcome},
         "source": {"ip": src}, "destination": {"ip": dst, "port": port},
         "labels": {"synthetic": "true", "scenario": scenario},
         "message": "[SENTETIK] " + msg}
    if user: e["user"] = {"name": user}
    events.append(e)

def work_time(day):
    return START + timedelta(days=day, seconds=random.randint(8*3600, 18*3600))

def login(t, sc, ok, src, user):
    add(t, sc, "authentication", "login_success" if ok else "login_failed",
        "success" if ok else "failure", src, "10.0.0.5", 22, user,
        f"{'Accepted' if ok else 'Failed'} password for {user} from {src}")

for d in range(7):
    for _ in range(30):                      # normal girisler
        u = random.choice(USERS); login(work_time(d), "normal", True, PCS[u], u)
    for _ in range(4):                       # yanlis yazilan sifreler
        u = random.choice(USERS); login(work_time(d), "normal", False, PCS[u], u)
    for _ in range(150):                     # normal ag trafigi
        src = PCS[random.choice(USERS)]
        port = random.choice([443, 443, 443, 80, 53])
        dst = "10.0.0.2" if port == 53 else f"192.0.2.{random.randint(10, 60)}"
        add(work_time(d), "normal", "network", "connection_allowed", "success",
            src, dst, port, msg=f"ALLOW {src} -> {dst}:{port}")

# 1) Brute force, ardindan basarili giris
t = START + timedelta(days=2, hours=2, minutes=14)
for i in range(60):
    login(t + timedelta(seconds=4*i), "brute_force", False, "203.0.113.66", "admin")
login(t + timedelta(seconds=250), "brute_force", True, "203.0.113.66", "admin")
# 2) Password spraying: tek IP, cok kullanici
t = START + timedelta(days=4, hours=23, minutes=5)
for i, u in enumerate((USERS + ["root", "test", "guest", "admin", "backup"]) * 2):
    login(t + timedelta(seconds=30*i), "password_spray", False, "198.51.100.23", u)
# 3) Firewall engellemeli port taramasi
t = START + timedelta(days=5, hours=3, minutes=40)
for i, port in enumerate([21,22,23,25,80,110,135,139,143,443,445,1433,3306,3389,5432,5601,5900,8080,9200,9300]*3):
    add(t + timedelta(seconds=2*i), "port_scan", "network", "firewall_block", "failure",
        "203.0.113.150", "10.0.0.5", port, msg=f"BLOCK 203.0.113.150 -> 10.0.0.5:{port}")
# 4) Daginik engellenen baglantilar
for _ in range(45):
    src = f"198.51.100.{random.randint(100, 140)}"; port = random.choice([23, 445, 3389])
    add(START + timedelta(seconds=random.randint(0, 7*86400-1)), "background_noise",
        "network", "firewall_block", "failure", src, "10.0.0.5", port,
        msg=f"BLOCK {src} -> 10.0.0.5:{port}")

events.sort(key=lambda e: e["@timestamp"])
with open("siem-logs.ndjson", "w", newline="\n") as f:
    for i, e in enumerate(events, 1):
        f.write(json.dumps({"index": {"_id": str(i)}}) + "\n" + json.dumps(e) + "\n")
print(len(events), "kayit")

kw, ip = {"type": "keyword"}, {"type": "ip"}
mapping = {"settings": {"number_of_replicas": 0}, "mappings": {"properties": {
    "@timestamp": {"type": "date"}, "message": {"type": "text"},
    "event": {"properties": {"category": kw, "action": kw, "outcome": kw}},
    "source": {"properties": {"ip": ip}},
    "destination": {"properties": {"ip": ip, "port": {"type": "integer"}}},
    "user": {"properties": {"name": kw}},
    "labels": {"properties": {"synthetic": kw, "scenario": kw}}}}}
json.dump(mapping, open("mapping.json", "w"), indent=1)

# Dashboard (Vega panelleri)
def data(q):
    return {"url": {"%context%": True, "%timefield%": "@timestamp", "index": "siem-logs", "body": q}}
def filt(f): return {"size": 0, "track_total_hits": True, "aggs": {"f": {"filter": f}}}
def metric(q):
    d = data(q); d["format"] = {"property": "aggregations.f"}
    return {"$schema": "https://vega.github.io/schema/vega-lite/v5.json", "data": d,
            "mark": {"type": "text", "fontSize": 48}, "encoding": {"text": {"field": "doc_count", "type": "quantitative"}}}
def bars(filter_, field, title):
    d = data({"size": 0, "aggs": {"f": {"filter": filter_, "aggs": {"t": {"terms": {"field": field, "size": 10}}}}}})
    d["format"] = {"property": "aggregations.f.t.buckets"}
    return {"$schema": "https://vega.github.io/schema/vega-lite/v5.json", "data": d, "mark": "bar",
            "encoding": {"y": {"field": "key", "type": "nominal", "sort": "-x", "title": title},
                         "x": {"field": "doc_count", "type": "quantitative", "title": "Olay"}}}
timeline = data({"size": 0, "aggs": {"z": {"date_histogram": {"field": "@timestamp", "fixed_interval": "3h"},
    "aggs": {"a": {"terms": {"field": "event.action"}}}}}})
timeline["format"] = {"property": "aggregations.z.buckets"}
timeline_spec = {"$schema": "https://vega.github.io/schema/vega-lite/v5.json", "data": timeline,
    "transform": [{"flatten": ["a.buckets"], "as": ["b"]}, {"calculate": "datum.b.key", "as": "olay"},
                  {"calculate": "datum.b.doc_count", "as": "adet"}],
    "mark": "bar", "encoding": {"x": {"field": "key", "type": "temporal", "title": "Zaman"},
      "y": {"field": "adet", "type": "quantitative"}, "color": {"field": "olay", "type": "nominal"}}}
def term(k, v): return {"term": {k: v}}
panels = [
 ("toplam", "Toplam log", metric(filt({"match_all": {}})), 0, 0, 16, 8),
 ("basarili", "Basarili girisler", metric(filt(term("event.action", "login_success"))), 16, 0, 16, 8),
 ("basarisiz", "Basarisiz girisler", metric(filt(term("event.action", "login_failed"))), 32, 0, 16, 8),
 ("ip", "En cok olay ureten IP adresleri", bars({"match_all": {}}, "source.ip", "IP"), 0, 8, 24, 14),
 ("engel", "Engellenen baglantilar (kaynak IP)", bars(term("event.action", "firewall_block"), "source.ip", "IP"), 24, 8, 24, 14),
 ("zaman", "Zamana gore olaylar", timeline_spec, 0, 22, 48, 16)]
objs = [{"type": "index-pattern", "id": "siem-dv", "attributes": {"title": "siem-logs", "name": "SIEM Logs", "timeFieldName": "@timestamp"}, "references": []}]
grid, refs = [], []
for pid, title, spec, x, y, w, h in panels:
    vid = "siem-v-" + pid
    objs.append({"type": "visualization", "id": vid, "attributes": {"title": title,
        "visState": json.dumps({"title": title, "type": "vega", "aggs": [], "params": {"spec": json.dumps(spec, indent=1)}}),
        "uiStateJSON": "{}", "kibanaSavedObjectMeta": {"searchSourceJSON": "{}"}}, "references": []})
    grid.append({"type": "visualization", "gridData": {"x": x, "y": y, "w": w, "h": h, "i": pid}, "panelIndex": pid, "embeddableConfig": {}, "panelRefName": "panel_" + pid})
    refs.append({"name": f"{pid}:panel_{pid}", "type": "visualization", "id": vid})
objs.append({"type": "dashboard", "id": "siem-dashboard", "attributes": {"title": "SIEM Guvenlik Paneli (sentetik veri)",
    "panelsJSON": json.dumps(grid), "optionsJSON": json.dumps({"useMargins": True}), "timeRestore": True,
    "timeFrom": "2026-12-09T21:00:00.000Z", "timeTo": "2026-12-16T21:00:00.000Z",
    "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}}, "references": refs})
with open("dashboard.ndjson", "w", newline="\n") as f:
    f.write("".join(json.dumps(o) + "\n" for o in objs))

from collections import Counter
c = Counter(e["event"]["action"] for e in events)
print(dict(c))
print(Counter(e["source"]["ip"] for e in events if e["event"]["action"]=="login_failed").most_common(3))
print(Counter(e["source"]["ip"] for e in events).most_common(7))
