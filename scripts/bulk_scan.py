#!/usr/bin/env python3
"""Reproduce the corpus run behind FINDINGS.md.

    python3 scripts/bulk_scan.py rank ranking.json [pages]          # bestgems.org all-time downloads, 20/page
    python3 scripts/bulk_scan.py fetch ranking.json START END corpus/  # .gem -> slim JSON (text members only)
    python3 scripts/bulk_scan.py scan corpus/ names.json out.json [--blind]

`fetch` downloads each gem's latest version from rubygems.org into memory and keeps only the
files the scanner reads (Ruby / shell sources, metadata, the first bytes of image-like files);
nothing is installed or executed. `scan` runs the scanner over the corpus in subprocesses of 25
gems with a timeout, so one pathological file cannot hang the run. `--blind` is the
context-free baseline: same signatures, every file (tests included), base severity, no
comment / message / method-body / combination logic.
"""
import http.client
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import rubygems_audit as ra  # noqa: E402

WORKERS = 4
BATCH = 25
TIMEOUT = 600


def rank(out, pages=210):
    names = []
    for page in range(1, int(pages) + 1):
        for i in range(5):
            try:
                h = urllib.request.urlopen(urllib.request.Request(
                    "https://bestgems.org/total?page=%d" % page, headers=ra.UA), timeout=30).read().decode()
                break
            except Exception:
                time.sleep(3 * (i + 1))
        else:
            continue
        for n in re.findall(r'href="/gems/([^"]+)"', h):
            if n not in names:
                names.append(n)
        time.sleep(0.5)
    json.dump(names, open(out, "w"))
    print(len(names))


def fetch(ranking, start, end, corpus):
    """One persistent HTTPS connection per worker: on slow / lossy networks connection setup,
    not bandwidth, dominates, and keep-alive is ~10x faster than a request per connection."""
    names = json.load(open(ranking))[int(start):int(end)]
    os.makedirs(corpus, exist_ok=True)
    q = queue.Queue()
    for n in names:
        if not os.path.exists(os.path.join(corpus, n + ".json")):
            q.put(n)
    fails, lock = {}, threading.Lock()
    hdr = {"User-Agent": ra.UA["User-Agent"]}

    def worker():
        conn = [None]

        def get(path):
            for i in range(5):
                try:
                    if conn[0] is None:
                        conn[0] = http.client.HTTPSConnection("rubygems.org", timeout=120)
                    conn[0].request("GET", path, headers=hdr)
                    r = conn[0].getresponse()
                    body = r.read()
                    if r.status == 429 or r.status >= 500:
                        raise IOError("http %d" % r.status)
                    if r.status != 200:
                        raise ValueError("http %d %s" % (r.status, path))
                    return body
                except ValueError:
                    raise
                except Exception:
                    try:
                        conn[0].close()
                    except Exception:
                        pass
                    conn[0] = None
                    time.sleep(2 * (i + 1))
            raise IOError("gave up " + path)

        while True:
            try:
                n = q.get_nowait()
            except queue.Empty:
                return
            out = os.path.join(corpus, n + ".json")
            try:
                d = json.loads(get("/api/v1/gems/%s.json" % urllib.parse.quote(n)))
                ver = d["version"]
                plat = None if (d.get("platform") or "ruby") == "ruby" else d["platform"]
                fn = "%s-%s%s.gem" % (n, ver, ("-" + plat) if plat else "")
                data = get("/downloads/" + urllib.parse.quote(fn))
                meta, files, heads = ra.files_from_gem(data)
                with open(out + ".tmp", "w") as fh:
                    json.dump({"name": n, "version": ver, "platform": plat, "size": len(data), "meta": meta,
                               "files": files, "heads": {k: v.hex() for k, v in heads.items()}}, fh)
                os.rename(out + ".tmp", out)
            except Exception as e:
                with lock:
                    fails[n] = str(e)[:200]

    ts = [threading.Thread(target=worker) for _ in range(WORKERS)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    print(json.dumps(fails, indent=1))


def _blind(d):
    hits = []
    for path, text in d["files"].items():
        for sev, pg, rx in ra._COMPILED:
            if sev in ("critical", "high"):
                m = rx.search(text)
                if m:
                    hits.append((sev.upper(), pg["id"], path, m.group(0)[:80]))
    return {"name": d["name"], "blind_high": hits}


def _worker(corpus, mode, names):
    for n in names:
        p = os.path.join(corpus, n + ".json")
        if not os.path.exists(p):
            continue
        with open(p) as fh:
            d = json.load(fh)
        t0 = time.time()
        if mode == "blind":
            print(json.dumps(_blind(d)), flush=True)
            continue
        heads = {k: bytes.fromhex(v) for k, v in d["heads"].items()}
        r = ra.scan_gem(d["files"], d["meta"], "%s@%s" % (n, d["version"]), heads=heads)
        print(json.dumps({
            "name": n, "version": d["version"], "level": r["risk_level"], "secs": round(time.time() - t0, 2),
            "findings": [(f["severity"], f["id"], f["file"], f["line"], f.get("ctx"), f["matched"][:100],
                          f["context"][:160]) for f in r["findings"]],
            "info_ids": sorted({f["id"] for f in r["info"] if not f.get("demoted")}),
            "info_ctx": sorted({"%s:%s" % (f["id"], f.get("ctx")) for f in r["info"] if not f.get("demoted")}),
            "demoted": sorted({"%s:%s" % (f["id"], f.get("demoted")) for f in r["info"] if f.get("demoted")}),
            "run_time": r["run_time"], "nfiles": len(d["files"]), "size": d.get("size")}), flush=True)


def scan(corpus, names_json, out, blind=False):
    names = json.load(open(names_json))
    batches = [names[i:i + BATCH] for i in range(0, len(names), BATCH)]
    q = queue.Queue()
    for b in batches:
        q.put(b)
    results, lock = [], threading.Lock()

    def run(batch):
        try:
            p = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "_worker", corpus,
                                "blind" if blind else "full"] + batch, capture_output=True, text=True, timeout=TIMEOUT)
            return [json.loads(x) for x in p.stdout.splitlines() if x.startswith("{")], p.returncode
        except subprocess.TimeoutExpired as e:
            done = [json.loads(x) for x in (e.stdout or b"").decode().splitlines() if x.startswith("{")]
            return done, "timeout"

    def worker():
        while True:
            try:
                b = q.get_nowait()
            except queue.Empty:
                return
            got, rc = run(b)
            seen = {g["name"] for g in got}
            if rc != 0 and len(b) > 1:  # isolate the gem that hung / crashed
                for n in b:
                    if n not in seen:
                        g2, rc2 = run([n])
                        got += g2 or [{"name": n, "error": str(rc2)}]
            with lock:
                results.extend(got)

    ts = [threading.Thread(target=worker) for _ in range(WORKERS)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    json.dump(results, open(out, "w"))
    print("scanned", len(results))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[0] == "rank":
        rank(*a[1:])
    elif a[0] == "fetch":
        fetch(*a[1:5])
    elif a[0] == "scan":
        scan(a[1], a[2], a[3], "--blind" in a)
    elif a[0] == "_worker":
        _worker(a[1], a[2], a[3:])
