"""Endpoint benchmark of the deployed model on this laptop (revision of the Sensors paper)."""
import csv, ctypes, gzip, json, os, platform, sys, time, statistics, urllib.request
from ctypes import wintypes
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")); sys.path.insert(0, ROOT); os.chdir(ROOT)
def main():
    res = {"python": sys.version.split()[0], "platform": platform.platform(), "processor": platform.processor(), "cpu_count": os.cpu_count()}
    class MS(ctypes.Structure):
        _fields_ = [("dwLength", wintypes.DWORD), ("dwMemoryLoad", wintypes.DWORD), ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong), ("a", ctypes.c_ulonglong), ("b", ctypes.c_ulonglong), ("c", ctypes.c_ulonglong),
                    ("d", ctypes.c_ulonglong), ("e", ctypes.c_ulonglong)]
    m = MS(); m.dwLength = ctypes.sizeof(MS); ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
    res["ram_total_gb"] = round(m.ullTotalPhys / 2**30, 1)
    class PMC(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t), ("q1", ctypes.c_size_t), ("q2", ctypes.c_size_t), ("q3", ctypes.c_size_t),
                    ("q4", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
    def rss():
        c = PMC(); c.cb = ctypes.sizeof(PMC)
        ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.windll.kernel32.GetCurrentProcess(), ctypes.byref(c), c.cb)
        return c.WorkingSetSize / 2**20, c.PeakWorkingSetSize / 2**20
    res["rss_start_mb"] = round(rss()[0], 1)
    t = time.perf_counter()
    import phishlens  # noqa  (preloads the runtime DLL)
    from phishlens.model import SSADetector
    M = SSADetector.load(os.path.join(ROOT, "models", "e15_enriched"))
    res["load_s"] = round(time.perf_counter() - t, 2); res["rss_after_load_mb"] = round(rss()[0], 1)
    with gzip.open(os.path.join(ROOT, "reports", "realpages_scores.csv.gz"), "rt", encoding="utf-8") as f:
        urls = [r["url"] for r in csv.DictReader(f) if r["same_site"] == "False" and r["local"] == "False"]
    M.predict_proba(urls[:50])  # warm-up
    lat = {}
    for n in (1, 10, 50, 200, 1000):
        reps = max(3, min(50, 2000 // n)); ts = []
        for i in range(reps):
            b = urls[(i * n) % (len(urls) - n):][:n]
            t = time.perf_counter(); M.predict_proba(b); ts.append((time.perf_counter() - t) * 1000)
        lat[str(n)] = {"median_ms": round(statistics.median(ts), 2), "per_url_ms": round(statistics.median(ts) / n, 3), "reps": reps}
    res["batch_latency"] = lat
    t = time.perf_counter(); M.predict_proba(urls); dt = time.perf_counter() - t
    res["all_links"] = {"n": len(urls), "s": round(dt, 2), "per_url_ms": round(dt * 1000 / len(urls), 3)}
    res["rss_peak_mb"] = round(rss()[1], 1)
    api = []
    try:
        for i in range(30):
            b = urls[i * 40:(i + 1) * 40]
            req = urllib.request.Request("http://127.0.0.1:5000/api/v1/scan", data=json.dumps({"urls": b}).encode(), headers={"Content-Type": "application/json"})
            t = time.perf_counter(); urllib.request.urlopen(req, timeout=30).read(); api.append((time.perf_counter() - t) * 1000)
        res["api_scan_40_links"] = {"median_ms": round(statistics.median(api), 1), "p95_ms": round(sorted(api)[int(0.95 * len(api)) - 1], 1), "reps": len(api)}
    except Exception as e:
        res["api_scan_40_links"] = {"error": repr(e)[:200]}
    json.dump(res, open(os.path.join(ROOT, "scripts", "windows", "bench_endpoint.json"), "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
