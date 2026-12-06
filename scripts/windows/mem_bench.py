import ctypes, os, sys, json, gzip, csv
from ctypes import wintypes
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")); sys.path.insert(0, ROOT); os.chdir(ROOT)
class PMC(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t), ("q1", ctypes.c_size_t), ("q2", ctypes.c_size_t), ("q3", ctypes.c_size_t),
                ("q4", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
k32 = ctypes.WinDLL("kernel32"); ps = ctypes.WinDLL("psapi")
k32.GetCurrentProcess.restype = wintypes.HANDLE
ps.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PMC), wintypes.DWORD]
def mem():
    c = PMC(); c.cb = ctypes.sizeof(PMC); ps.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(c), c.cb)
    return round(c.WorkingSetSize / 2**20, 1), round(c.PeakWorkingSetSize / 2**20, 1)
def main():
    r = {"start": mem()}
    import phishlens  # noqa
    from phishlens.model import SSADetector
    from phishlens.reputation import ReputationLayer
    M = SSADetector.load(os.path.join(ROOT, "models", "e15_enriched")); r["after_model"] = mem()
    REP = ReputationLayer.load(os.path.join(ROOT, "models", "reputation.json")); r["after_reputation"] = mem()
    with gzip.open(os.path.join(ROOT, "reports", "realpages_scores.csv.gz"), "rt", encoding="utf-8") as f:
        urls = [x["url"] for x in csv.DictReader(f)][:4000]
    M.predict_proba(urls); r["after_4000_urls"] = mem()
    json.dump(r, open(os.path.join(ROOT, "scripts", "windows", "mem_bench.json"), "w"))
if __name__ == "__main__":
    main()
