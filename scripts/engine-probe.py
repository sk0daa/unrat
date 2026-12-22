"""Drives the analysis worker over its JSON protocol. Usage: engine-probe.py ENGINE_DIR ARCHIVE..."""
import collections, json, os, subprocess, sys, threading, time

class Engine:
    def __init__(self, d):
        self.p = subprocess.Popen(["java", "-Xmx2g", "-cp", d + "/*", "dev.unrat.engine.Main"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.n = 0
        self.events = []
        print("ready", json.loads(self.p.stdout.readline())["data"])
    def call(self, method, **params):
        self.n += 1
        self.p.stdin.write((json.dumps({"id": self.n, "method": method, "params": params}) + "\n").encode()); self.p.stdin.flush()
        t = time.time()
        while True:
            m = json.loads(self.p.stdout.readline())
            if m.get("id") == self.n:
                if "error" in m: print("  ERROR", method, m["error"]); return None
                self.took = time.time() - t
                return m["result"]
            self.events.append(m)

if __name__ == "__main__":
    threading.Timer(100, lambda: (print("PROBE TIMEOUT", flush=True), e.p.kill(), os._exit(2))).start()
    e = Engine(sys.argv[1])
    for i, path in enumerate(sys.argv[2:]):
        s = str(i)
        r = e.call("analyze", session=s, path=path, name=path.replace("\\", "/").split("/")[-1])
        if not r: continue
        print("\n==", r["fileName"], "%.2fs" % e.took, r["counts"], "complete", r["complete"], "priority", r["priority"])
        print("  loaders", r["metadata"]["loaders"], "mods", [(m["id"], m["version"]) for m in r["metadata"]["mods"]], "warnings", r["metadata"]["warnings"][:3])
        print("  failures", r["failures"][:3], "observed", r["observed"])
        for (sev, title, conf), n in collections.Counter((f["severity"], f["title"], f["confidence"]) for f in r["findings"]).items(): print("  ", sev, conf, title, "x", n)
        for f in r["findings"][:4]: print("    ", f["id"], f.get("className"), f.get("method"), [x["text"][:90] for x in f["evidence"][:3]])
        ids = [c["id"] for c in r["classes"] if "$" not in c["name"]]
        bad = 0; t = time.time(); mapped = 0; n = 0
        for c in ids[:: max(1, len(ids) // 40)]:
            src = e.call("source", session=s, **{"class": c}); n += 1
            if not src or not src.get("text"): bad += 1; print("   no source", c, src and src.get("error")); continue
            text = src["text"]
            ok = all(text[a:a + b] == (name.split("/")[-1].split("$")[-1] if ty == "c" else name) or name in ("<init>", "<clinit>") or ty == "c" for a, b, ty, d, o, name, de in [(x[0], x[1], x[2], x[3], x[4], x[5] or x[4], x[6]) for x in src["tokens"]])
            mapped += bool(src.get("lines"))
            if not ok: print("   token mismatch", c)
        print("  decompiled", n, "failed", bad, "with line maps", mapped, "%.1fs" % (time.time() - t))
        b = e.call("bytecode", session=s, **{"class": ids[0]}); print("  bytecode lines", b["text"].count("\n"), "anchors", len(b["anchors"]))
        for mode in ["packages", "classes", "entrypoints", "findings"]:
            g = e.call("graph", session=s, mode=mode); print("  graph", mode, len(g["nodes"]), len(g["edges"]), "hidden", g["hidden"], "%.2fs" % e.took)
        for mode in ["methods", "neighbourhood"]:
            g = e.call("graph", session=s, mode=mode, focus=ids[len(ids) // 2]); print("  graph", mode, len(g["nodes"]), len(g["edges"]))
        q = e.call("strings", session=s, limit=2); print("  strings", q["total"], q["counts"], "%.2fs" % e.took)
        q = e.call("search", session=s, query="map"); print("  search", len(q["items"]), q["truncated"], "%.2fs" % e.took)
    e.p.stdin.close(); e.p.wait(10); sys.stdout.flush(); os._exit(0)
