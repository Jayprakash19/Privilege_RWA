"""PrivilegeRWA dashboard server.

Serves dashboard/index.html and a small JSON API built only from the saved
reports in data/:

  /api/summary              headline metrics, criteria, baselines
  /api/suites               the suites a user can select (reference, variants, controls)
  /api/suite/<id>           one suite: its own graph, findings, paths, generated
                            exploit tests and Halmos checks
  /api/report?suite=<id>    downloadable Markdown report for that suite
                            (suite=all gives the full audit report)
"""
import json
import logging
import re
from datetime import date
from pathlib import Path
from http.server import HTTPServer, SimpleHTTPRequestHandler
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse, parse_qs

logger = logging.getLogger("PrivilegeRWA.DashboardServer")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA = PROJECT_ROOT / "data"


def _read(name: str, default: Any = None) -> Any:
    path = DATA / name
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _policy_functions() -> List[str]:
    policy = _read("governance_policy.json", {}) or {}
    names = set()
    for role, spec in policy.get("roles", {}).items():
        if role != "Public":
            names.update(spec.get("intended_privileges", []))
    for rule in policy.get("security_rules", []):
        names.update(rule.get("target_functions", []))
    return sorted(names)


class Store:
    """Loads the saved phase reports once per request."""

    def __init__(self):
        self.p2 = _read("phase2_evaluation_report.json", {}) or {}
        self.p3 = _read("phase3_reasoning_report.json", {}) or {}
        self.p4 = _read("phase4_paths_report.json", {}) or {}
        self.p5 = _read("phase5_validation_report.json", {}) or {}
        self.halmos = _read("halmos_report.json", {}) or {}
        self.final = _read("final_evaluation.json", {}) or {}
        manifest = json.loads((PROJECT_ROOT / "benchmarks" / "variants_manifest.json").read_text(encoding="utf-8"))
        self.variants = {v["id"]: v for v in manifest["variants"]}
        cpath = PROJECT_ROOT / "benchmarks" / "controls" / "controls_manifest.json"
        self.controls = {c["id"]: c for c in json.loads(cpath.read_text(encoding="utf-8"))["controls"]} if cpath.exists() else {}

    # ------------------------------------------------------------------
    def suites(self) -> Dict[str, Any]:
        out = [{"id": "reference", "name": "ERC-3643 T-REX v4.1.3 reference suite (unmodified)", "kind": "reference"}]
        for vid, v in self.variants.items():
            out.append({"id": vid, "name": v["name"], "kind": "held-out variant" if v.get("split") == "held_out" else "seeded variant"})
        for cid, c in self.controls.items():
            out.append({"id": cid, "name": c["name"], "kind": "safe control"})
        return {"suites": out, "policy_functions": _policy_functions()}

    def suite(self, sid: str) -> Optional[Dict[str, Any]]:
        if sid == "reference":
            graph = _read("reference_privilege_graph.json", {"nodes": [], "edges": []})
            findings = self.p3.get("clean_suite_findings", [])
            paths = (self.p4.get("clean_suite") or {}).get("paths", [])
            tests, name, kind = [], "ERC-3643 T-REX v4.1.3 reference suite (unmodified)", "reference"
            source = "benchmarks/erc3643-base/contracts"
        elif sid in self.variants:
            v = self.variants[sid]
            graph = _read(f"graphs/{sid}.json", {"nodes": [], "edges": []})
            row3 = next((r for r in self.p3.get("benchmark_evaluation", {}).get("variant_results", []) if r["variant_id"] == sid), {})
            findings = ([row3["finding"]] if row3.get("finding") else []) + row3.get("false_positive_findings", [])
            paths = next((r.get("paths", []) for r in self.p4.get("variants_summary", []) if r["variant_id"] == sid), [])
            tests = next((r.get("detections", []) for r in self.p5.get("variants", []) if r["variant_id"] == sid), [])
            name, kind = v["name"], "seeded variant"
            source = f"benchmarks/seeded_variants/{v['dir']}/{v.get('entry_file', '')}"
        elif sid in self.controls:
            c = self.controls[sid]
            graph = _read(f"graphs/{sid}.json", {"nodes": [], "edges": []})
            row3 = next((r for r in self.p3.get("safe_control_evaluation", {}).get("controls", []) if r["control_id"] == sid), {})
            findings = row3.get("findings", [])
            paths = next((r.get("paths", []) for r in self.p4.get("controls", []) if r["control_id"] == sid), [])
            tests, name, kind = [], c["name"], "safe control"
            source = f"benchmarks/controls/{c['dir']}/{c['entry_file']}"
        else:
            return None

        # Link each finding / path to the generated test made from it.
        def evidence_for(ref: str) -> str:
            st = [t["status"] for t in tests if any(s.startswith(ref + " ") or s == ref for s in t.get("sources", []))]
            if "confirmed" in st:
                return "confirmed"
            if "not_confirmed" in st:
                return "not_confirmed"
            return "no_test" if tests or kind == "seeded variant" else "not_generated"

        for f in findings:
            f["evidence"] = evidence_for(f"finding {f.get('finding_id')}")
        for p in paths:
            p["evidence"] = evidence_for(f"path {p.get('path_id')}")

        halmos = [c for c in self.halmos.get("checks", [])
                  if c.get("contract") == sid or (sid == "reference" and c.get("contract") == "reference")]
        bench = None
        if sid in self.variants:
            row = next((r for r in self.final.get("variants", []) if r["variant_id"] == sid), {})
            v = self.variants[sid]
            bench = {"seeded_function": v.get("affected_function"), "vuln_type": v.get("vuln_type"),
                     "class": v.get("class"), "split": v.get("split", "development"),
                     "detected_by_reasoner": row.get("reasoner"), "detected_by_paths": row.get("path_detector"),
                     "generated_evidence": row.get("generated_evidence"), "reachable": row.get("reachable_proof")}
        elif sid in self.controls:
            bench = {"control_functions": self.controls[sid]["control_functions"],
                     "description": self.controls[sid].get("description", "")}
        return {"id": sid, "name": name, "kind": kind, "source": source, "graph": graph,
                "findings": findings, "paths": paths, "tests": tests, "halmos": halmos, "benchmark": bench}

    # ------------------------------------------------------------------
    def summary(self) -> Dict[str, Any]:
        crit = {c["criterion"]: c for c in self.final.get("criteria", [])}
        graph = _read("reference_privilege_graph.json", {"nodes": [], "edges": []})

        def crit_value(prefix):
            for name, c in crit.items():
                if name.startswith(prefix):
                    frac = re.search(r"(\d+/\d+)", c["value"])
                    pct = re.search(r"\(([\d.]+)%\)", c["value"])
                    return {"value": f"{pct.group(1)}%" if pct else c["value"], "count": frac.group(1) if frac else "",
                            "passed": c["passed"]}
            return {"value": "Not measured", "count": "", "passed": False}

        return {
            "metrics": {
                "recovery": crit_value(">= 85%"),
                "fpr": crit_value("False-positive rate"),
                "detection": crit_value(">= 75%"),
                "evidence": crit_value(">= 70%"),
                "graph_nodes": len(graph.get("nodes", [])),
                "graph_edges": len(graph.get("edges", [])),
                "reasoner_mode": self.p3.get("reasoner_mode", "unknown"),
                "halmos": self.halmos.get("summary"),
                "generated": (self.p5.get("summary") or {}),
            },
            "criteria": self.final.get("criteria", []),
            "baselines": self.final.get("baselines", []),
            "variants": self.final.get("variants", []),
        }

    # ------------------------------------------------------------------
    def report(self, sid: str) -> Optional[str]:
        if sid in ("", "all"):
            path = PROJECT_ROOT / "reports" / "audit_report.md"
            return path.read_text(encoding="utf-8") if path.exists() else "# PrivilegeRWA\n\nRun `python cli.py report` first.\n"
        s = self.suite(sid)
        if s is None:
            return None
        L = [f"# PrivilegeRWA security report: {s['id']} {s['name']}", "",
             f"*Generated {date.today().isoformat()} from the saved analysis results in `data/`.*", "",
             f"- **Suite type:** {s['kind']}", f"- **Source:** `{s['source']}`",
             f"- **Graph:** {len(s['graph'].get('nodes', []))} nodes, {len(s['graph'].get('edges', []))} edges",
             f"- **Reasoner mode:** {self.p3.get('reasoner_mode', 'unknown')}", ""]
        L += ["## 1. Authorization findings", ""]
        if not s["findings"]:
            L.append("No governance-policy violations were found.")
        for f in s["findings"]:
            L += [f"### {f['finding_id']}: {f['contract']}.{f['function_name']} ({f['severity']})",
                  f"- **Problem:** {f['description']}",
                  f"- **Who can call it now:** {', '.join(f.get('actual_roles') or []) or 'unknown'}; "
                  f"**who should:** {', '.join(f.get('expected_roles') or []) or 'see policy'}",
                  f"- **Rule:** {f['rule_violated']} ({f['discrepancy_type']})",
                  f"- **Exploit test:** {f.get('evidence', 'n/a').replace('_', ' ')}",
                  f"- **Recommended fix:** {f['remediation']}", ""]
        L += ["## 2. Unauthorized control paths", ""]
        if not s["paths"]:
            L.append("No unauthorized control path was found.")
        for p in s["paths"]:
            chain = " -> ".join([f"{p['source_role']}"] + [f"{st['function_name']} (as {st['caller_role']})" for st in p["steps"]])
            L += [f"### {p['path_id']}: {p['target_contract']}.{p['target_function']} ({p['severity']}, {p['path_length']} step(s))",
                  f"- **Path:** {chain}"]
            for st in p["steps"]:
                L.append(f"  {st['step_number']}. [{st['transition_type']}] {st['description']}")
            L += [f"- **Exploit test:** {p.get('evidence', 'n/a').replace('_', ' ')}",
                  f"- **Recommended fix:** {p['remediation']}", ""]
        L += ["## 3. Executable evidence", ""]
        if s["tests"]:
            L += ["| Function | Attack template | Result | Tests |", "| :--- | :--- | :--- | :--- |"]
            for t in s["tests"]:
                names = ", ".join(t.get("tests", {}).values()) or t.get("reason", "")
                L.append(f"| {t['contract']}.{t['function']} | {t['template']} | {t['status'].replace('_', ' ')} | {names} |")
            L += ["", "A detection is *confirmed* when the generated attack succeeds on this contract and the same "
                  "transaction is blocked by the unmodified ERC-3643 contract."]
        else:
            L.append("No exploit tests were generated for this suite.")
        if s["halmos"]:
            L += ["", "**Halmos (bounded symbolic checks):**", ""]
            for c in s["halmos"]:
                cex = f" Counterexample: {', '.join(c['counterexample'])}." if c.get("counterexample") else ""
                L.append(f"- `{c['check']}`: {c['result']} (expected {c['expected']}).{cex}")
        if s["benchmark"]:
            L += ["", "## 4. Benchmark annotation (evaluation only, not used by the analysis)", ""]
            for k, v in s["benchmark"].items():
                L.append(f"- **{k.replace('_', ' ')}:** {v}")
        return "\n".join(L) + "\n"


class DashboardHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(PROJECT_ROOT / "dashboard"), **kwargs)

    def log_message(self, fmt, *args):
        logger.debug(fmt % args)

    def _send(self, code: int, body: bytes, ctype: str, extra: Optional[Dict[str, str]] = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, data: Any, code: int = 200):
        self._send(code, json.dumps(data).encode("utf-8"), "application/json; charset=utf-8")

    def do_GET(self):
        url = urlparse(self.path)
        path = url.path
        if not path.startswith("/api/"):
            if path in ("/", ""):
                self.path = "/index.html"
            return super().do_GET()
        store = Store()
        if path == "/api/summary":
            return self._json(store.summary())
        if path == "/api/suites":
            return self._json(store.suites())
        m = re.fullmatch(r"/api/suite/([\w-]+)", path)
        if m:
            s = store.suite(m.group(1))
            return self._json(s) if s else self._json({"error": "unknown suite"}, 404)
        if path == "/api/report":
            sid = (parse_qs(url.query).get("suite") or ["all"])[0]
            text = store.report(sid)
            if text is None:
                return self._json({"error": "unknown suite"}, 404)
            fname = f"privilegerwa-report-{re.sub(r'[^A-Za-z0-9_-]', '', sid) or 'all'}.md"
            return self._send(200, text.encode("utf-8"), "text/markdown; charset=utf-8",
                              {"Content-Disposition": f'attachment; filename="{fname}"'})
        return self._json({"error": f"Endpoint not found: {path}"}, 404)


def start_server(port: int = 8080):
    httpd = HTTPServer(("127.0.0.1", port), DashboardHandler)
    print(f"[+] PrivilegeRWA Dashboard running at http://localhost:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Stopping dashboard server...")
        httpd.server_close()
