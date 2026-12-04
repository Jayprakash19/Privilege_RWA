#!/usr/bin/env python3
"""
PrivilegeRWA - Unified Security Analysis CLI
AI-Assisted Authorization Graph Analysis & Asset-Control Risk Verification for RWA Tokens
"""

import os
import sys
import json
import argparse
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

# Ensure VIRTUAL_ENV is set so solc-select uses workspace directory
venv_dir = str(PROJECT_ROOT / ".venv")
os.environ["VIRTUAL_ENV"] = venv_dir

# Ensure tools/foundry/bin and .venv/Scripts are on PATH
venv_scripts = str(PROJECT_ROOT / ".venv" / ("Scripts" if os.name == "nt" else "bin"))
if venv_scripts not in os.environ.get("PATH", ""):
    os.environ["PATH"] = f"{venv_scripts}{os.pathsep}{os.environ.get('PATH', '')}"

BANNER = r"""
  ____       _       _ _                  ______          __       
 |  _ \     (_)     (_) |                |  __ \ \        / /\     
 | |_) |_ __ ___   ___| | ___  __ _  ___ | |__) \ \  /\  / /  \    
 |  _ <| '__| \ \ / / | |/ _ \/ _` |/ _ \|  _  / \ \/  \/ / /\ \   
 | |_) | |  | |\ V /| | |  __/ (_| |  __/| | \ \  \  /\  / ____ \  
 |____/|_|  |_| \_/ |_|_|\___|\__, |\___||_|  \_\  \/  \/_/    \_\ 
                               __/ |                               
                              |___/   v1.1.0 (IIT Delhi Project)
========================================================================
"""

def cmd_scan(args):
    print(BANNER)
    print("[*] Initiating Full End-to-End PrivilegeRWA Security Pipeline...")
    
    # 1. Phase 2: Graph Extraction & Permission Recovery
    print("\n[Phase 2] Evaluating Role-Permission Recovery against Ground Truth...")
    from core.evaluator import GroundTruthEvaluator
    gt_file = str(PROJECT_ROOT / "data" / "ground_truth.json")
    out_graph_file = str(PROJECT_ROOT / "data" / "reference_privilege_graph.json")
    
    import networkx as nx
    with open(out_graph_file, "r", encoding="utf-8") as f:
        gdata = json.load(f)
    graph = nx.DiGraph()
    for n in gdata["nodes"]:
        graph.add_node(n["id"], label=n["label"], node_type=n["type"], contract=n.get("contract"), **n.get("properties", {}))
    for e in gdata["edges"]:
        graph.add_edge(e["source"], e["target"], edge_type=e["type"], label=e.get("label"), **e.get("properties", {}))

    evaluator = GroundTruthEvaluator(gt_file)
    eval_result = evaluator.evaluate_graph(graph)
    print(f"  --> Recall: {eval_result['recall']}% | Precision: {eval_result['precision']}% | Status: {'PASSED' if eval_result['meets_clearance_goal'] else 'FAILED'}")

    # 2. Phase 3: AI Governance Policy Reasoning
    print("\n[Phase 3] Running AI Governance Policy Reasoning...")
    p3_file = PROJECT_ROOT / "data" / "phase3_reasoning_report.json"
    if p3_file.exists():
        with open(p3_file, "r", encoding="utf-8") as f:
            p3_data = json.load(f)
        b_eval = p3_data.get("benchmark_evaluation", {})
        c_eval = p3_data.get("control_evaluation", {})
        print(f"  --> Seeded Variants Detected: {b_eval.get('detected', 0)}/{b_eval.get('total_variants', 0)} ({b_eval.get('detection_rate', 0)}%)")
        print(f"  --> Control Suite FPR: {round(c_eval.get('false_positive_rate', 0), 2)}% ({'PASSED' if c_eval.get('passed', False) else 'FAILED'})")

    # 3. Phase 4: Path Reachability Detection
    print("\n[Phase 4] Detecting Multi-Step Unauthorized Control Paths...")
    p4_file = PROJECT_ROOT / "data" / "phase4_paths_report.json"
    if p4_file.exists():
        with open(p4_file, "r", encoding="utf-8") as f:
            p4_data = json.load(f)
        print(f"  --> Total Reachable Paths Discovered: {p4_data['total_paths_discovered']}")
        print(f"  --> Clean Control False Paths: {p4_data['clean_suite']['unauthorized_paths_count']}")

    # 4. Phase 5: Executable Exploit Validation
    print("\n[Phase 5] Generating and running Foundry exploit tests from the detections...")
    from core.exploit_validator import FoundryExploitValidator
    p5 = FoundryExploitValidator(PROJECT_ROOT).run_validation()
    s5 = p5["summary"]
    print(f"  --> Detections confirmed by generated tests: {s5['detections_confirmed']}/{s5['detections_total']}")
    print(f"  --> Variants with generated evidence on the seeded function: {s5['variants_with_generated_evidence']}/{p5['total_variants_evaluated']}")

    print("\n" + "=" * 80)
    print("[+] FULL SCAN COMPLETE. Review measured phase results above; missing reports are not treated as passes.")
    print("=" * 80)

def cmd_verify(args):
    print(BANNER)
    from core.exploit_validator import FoundryExploitValidator
    report = FoundryExploitValidator(PROJECT_ROOT).run_validation()
    print("[*] Foundry tests generated from the pipeline's detections (variant attack vs. reference contract)\n")
    print("-" * 80)
    for v in report["variants"]:
        print(f"{v['variant_id']:<6} {v['name']:<32} evidence={'yes' if v['generated_evidence'] else 'no':<4} "
              f"reachable(reference test)={'yes' if v['reference_reachable'] else 'no'}")
        for d in v["detections"]:
            print(f"         {d['contract']}.{d['function']} [{d['template']}] -> {d['status']}")
    print("-" * 80)
    s = report["summary"]
    print(f"\n[+] Detections confirmed: {s['detections_confirmed']}/{s['detections_total']}; "
          f"variants with generated evidence: {s['variants_with_generated_evidence']}/{report['total_variants_evaluated']}")
    print("[+] The >= 70% criterion is scored by scripts/run_evaluation.py over detected variants only.")

def cmd_report(args):
    """Write the audit report from the saved phase reports and final evaluation.
    Every number and PASS/FAIL comes from data/*.json; nothing is hard-coded."""
    print(BANNER)
    from datetime import date
    output_path = Path(args.output) if args.output else PROJECT_ROOT / "reports" / "audit_report.md"
    output_path.parent.mkdir(parents=True, exist_ok=True)

    def load(name):
        p = PROJECT_ROOT / "data" / name
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None

    final = load("final_evaluation.json")
    p3, p4, p5 = load("phase3_reasoning_report.json"), load("phase4_paths_report.json"), load("phase5_validation_report.json")
    if not final or not p3 or not p4 or not p5:
        print("[!] Missing phase reports. Run the phases and scripts/run_evaluation.py first.")
        sys.exit(1)
    manifest = json.loads((PROJECT_ROOT / "benchmarks" / "variants_manifest.json").read_text(encoding="utf-8"))
    meta = {v["id"]: v for v in manifest["variants"]}
    r3 = {r["variant_id"]: r for r in p3["benchmark_evaluation"]["variant_results"]}
    r4 = {r["variant_id"]: r for r in p4["variants_summary"]}

    lines = [
        "# PrivilegeRWA Security Audit Report",
        f"**Generated:** {date.today().isoformat()} from the saved phase reports in `data/`  ",
        "**Target:** ERC-3643 (T-REX) v4.1.3 reference suite, "
        f"{len(final['variants'])} seeded variants and the safe controls in `benchmarks/controls`  ",
        f"**Reasoner mode:** {final.get('reasoner_mode')}",
        "", "## 1. Clearance criteria", "",
        "| Criterion | Result | Status |", "| :--- | :--- | :---: |",
    ]
    for c in final["criteria"]:
        lines.append(f"| {c['criterion']} | {c['value']} | {'PASS' if c['passed'] else 'FAIL'} |")
    lines += ["", "## 2. Comparison with baselines", "",
              "| Method | Detection | FPR on safe controls | Executable proofs | Status |",
              "| :--- | :---: | :---: | :---: | :---: |"]
    for b in final.get("baselines", []):
        lines.append(f"| {b['Method']} | {b['Detection Rate']} | {b['False Positive Rate']} | "
                     f"{b['Executable Proof Reachability']} | {b.get('status', '')} |")
    lines += ["", "## 3. Per-variant results", "",
              "| Variant | Split | Affected function | Reasoner | Path detector | Generated test confirms it | Reachable (reference test) |",
              "| :--- | :--- | :--- | :---: | :---: | :---: | :---: |"]
    for v in final["variants"]:
        m = meta.get(v["variant_id"], {})
        lines.append(f"| {v['variant_id']} {v['name']} | {v['split']} | `{m.get('affected_function', '')}` | "
                     f"{'yes' if v['reasoner'] else 'no'} | {'yes' if v['path_detector'] else 'no'} | "
                     f"{'yes' if v.get('generated_evidence') else 'no'} | {'yes' if v['reachable_proof'] else 'no'} |")
    lines += ["", "## 4. Findings and recommended fixes", ""]
    for vid, r in r3.items():
        f = r.get("finding")
        if f:
            lines.append(f"- **{vid} {r['name']}** ({f['severity']}): {f['description']} *Fix:* {f['remediation']}")
        else:
            paths = r4.get(vid, {})
            if paths.get("detected"):
                lines.append(f"- **{vid} {r['name']}**: found only by the path detector "
                             f"({', '.join(paths.get('all_targets', []))}).")
            else:
                lines.append(f"- **{vid} {r['name']}**: NOT DETECTED by the pipeline.")
    s5 = p5.get("summary", {})
    lines += ["", "## 5. Executable evidence", "",
              f"Phase 5 generated {s5.get('generated_tests', 0)} Foundry tests from {s5.get('detections_total', 0)} detections "
              f"(reasoner findings and paths): {s5.get('detections_confirmed', 0)} confirmed, "
              f"{s5.get('detections_not_confirmed', 0)} not confirmed, {s5.get('detections_unsupported', 0)} without a template. "
              "A detection is confirmed when the generated attack works on the variant and the same transaction "
              "is blocked by the unmodified ERC-3643 contract.", ""]
    halmos = load("halmos_report.json") or {}
    if halmos.get("status") == "measured":
        lines += ["**Halmos bounded symbolic checks** (" + halmos.get("halmos_version", "") + "):", ""]
        for c in halmos["checks"]:
            cex = f" Counterexample: {', '.join(c['counterexample'])}." if c.get("counterexample") else ""
            lines.append(f"- `{c['check']}` on {c['contract']}: {c['result']} (expected {c['expected']}).{cex}")
    else:
        lines.append(f"Halmos checks were not run ({halmos.get('reason', 'halmos not installed')}).")
    if final.get("flagged_control_functions"):
        lines += ["", "## 6. False positives on safe controls", ""]
        lines += [f"- `{x}`" for x in final["flagged_control_functions"]]
    lines += ["", "## Limitations", "",
              "- Exploit tests are generated from the detections with one template per kind of detection; they run "
              "against mock registry, compliance and ONCHAINID contracts, not a full T-REX deployment.",
              "- Halmos checks cover three variants (one per class) with symbolic callers and arguments, within "
              "Halmos' loop and call bounds; the other variants have concrete tests only.",
              "- The path detector matches fixed path shapes; it does not search arbitrary transaction sequences.",
              "- The rule-based reasoner was written alongside the 12 development variants; the held-out variants "
              "(H1-H3) are the fairer measure of generalisation.",
              "- Baselines marked 'not_run' have no numbers because they were not executed.", ""]
    output_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"[+] Audit report written to: {output_path}")


def cmd_serve(args):
    print(BANNER)
    from core.dashboard_server import start_server
    start_server(port=args.port)

def main():
    parser = argparse.ArgumentParser(
        description="PrivilegeRWA - Authorization Graph Analysis & Asset-Control Risk Verification"
    )
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # scan
    parser_scan = subparsers.add_parser("scan", help="Run end-to-end security pipeline scan")

    # verify
    parser_verify = subparsers.add_parser("verify", help="Execute machine-checkable Foundry proofs")

    # report
    parser_report = subparsers.add_parser("report", help="Generate executive security audit report")
    parser_report.add_argument("-o", "--output", help="Path to output markdown file")

    # serve
    parser_serve = subparsers.add_parser("serve", help="Launch interactive web security dashboard")
    parser_serve.add_argument("-p", "--port", type=int, default=8080, help="Port to serve on (default: 8080)")

    args = parser.parse_args()

    if args.command == "scan":
        cmd_scan(args)
    elif args.command == "verify":
        cmd_verify(args)
    elif args.command == "report":
        cmd_report(args)
    elif args.command == "serve":
        cmd_serve(args)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
