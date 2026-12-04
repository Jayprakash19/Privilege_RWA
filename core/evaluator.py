import json
import logging
from pathlib import Path
from typing import Dict, List, Any
import networkx as nx

logger = logging.getLogger("PrivilegeRWA.Evaluator")

class GroundTruthEvaluator:
    def __init__(self, ground_truth_path: str):
        with open(ground_truth_path, "r", encoding="utf-8") as f:
            self.gt_data = json.load(f)
        self.sensitive_functions = self.gt_data.get("sensitive_functions", [])

    def evaluate_graph(self, graph: nx.DiGraph) -> Dict[str, Any]:
        """
        Evaluates the extracted privilege graph against the annotated ground truth.
        Computes precision, recall (recovery rate), and detailed per-function results.
        """
        tp = 0
        fp = 0
        fn = 0

        eval_results = []

        for item in self.sensitive_functions:
            func_name = item["function_name"].split("(")[0]
            contract_name = item["contract"]
            expected_roles = set(item["authorized_roles"])

            # Search graph for matching function node
            matching_nodes = [
                n for n, d in graph.nodes(data=True)
                if d.get("node_type") == "FUNCTION"
                and d.get("contract") == contract_name
                and d.get("label") == f"{contract_name}.{func_name}"
            ]

            if not matching_nodes:
                # Try finding across inheritance or exact name
                matching_nodes = [
                    n for n, d in graph.nodes(data=True)
                    if d.get("node_type") == "FUNCTION" and d.get("label", "").endswith(f".{func_name}")
                ]

            if not matching_nodes:
                # Function not found in extracted graph -> False Negative
                fn += len(expected_roles)
                eval_results.append({
                    "id": item["id"],
                    "function": f"{contract_name}.{func_name}",
                    "expected_roles": list(expected_roles),
                    "extracted_roles": [],
                    "status": "MISSED_FUNCTION",
                    "tp": 0, "fp": 0, "fn": len(expected_roles)
                })
                continue

            # Function found, get roles that have CAN_CALL edges to this function
            func_node = matching_nodes[0]
            extracted_roles = set()
            for u, v, d in graph.in_edges(func_node, data=True):
                if d.get("edge_type") == "CAN_CALL" and u.startswith("ROLE:"):
                    extracted_roles.add(u.replace("ROLE:", ""))

            # Calculate metrics for this function
            cur_tp = len(expected_roles.intersection(extracted_roles))
            cur_fp = len(extracted_roles - expected_roles)
            cur_fn = len(expected_roles - extracted_roles)

            tp += cur_tp
            fp += cur_fp
            fn += cur_fn

            eval_results.append({
                "id": item["id"],
                "function": f"{contract_name}.{func_name}",
                "expected_roles": list(expected_roles),
                "extracted_roles": list(extracted_roles),
                "status": "MATCH" if cur_fn == 0 and cur_fp == 0 else "PARTIAL",
                "tp": cur_tp, "fp": cur_fp, "fn": cur_fn
            })

        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

        return {
            "total_ground_truth_functions": len(self.sensitive_functions),
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "recall": round(recall * 100, 2),
            "precision": round(precision * 100, 2),
            "f1_score": round(f1 * 100, 2),
            "meets_clearance_goal": (recall >= 0.85),
            "details": eval_results
        }
