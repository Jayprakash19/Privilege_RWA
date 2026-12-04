import json
import logging
import os
from pathlib import Path
from typing import Dict, List, Any, Optional
import networkx as nx

from core.models import Severity, AuthorizationFinding, ReasoningReport
from core.context_extractor import ContractContextExtractor
from core.llm_client import enabled as llm_enabled, review_functions_batched, describe as llm_describe

logger = logging.getLogger("PrivilegeRWA.Reasoner")

class AIRolePermissionReasoner:
    def __init__(self, policy_path: str):
        self.policy_path = policy_path
        with open(policy_path, "r", encoding="utf-8") as f:
            self.policy = json.load(f)
        self.rules = self.policy.get("security_rules", [])

    def analyze(
        self,
        graph: nx.DiGraph,
        context_extractor: Optional[ContractContextExtractor] = None,
        suite_name: str = "Unknown"
    ) -> ReasoningReport:
        """
        Analyzes the privilege graph and contract context against the governance policy.
        Identifies unintended privilege escalations, modifier omissions, and semantic mismatches.
        """
        findings: List[AuthorizationFinding] = []
        finding_counter = 1
        llm_targets = {name for rule in self.rules for name in rule.get("target_functions", [])}
        llm_queue = []

        # Extract all functions present in the graph
        function_nodes = [
            (n, d) for n, d in graph.nodes(data=True)
            if d.get("node_type") == "FUNCTION"
        ]

        for func_node_id, func_data in function_nodes:
            contract_name = func_data.get("contract", "")
            raw_func_name = func_data.get("label", "").replace(f"{contract_name}.", "")
            clean_func_name = raw_func_name.split("(")[0]

            # Get roles that can call this function from graph
            extracted_roles = set()
            for u, v, d in graph.in_edges(func_node_id, data=True):
                if d.get("edge_type") == "CAN_CALL" and u.startswith("ROLE:"):
                    extracted_roles.add(u.replace("ROLE:", ""))

            # Retrieve rich context if extractor is available
            ctx = {}
            if context_extractor:
                ctx = context_extractor.extract_function_context(contract_name, clean_func_name) or {}

            # Evaluate against each Governance Rule
            for rule in self.rules:
                rule_id = rule["rule_id"]
                target_funcs = rule.get("target_functions", [])

                if clean_func_name not in target_funcs:
                    continue

                allowed_roles = set(rule.get("allowed_roles", []))
                forbidden_roles = set(rule.get("forbidden_roles", []))
                modifiers = func_data.get("modifiers", [])

                # -------------------------------------------------------------
                # Rule 01: Strict Agent Restriction (e.g. forcedTransfer)
                # -------------------------------------------------------------
                if rule_id == "RULE-01":
                    # If it's a batch wrapper that calls a guarded forcedTransfer, it is not an error
                    calls_guarded = any("forcedTransfer" in c for c in ctx.get("internal_calls", []))
                    if "Public" in extracted_roles and not (clean_func_name.startswith("batch") and calls_guarded):
                        findings.append(AuthorizationFinding(
                            finding_id=f"FINDING-{finding_counter:03d}",
                            contract=contract_name,
                            function_name=clean_func_name,
                            actual_roles=list(extracted_roles),
                            expected_roles=list(allowed_roles),
                            discrepancy_type="UNPROTECTED_FORCED_TRANSFER",
                            severity=Severity.CRITICAL,
                            rule_violated=rule["name"],
                            description=f"Function {contract_name}.{clean_func_name} lacks the required 'onlyAgent' access guard, permitting any public caller to execute asset transfers without investor consent.",
                            remediation="Attach the 'onlyAgent' modifier to restrict invocation to active registered agents.",
                            confidence=0.99
                        ))
                        finding_counter += 1

                # -------------------------------------------------------------
                # Rule 02: Origin Phishing Prevention (tx.origin usage)
                # -------------------------------------------------------------
                elif rule_id == "RULE-02":
                    if ctx.get("uses_tx_origin", False):
                        findings.append(AuthorizationFinding(
                            finding_id=f"FINDING-{finding_counter:03d}",
                            contract=contract_name,
                            function_name=clean_func_name,
                            actual_roles=list(extracted_roles),
                            expected_roles=list(allowed_roles or ["Agent"]),
                            discrepancy_type="ORIGIN_PHISHING_VULNERABILITY",
                            severity=Severity.HIGH,
                            rule_violated=rule["name"],
                            description=f"Function {contract_name}.{clean_func_name} relies on 'tx.origin' for authorization in checks: {ctx.get('tx_origin_contexts', [])}. Susceptible to intermediary call phishing.",
                            remediation="Replace 'tx.origin' with 'msg.sender' in modifier or require statement.",
                            confidence=0.95
                        ))
                        finding_counter += 1

                # -------------------------------------------------------------
                # Rule 03: Atomic and Complete Role Revocation
                # -------------------------------------------------------------
                elif rule_id == "RULE-03":
                    # If removeAgent does not perform storage removal
                    if clean_func_name == "removeAgent" and not ctx.get("has_storage_removal", True):
                        findings.append(AuthorizationFinding(
                            finding_id=f"FINDING-{finding_counter:03d}",
                            contract=contract_name,
                            function_name=clean_func_name,
                            actual_roles=list(extracted_roles),
                            expected_roles=["Owner"],
                            discrepancy_type="INCOMPLETE_ROLE_REVOCATION",
                            severity=Severity.HIGH,
                            rule_violated=rule["name"],
                            description=f"Function {contract_name}.{clean_func_name} emits role revocation event but fails to delete the agent from persistent storage mapping.",
                            remediation="Invoke '_agents.remove(_agent)' within the function body to update storage.",
                            confidence=0.95
                        ))
                        finding_counter += 1

                # -------------------------------------------------------------
                # Rule 04: Protected Privilege Escalation (addAgent)
                # -------------------------------------------------------------
                elif rule_id == "RULE-04":
                    if "Public" in extracted_roles or "Owner" not in extracted_roles:
                        findings.append(AuthorizationFinding(
                            finding_id=f"FINDING-{finding_counter:03d}",
                            contract=contract_name,
                            function_name=clean_func_name,
                            actual_roles=list(extracted_roles),
                            expected_roles=["Owner"],
                            discrepancy_type="UNPROTECTED_ROLE_GRANT",
                            severity=Severity.CRITICAL,
                            rule_violated=rule["name"],
                            description=f"Administrative role assignment function {contract_name}.{clean_func_name} lacks the 'onlyOwner' modifier, allowing arbitrary callers to grant themselves agent privileges.",
                            remediation="Add 'onlyOwner' modifier to addAgent.",
                            confidence=0.99
                        ))
                        finding_counter += 1

                # -------------------------------------------------------------
                # Rule 05: Owner-Only Core Registry & Compliance Changes
                # -------------------------------------------------------------
                elif rule_id == "RULE-05":
                    if "Public" in extracted_roles or "Owner" not in extracted_roles:
                        findings.append(AuthorizationFinding(
                            finding_id=f"FINDING-{finding_counter:03d}",
                            contract=contract_name,
                            function_name=clean_func_name,
                            actual_roles=list(extracted_roles),
                            expected_roles=["Owner"],
                            discrepancy_type="UNPROTECTED_REGISTRY_SETTER",
                            severity=Severity.CRITICAL,
                            rule_violated=rule["name"],
                            description=f"Core configuration setter {contract_name}.{clean_func_name} lacks 'onlyOwner' protection, allowing unprivileged callers to redirect registry or compliance pointers.",
                            remediation="Guard function with 'onlyOwner' modifier.",
                            confidence=0.98
                        ))
                        finding_counter += 1

                # -------------------------------------------------------------
                # Rule 06: Proxy and Initialization Lockout
                # -------------------------------------------------------------
                elif rule_id == "RULE-06":
                    req_mods = rule.get("required_modifiers", [])
                    has_init_mod = any(m in modifiers for m in req_mods)
                    if not has_init_mod:
                        findings.append(AuthorizationFinding(
                            finding_id=f"FINDING-{finding_counter:03d}",
                            contract=contract_name,
                            function_name=clean_func_name,
                            actual_roles=list(extracted_roles),
                            expected_roles=["Deployer"],
                            discrepancy_type="UNPROTECTED_INITIALIZER",
                            severity=Severity.CRITICAL,
                            rule_violated=rule["name"],
                            description=f"Initialization function {contract_name}.{clean_func_name} is missing the 'initializer' modifier, allowing arbitrary re-initialization and contract ownership takeover.",
                            remediation="Add 'initializer' or 'reinitializer' modifier from OpenZeppelin Initializable.",
                            confidence=0.97
                        ))
                        finding_counter += 1

                # -------------------------------------------------------------
                # Rule 07: Compliant Identity Registration in Wallet Recovery
                # -------------------------------------------------------------
                elif rule_id == "RULE-07":
                    # Check for missing onlyAgent modifier
                    if "Public" in extracted_roles or "Agent" not in extracted_roles:
                        findings.append(AuthorizationFinding(
                            finding_id=f"FINDING-{finding_counter:03d}",
                            contract=contract_name,
                            function_name=clean_func_name,
                            actual_roles=list(extracted_roles),
                            expected_roles=["Agent"],
                            discrepancy_type="UNPROTECTED_WALLET_RECOVERY",
                            severity=Severity.CRITICAL,
                            rule_violated=rule["name"],
                            description=f"Wallet recovery function {contract_name}.{clean_func_name} is missing 'onlyAgent' access guard, allowing public invocation.",
                            remediation="Add 'onlyAgent' modifier to recoveryAddress.",
                            confidence=0.99
                        ))
                        finding_counter += 1

                    # Body-level checks only make sense when a body was found.
                    has_body = bool(ctx.get("source_code"))
                    # Check for missing registerIdentity call
                    if has_body and not ctx.get("calls_register_identity", True):
                        findings.append(AuthorizationFinding(
                            finding_id=f"FINDING-{finding_counter:03d}",
                            contract=contract_name,
                            function_name=clean_func_name,
                            actual_roles=list(extracted_roles),
                            expected_roles=["Agent"],
                            discrepancy_type="RECOVERY_WITHOUT_KYC_REGISTRATION",
                            severity=Severity.HIGH,
                            rule_violated=rule["name"],
                            description=f"Function {contract_name}.{clean_func_name} transfers tokens to newWallet without registering its identity with the Identity Registry.",
                            remediation="Call '_tokenIdentityRegistry.registerIdentity' before transferring recovered tokens.",
                            confidence=0.92
                        ))
                        finding_counter += 1

                    # Check for bypassed key purpose check
                    if has_body and not ctx.get("checks_key_purpose", True):
                        findings.append(AuthorizationFinding(
                            finding_id=f"FINDING-{finding_counter:03d}",
                            contract=contract_name,
                            function_name=clean_func_name,
                            actual_roles=list(extracted_roles),
                            expected_roles=["Agent"],
                            discrepancy_type="ARBITRARY_RECOVERY_KEY_BYPASS",
                            severity=Severity.HIGH,
                            rule_violated=rule["name"],
                            description=f"Function {contract_name}.{clean_func_name} omits validating investor key purpose on the ONCHAINID, permitting recovery to unauthorized keys.",
                            remediation="Enforce 'require(_onchainID.keyHasPurpose(_key, 1))'.",
                            confidence=0.90
                        ))
                        finding_counter += 1

                    # Check for missing deleteIdentity call
                    if has_body and not ctx.get("calls_delete_identity", True):
                        findings.append(AuthorizationFinding(
                            finding_id=f"FINDING-{finding_counter:03d}",
                            contract=contract_name,
                            function_name=clean_func_name,
                            actual_roles=list(extracted_roles),
                            expected_roles=["Agent"],
                            discrepancy_type="INCOMPLETE_IDENTITY_INVALIDATION",
                            severity=Severity.MEDIUM,
                            rule_violated=rule["name"],
                            description=f"Function {contract_name}.{clean_func_name} transfers recovered tokens but omits deleting the old lost wallet identity, risking double-recovery or stale records.",
                            remediation="Call '_tokenIdentityRegistry.deleteIdentity(_lostWallet)' upon successful recovery.",
                            confidence=0.88
                        ))
                        finding_counter += 1

            # Queue this function for the LLM review (sent in batches below).
            if llm_enabled() and clean_func_name in llm_targets:
                llm_queue.append((contract_name, clean_func_name, sorted(extracted_roles), ctx))

        # -----------------------------------------------------------------
        # LLM review. Same scope as before: every function a policy rule targets.
        # PRIVILEGERWA_LLM_BATCH (default 1) = functions per request. 1 judges each
        # function in its own request; larger values are faster but put several
        # functions in one prompt, so they are recorded in the report as a
        # different method.
        # -----------------------------------------------------------------
        if llm_queue:
            already = {(f.contract, f.function_name) for f in findings}
            for (contract_name, fn_name, roles, _ctx), llm_result in zip(
                    llm_queue, review_functions_batched(self.policy, llm_queue, suite_name)):
                if not llm_result or not llm_result.get("vulnerable") or (contract_name, fn_name) in already:
                    continue
                try:
                    severity = Severity(str(llm_result.get("severity", "MEDIUM")).upper())
                except ValueError:
                    severity = Severity.MEDIUM
                try:
                    confidence = max(0.0, min(1.0, float(llm_result.get("confidence", 0.5))))
                except (TypeError, ValueError):
                    confidence = 0.5
                findings.append(AuthorizationFinding(
                    finding_id=f"FINDING-{finding_counter:03d}", contract=contract_name,
                    function_name=fn_name, actual_roles=roles,
                    expected_roles=[], discrepancy_type=str(llm_result.get("discrepancy_type", "LLM_POLICY_MISMATCH")),
                    severity=severity, rule_violated="LLM governance review",
                    description=str(llm_result.get("explanation", "LLM identified a policy mismatch.")),
                    remediation=str(llm_result.get("remediation", "Review the function authorization.")),
                    confidence=confidence
                ))
                already.add((contract_name, fn_name))
                finding_counter += 1

        return ReasoningReport(
            target_suite=suite_name,
            total_functions_analyzed=len(function_nodes),
            findings_count=len(findings),
            findings=findings,
            summary={
                "critical": len([f for f in findings if f.severity == Severity.CRITICAL]),
                "high": len([f for f in findings if f.severity == Severity.HIGH]),
                "medium": len([f for f in findings if f.severity == Severity.MEDIUM]),
                "low": len([f for f in findings if f.severity == Severity.LOW]),
                "reasoner_mode": f"hybrid_llm_and_rules ({llm_describe(reasoner=True)})" if llm_enabled() else "deterministic_rules_only",
            }
        )
