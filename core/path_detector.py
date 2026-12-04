import json
import logging
from typing import Dict, List, Set, Any, Optional
import networkx as nx

from core.models import Severity, PathStep, UnauthorizedControlPath, PathDetectionReport

logger = logging.getLogger("PrivilegeRWA.PathDetector")

class UnauthorizedControlPathDetector:
    """Finds unauthorized control paths in a privilege graph.

    The targets and their expected roles come from the governance policy
    (data/governance_policy.json): every function the policy gives to a
    privileged role (roles.*.intended_privileges) or names in a security rule
    with allowed_roles. The annotated ground truth is NOT read here; it is used
    only to score the results, so the detector cannot see the answers.
    """

    def __init__(self, policy_path: str):
        self.policy_path = policy_path
        with open(policy_path, "r", encoding="utf-8") as f:
            self.policy = json.load(f)
        self.policy_targets: Dict[str, Set[str]] = {}
        for role, spec in self.policy.get("roles", {}).items():
            if role == "Public":
                continue
            for fn in spec.get("intended_privileges", []):
                self.policy_targets.setdefault(fn, set()).add(role)
        for rule in self.policy.get("security_rules", []):
            for fn in rule.get("target_functions", []):
                for role in rule.get("allowed_roles", []) or []:
                    self.policy_targets.setdefault(fn, set()).add(role)
        # Functions that move assets or change the identity/compliance set-up.
        self.critical = {"forcedTransfer", "batchForcedTransfer", "recoveryAddress", "mint", "burn",
                         "setIdentityRegistry", "setCompliance", "addAgent"}

    @staticmethod
    def _guarded_through_call(graph: nx.DiGraph, node: str) -> bool:
        """A public wrapper whose only effects go through role-guarded functions
        (e.g. batchForcedTransfer -> forcedTransfer with onlyAgent) inherits that
        guard. The extractor computes this strictly (see graph_extractor)."""
        return bool(graph.nodes[node].get("guard_inherited_from_calls")) and graph.has_edge("ROLE:Public", node)

    def detect_paths(self, graph: nx.DiGraph, suite_name: str = "Unknown") -> PathDetectionReport:
        """
        Graph reachability over policy-targeted functions: direct calls by an
        unprivileged caller, and two-step paths where a public role-granting or
        initialisation call is followed by a privileged call.
        """
        detected_paths: List[UnauthorizedControlPath] = []
        path_counter = 1

        target_nodes = {}
        for n, d in graph.nodes(data=True):
            if d.get("node_type") != "FUNCTION":
                continue
            fn = d.get("label", "").split(".")[-1]
            if fn not in self.policy_targets or d.get("mutability") in ("view", "pure"):
                continue
            if self._guarded_through_call(graph, n):
                continue
            target_nodes[n] = {
                "contract": d.get("contract", ""),
                "function": fn,
                "expected_roles": set(self.policy_targets[fn]),
                "criticality": "CRITICAL" if fn in self.critical else "HIGH",
            }

        # ---------------------------------------------------------------------
        # 1. DIRECT PATH DETECTION (Public -> Target Function)
        # ---------------------------------------------------------------------
        public_node = "ROLE:Public"
        if graph.has_node(public_node):
            for target_id, target_meta in target_nodes.items():
                if "Public" not in target_meta["expected_roles"]:
                    if graph.has_edge(public_node, target_id):
                        via_origin = bool(graph.nodes[target_id].get("origin_checked"))
                        step = PathStep(
                            step_number=1,
                            caller_role="Public",
                            target_contract=target_meta["contract"],
                            function_name=target_meta["function"],
                            transition_type="TX_ORIGIN_PHISHING" if via_origin else "DIRECT_CALL",
                            description=(f"An untrusted contract calls {target_meta['contract']}.{target_meta['function']} while a privileged user is tx.origin (phishing): the guard checks tx.origin, not msg.sender."
                                         if via_origin else
                                         f"Public unprivileged caller directly invokes {target_meta['contract']}.{target_meta['function']} due to missing access control guard.")
                        )
                        detected_paths.append(UnauthorizedControlPath(
                            path_id=f"PATH-{path_counter:03d}",
                            source_role="Public",
                            target_contract=target_meta["contract"],
                            target_function=target_meta["function"],
                            path_length=1,
                            steps=[step],
                            severity=Severity.CRITICAL if target_meta["criticality"] == "CRITICAL" else Severity.HIGH,
                            description=f"Direct unauthorized control: {target_meta['contract']}.{target_meta['function']} is exposed to unauthenticated public callers.",
                            remediation=(f"Check msg.sender, not tx.origin, in the guard of {target_meta['contract']}.{target_meta['function']}." if via_origin else f"Restrict {target_meta['contract']}.{target_meta['function']} to the {'/'.join(sorted(target_meta['expected_roles']))} role (e.g. only{sorted(target_meta['expected_roles'])[0]} modifier).")
                        ))
                        path_counter += 1

        # ---------------------------------------------------------------------
        # 2. MULTI-STEP ROLE MUTATION PATHS (Public -> Role Grant -> Target)
        # ---------------------------------------------------------------------
        # Focus on core contracts
        core_contracts = {"Token", "IdentityRegistry", "ModularCompliance", "AgentRole"}
        role_mutator_nodes = [
            (n, d) for n, d in graph.nodes(data=True)
            if d.get("node_type") == "FUNCTION"
            and d.get("contract") in core_contracts
            and graph.has_edge("ROLE:Public", n)
        ]

        for mutator_id, mutator_data in role_mutator_nodes:
            mutator_name = mutator_data.get("label", "").split(".")[-1]
            mutator_contract = mutator_data.get("contract", "")

            # Check if this mutator is addAgent or init
            granted_roles = []
            if "addAgent" in mutator_name:
                granted_roles.append("Agent")
            elif "init" in mutator_name:
                mods = mutator_data.get("modifiers", [])
                if not any(m in ["initializer", "reinitializer"] for m in mods):
                    granted_roles.append("Owner")

            for u, role_target, edge_data in graph.out_edges(mutator_id, data=True):
                if edge_data.get("edge_type") == "MODIFIES_ROLE" and role_target.startswith("ROLE:"):
                    granted_roles.append(role_target.replace("ROLE:", ""))

            for granted_role in set(granted_roles):
                role_target = f"ROLE:{granted_role}"
                for target_id, target_meta in target_nodes.items():
                    if target_meta["contract"] == mutator_contract and target_meta["function"] != mutator_name and (granted_role in target_meta["expected_roles"] or graph.has_edge(role_target, target_id)):
                        steps = [
                            PathStep(
                                step_number=1,
                                caller_role="Public",
                                target_contract=mutator_contract,
                                function_name=mutator_name,
                                transition_type="ROLE_ESCALATION",
                                description=f"Unprivileged caller invokes {mutator_contract}.{mutator_name} to acquire '{granted_role}' role."
                            ),
                            PathStep(
                                step_number=2,
                                caller_role=granted_role,
                                target_contract=target_meta["contract"],
                                function_name=target_meta["function"],
                                transition_type="PRIVILEGED_EXECUTION",
                                description=f"Using the escalated '{granted_role}' role, the caller triggers sensitive operation {target_meta['contract']}.{target_meta['function']}."
                            )
                        ]
                        detected_paths.append(UnauthorizedControlPath(
                            path_id=f"PATH-{path_counter:03d}",
                            source_role="Public",
                            target_contract=target_meta["contract"],
                            target_function=target_meta["function"],
                            path_length=2,
                            steps=steps,
                            severity=Severity.CRITICAL,
                            description=f"Two-step privilege escalation path: Public caller escalates to {granted_role} via {mutator_name} and reaches {target_meta['function']}.",
                            remediation=f"Restrict {mutator_contract}.{mutator_name} to 'onlyOwner' or OpenZeppelin 'initializer' modifier."
                        ))
                        path_counter += 1

        # ---------------------------------------------------------------------
        # 3. RE-INITIALIZATION & REGISTRY OVERRIDE PATHS
        # ---------------------------------------------------------------------
        for mutator_id, mutator_data in role_mutator_nodes:
            m_name = mutator_data.get("label", "").split(".")[-1]
            m_contract = mutator_data.get("contract", "")
            
            # Check for unprotected setIdentityRegistry or setCompliance
            if m_name in ["setIdentityRegistry", "setCompliance"]:
                steps = [
                    PathStep(
                        step_number=1,
                        caller_role="Public",
                        target_contract=m_contract,
                        function_name=m_name,
                        transition_type="CONFIGURATION_OVERRIDE",
                        description=f"Public caller invokes {m_contract}.{m_name} with an arbitrary or attacker-controlled contract address."
                    ),
                    PathStep(
                        step_number=2,
                        caller_role="Public",
                        target_contract=m_contract,
                        function_name="transfer / forcedTransfer",
                        transition_type="COMPLIANCE_BYPASS",
                        description="Bypasses all KYC identity or transfer restriction checks through the substituted compliance or registry pointer."
                    )
                ]
                detected_paths.append(UnauthorizedControlPath(
                    path_id=f"PATH-{path_counter:03d}",
                    source_role="Public",
                    target_contract=m_contract,
                    target_function=m_name,
                    path_length=2,
                    steps=steps,
                    severity=Severity.CRITICAL,
                    description=f"Architecture override path: Unauthenticated modification of {m_contract}.{m_name} dismantles regulatory validation.",
                    remediation=f"Guard {m_contract}.{m_name} with 'onlyOwner' modifier."
                ))
                path_counter += 1

        return PathDetectionReport(
            target_suite=suite_name,
            total_sensitive_targets=len(target_nodes),
            unauthorized_paths_count=len(detected_paths),
            paths=detected_paths,
            summary={
                "direct_paths": len([p for p in detected_paths if p.path_length == 1]),
                "multi_step_paths": len([p for p in detected_paths if p.path_length > 1]),
                "critical": len([p for p in detected_paths if p.severity == Severity.CRITICAL]),
                "high": len([p for p in detected_paths if p.severity == Severity.HIGH])
            }
        )
