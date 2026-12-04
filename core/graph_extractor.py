import os
import json
import logging
from pathlib import Path
from typing import Dict, List, Set, Tuple, Optional
import networkx as nx
from slither import Slither
from slither.core.declarations import Contract, Function
from core.models import NodeType, EdgeType, GraphNode, GraphEdge, PrivilegeGraphData

logger = logging.getLogger("PrivilegeRWA.GraphExtractor")

# Known standard role modifiers and their corresponding canonical role names
MODIFIER_ROLE_MAP = {
    "onlyOwner": "Owner",
    "onlyAgent": "Agent",
    "onlyToken": "Token",
    "onlyInitializing": "Initializer",
    "initializer": "Deployer",
    "reinitializer": "Deployer"
}

# Role modification functions
ROLE_MUTATOR_MAP = {
    "addAgent": ("Agent", "GRANT"),
    "removeAgent": ("Agent", "REVOKE"),
    "transferOwnership": ("Owner", "TRANSFER"),
    "renounceOwnership": ("Owner", "RENOUNCE")
}

class PrivilegeGraphExtractor:
    def __init__(self, target_path: str, **kwargs):
        self.target_path = target_path
        self.kwargs = kwargs
        self.slither: Optional[Slither] = None
        self.graph = nx.DiGraph()
        self.extracted_roles: Set[str] = {"Public", "Owner", "Agent"}

    def initialize(self):
        """Initializes Slither on the target contract or project directory."""
        project_root = Path(__file__).resolve().parent.parent
        venv_dir = str(project_root / ".venv")
        os.environ["VIRTUAL_ENV"] = venv_dir

        # Ensure venv Scripts directory (containing forge.exe, solc) is on PATH
        venv_scripts = str(project_root / ".venv" / ("Scripts" if os.name == "nt" else "bin"))
        if venv_scripts not in os.environ.get("PATH", ""):
            os.environ["PATH"] = f"{venv_scripts}{os.pathsep}{os.environ.get('PATH', '')}"

        kwargs = dict(self.kwargs)
        # Hardhat downloads solc on first use; where that is blocked, the pinned
        # suite can be built with Foundry instead (see benchmarks/erc3643-base/foundry.toml).
        if os.path.isdir(self.target_path) and os.getenv("PRIVILEGERWA_BASE_FRAMEWORK", "").lower() == "foundry":
            kwargs["compile_force_framework"] = "foundry"
            kwargs["foundry_compile_all"] = True
        logger.info(f"Initializing Slither on: {self.target_path}")
        self.slither = Slither(self.target_path, **kwargs)
        logger.info(f"Loaded {len(self.slither.contracts)} contracts.")

    def extract_graph(self) -> nx.DiGraph:
        """Extracts the complete Role-Permission-Contract graph."""
        if not self.slither:
            self.initialize()

        self.graph.clear()

        # 1. Add Canonical Role Nodes
        for role_name in ["Public", "Owner", "Agent"]:
            self._add_node(
                node_id=f"ROLE:{role_name}",
                label=role_name,
                node_type=NodeType.ROLE,
                properties={"canonical": True}
            )

        pending_calls = []
        # 2. Iterate through user / target contracts (skip trivial interfaces unless targeted)
        for contract in self.slither.contracts:
            if contract.is_interface:
                continue

            contract_id = f"CONTRACT:{contract.name}"
            self._add_node(
                node_id=contract_id,
                label=contract.name,
                node_type=NodeType.CONTRACT,
                properties={
                    "is_upgradeable": contract.is_upgradeable,
                    "file": contract.source_mapping.filename.short if contract.source_mapping else ""
                }
            )

            # Extract state variables of interest (roles, registries, controllers)
            for var in contract.state_variables:
                var_name = var.name
                if any(k in var_name.lower() for k in ["agent", "owner", "compliance", "registry", "frozen"]):
                    var_id = f"STATE:{contract.name}.{var_name}"
                    self._add_node(
                        node_id=var_id,
                        label=f"{contract.name}.{var_name}",
                        node_type=NodeType.STATE_VAR,
                        contract=contract.name,
                        properties={"type": str(var.type)}
                    )
                    self._add_edge(contract_id, var_id, EdgeType.POINTS_TO, label="HAS_STATE")

            # Extract Entrypoint Functions
            entrypoints = [f for f in contract.functions_entry_points if f.is_implemented]
            for func in entrypoints:
                func_id = f"FUNC:{contract.name}.{func.canonical_name}"
                mutability = "view" if func.view else ("pure" if func.pure else "state-modifying")

                self._add_node(
                    node_id=func_id,
                    label=f"{contract.name}.{func.name}",
                    node_type=NodeType.FUNCTION,
                    contract=contract.name,
                    properties={
                        "visibility": func.visibility,
                        "mutability": mutability,
                        "canonical_signature": func.canonical_name,
                        "modifiers": [m.name for m in func.modifiers],
                        "parameters": [[p.name, str(p.type)] for p in func.parameters],
                        "guard_inherited_from_calls": self._guard_inherited_from_calls(func),
                        "origin_checked": any("tx.origin" in str(n) for n in func.nodes)
                        or any("tx.origin" in str(n) for m in func.modifiers for n in m.nodes)
                    }
                )

                # Connect Contract -> Function
                self._add_edge(contract_id, func_id, EdgeType.POINTS_TO, label="EXPOSES")

                # Resolve Role Permissions (CAN_CALL)
                guarded_roles = self._determine_guarded_roles(func)
                for role in guarded_roles:
                    role_id = f"ROLE:{role}"
                    if not self.graph.has_node(role_id):
                        self._add_node(role_id, role, NodeType.ROLE)
                    self._add_edge(role_id, func_id, EdgeType.CAN_CALL, label="CAN_CALL")

                # Check if this function mutates roles
                if func.name in ROLE_MUTATOR_MAP:
                    target_role, action = ROLE_MUTATOR_MAP[func.name]
                    target_role_id = f"ROLE:{target_role}"
                    self._add_edge(
                        func_id,
                        target_role_id,
                        EdgeType.MODIFIES_ROLE,
                        label=action,
                        properties={"action": action}
                    )

                # Track state writes
                for written_var in func.state_variables_written:
                    var_id = f"STATE:{written_var.contract.name}.{written_var.name}"
                    if self.graph.has_node(var_id):
                        self._add_edge(func_id, var_id, EdgeType.WRITES_STATE, label="WRITES")

                pending_calls.append((contract, func, func_id))

        # Internal calls are linked in a second pass, once every entry point has
        # a node (a caller can be declared before its callee). The callee is
        # looked up in the caller's contract first, so an inherited function
        # resolves to the node of the contract that exposes it.
        for contract, func, func_id in pending_calls:
            for call in func.internal_calls:
                target_func = getattr(call, "function", None)
                if not target_func or not hasattr(target_func, "canonical_name"):
                    continue
                candidates = [f"FUNC:{contract.name}.{target_func.canonical_name}"]
                if getattr(target_func, "contract", None):
                    candidates.append(f"FUNC:{target_func.contract.name}.{target_func.canonical_name}")
                for target_func_id in candidates:
                    if self.graph.has_node(target_func_id) and target_func_id != func_id:
                        self._add_edge(func_id, target_func_id, EdgeType.CALLS, label="CALLS")
                        break

        return self.graph

    def _guard_inherited_from_calls(self, func: Function) -> bool:
        """True for an unguarded wrapper whose only effects go through role-guarded
        functions, e.g. batchForcedTransfer looping over forcedTransfer (onlyAgent).
        Strict: the wrapper must write no state itself, make no external calls, and
        every internal callee that can change state must be guarded by a role."""
        try:
            if func.view or func.pure or func.state_variables_written:
                return False
            if func.high_level_calls or func.low_level_calls:
                return False
            guarded_callee = False
            for call in func.internal_calls:
                callee = getattr(call, "function", None)
                if not isinstance(callee, Function):
                    continue
                roles = self._determine_guarded_roles(callee)
                is_guarded = bool(roles) and "Public" not in roles
                changes_state = bool(callee.all_state_variables_written()) or bool(callee.all_high_level_calls())
                if is_guarded:
                    guarded_callee = True
                elif changes_state:
                    return False
            return guarded_callee
        except Exception:  # keep extraction robust on unusual IR
            return False

    def _determine_guarded_roles(self, func: Function) -> List[str]:
        """Infers the effective roles permitted to execute this function."""
        roles: List[str] = []

        # 1. Check attached modifiers
        for mod in func.modifiers:
            if mod.name in MODIFIER_ROLE_MAP:
                roles.append(MODIFIER_ROLE_MAP[mod.name])

        # 2. Inline or custom guards: look at the conditions in the function body
        #    and in any modifier not covered by MODIFIER_ROLE_MAP. Only checks on
        #    the caller count (isAgent(msg.sender), msg.sender == owner()), so a
        #    view call like isAgent(_someone) no longer marks a function Agent-only.
        guard_nodes = list(func.nodes) + [n for m in func.modifiers if m.name not in MODIFIER_ROLE_MAP for n in m.nodes]
        for node in guard_nodes:
            text = str(node).replace(" ", "")
            if "require(" not in text and not text.startswith("IF"):
                continue
            if ("isAgent(msg.sender)" in text or "isAgent(_msgSender())" in text) and "Agent" not in roles:
                roles.append("Agent")
            if any(k in text for k in ("msg.sender==owner()", "owner()==msg.sender",
                                       "_msgSender()==owner()", "owner()==_msgSender()")) and "Owner" not in roles:
                roles.append("Owner")

        # A tx.origin check can be satisfied by a privileged EOA while an
        # untrusted intermediary is msg.sender. Represent that reachable
        # caller context explicitly so path analysis can flag the phishing path.
        origin_checked = any("tx.origin" in str(node) for node in func.nodes)
        if not origin_checked:
            origin_checked = any("tx.origin" in str(node) for mod in func.modifiers for node in mod.nodes)
        if origin_checked and roles:
            roles.append("Public")

        # 3. If no role restrictions were found and it's public/external, it's callable by Public
        if not roles and func.visibility in ["public", "external"]:
            roles.append("Public")

        return list(set(roles))

    def _add_node(self, node_id: str, label: str, node_type: NodeType, contract: Optional[str] = None, properties: Optional[Dict] = None):
        if not self.graph.has_node(node_id):
            self.graph.add_node(
                node_id,
                label=label,
                node_type=node_type.value,
                contract=contract,
                **(properties or {})
            )

    def _add_edge(self, source: str, target: str, edge_type: EdgeType, label: Optional[str] = None, properties: Optional[Dict] = None):
        self.graph.add_edge(
            source,
            target,
            edge_type=edge_type.value,
            label=label or edge_type.value,
            **(properties or {})
        )

    def export_data(self) -> PrivilegeGraphData:
        """Serializes the graph into Pydantic models."""
        nodes = []
        for n, d in self.graph.nodes(data=True):
            node_type = NodeType(d.get("node_type", NodeType.FUNCTION.value))
            nodes.append(GraphNode(
                id=n,
                label=d.get("label", n),
                type=node_type,
                contract=d.get("contract"),
                properties={k: v for k, v in d.items() if k not in ["label", "node_type", "contract"]}
            ))

        edges = []
        for u, v, d in self.graph.edges(data=True):
            edge_type = EdgeType(d.get("edge_type", EdgeType.CAN_CALL.value))
            edges.append(GraphEdge(
                source=u,
                target=v,
                type=edge_type,
                label=d.get("label"),
                properties={k: v for k, v in d.items() if k not in ["edge_type", "label"]}
            ))

        return PrivilegeGraphData(
            nodes=nodes,
            edges=edges,
            metadata={
                "target_path": str(self.target_path),
                "total_nodes": len(nodes),
                "total_edges": len(edges)
            }
        )

    def save_json(self, output_path: str):
        """Saves the extracted graph as a JSON file."""
        data = self.export_data()
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(data.model_dump_json(indent=2))
        logger.info(f"Privilege graph exported to {output_path}")
