from enum import Enum
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field

class NodeType(str, Enum):
    ROLE = "ROLE"
    CONTRACT = "CONTRACT"
    FUNCTION = "FUNCTION"
    STATE_VAR = "STATE_VAR"
    ACTOR = "ACTOR"

class EdgeType(str, Enum):
    CAN_CALL = "CAN_CALL"
    CALLS = "CALLS"
    WRITES_STATE = "WRITES_STATE"
    MODIFIES_ROLE = "MODIFIES_ROLE"
    POINTS_TO = "POINTS_TO"
    HAS_ROLE = "HAS_ROLE"

class GraphNode(BaseModel):
    id: str
    label: str
    type: NodeType
    contract: Optional[str] = None
    properties: Dict[str, Any] = Field(default_factory=dict)

class GraphEdge(BaseModel):
    source: str
    target: str
    type: EdgeType
    label: Optional[str] = None
    properties: Dict[str, Any] = Field(default_factory=dict)

class PrivilegeGraphData(BaseModel):
    nodes: List[GraphNode]
    edges: List[GraphEdge]
    metadata: Dict[str, Any] = Field(default_factory=dict)

class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"

class AuthorizationFinding(BaseModel):
    finding_id: str
    contract: str
    function_name: str
    actual_roles: List[str]
    expected_roles: List[str]
    discrepancy_type: str
    severity: Severity
    rule_violated: str
    description: str
    remediation: str
    confidence: float

class ReasoningReport(BaseModel):
    target_suite: str
    total_functions_analyzed: int
    findings_count: int
    findings: List[AuthorizationFinding]
    summary: Dict[str, Any] = Field(default_factory=dict)

class PathStep(BaseModel):
    step_number: int
    caller_role: str
    target_contract: str
    function_name: str
    transition_type: str
    description: str

class UnauthorizedControlPath(BaseModel):
    path_id: str
    source_role: str
    target_contract: str
    target_function: str
    path_length: int
    steps: List[PathStep]
    severity: Severity
    description: str
    remediation: str

class PathDetectionReport(BaseModel):
    target_suite: str
    total_sensitive_targets: int
    unauthorized_paths_count: int
    paths: List[UnauthorizedControlPath]
    summary: Dict[str, Any] = Field(default_factory=dict)

class ExploitProofResult(BaseModel):
    variant_id: str
    name: str
    vulnerability_class: str
    affected_function: str
    exploit_test_passed: bool
    clean_blocked_passed: bool
    status: str
    gas_used: int
    proof_description: str

class Phase5ValidationReport(BaseModel):
    total_variants_evaluated: int
    executable_proofs_confirmed: int
    proof_success_rate: float
    clearance_threshold: float = 70.0
    status: str
    results: List[ExploitProofResult]
    summary: Dict[str, Any] = Field(default_factory=dict)
