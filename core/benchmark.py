"""Shared helpers for loading the benchmark (variants, controls) and matching
findings to the seeded vulnerability, so every phase and every baseline is
scored the same way."""
import json
from pathlib import Path
from typing import Dict, List, Set

PROJECT_ROOT = Path(__file__).resolve().parent.parent
VARIANTS_ROOT = PROJECT_ROOT / "benchmarks" / "seeded_variants"
CONTROLS_ROOT = PROJECT_ROOT / "benchmarks" / "controls"

# Functions whose authorization comes from the onlyAgent modifier in the
# reference Token. A seeded bug in the modifier itself (V1_2) affects all of them.
AGENT_GUARDED = {"forcedTransfer", "mint", "burn", "setAddressFrozen",
                 "freezePartialTokens", "unfreezePartialTokens", "recoveryAddress", "pause", "unpause"}


def load_variants() -> List[Dict]:
    with open(PROJECT_ROOT / "benchmarks" / "variants_manifest.json", encoding="utf-8") as f:
        return json.load(f)["variants"]


def load_controls() -> List[Dict]:
    path = CONTROLS_ROOT / "controls_manifest.json"
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as f:
        return json.load(f)["controls"]


def variant_entry(v: Dict) -> Path:
    d = VARIANTS_ROOT / v["dir"]
    return d / v["entry_file"] if v.get("entry_file") else sorted(d.glob("*.sol"))[0]


def control_entry(c: Dict) -> Path:
    return CONTROLS_ROOT / c["dir"] / c["entry_file"]


def affected_functions(v: Dict) -> Set[str]:
    """Bare function names that count as 'the seeded bug' for a variant."""
    raw = v.get("affected_function", "")
    if "modifier" in raw and "onlyAgent" in raw:
        return set(AGENT_GUARDED) | {"onlyAgent"}
    return {raw.split("(")[0].strip()}
