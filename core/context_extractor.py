import os
from typing import Dict, List, Any, Optional
from slither import Slither
from slither.core.declarations import Contract, Function

class ContractContextExtractor:
    def __init__(self, slither_instance: Slither):
        self.slither = slither_instance

    def extract_function_context(self, contract_name: str, function_name: str) -> Optional[Dict[str, Any]]:
        """
        Extracts rich semantic context (NatSpec, modifiers, statements, internal calls,
        and state accesses) for a specific function.
        """
        contract = self._find_contract(contract_name)
        if not contract:
            return None

        # Search for matching function
        # Prefer the implemented function. contract.functions also lists inherited
        # interface declarations (e.g. IToken.recoveryAddress) that have no body,
        # and picking one of those makes every body-level check return False.
        candidates = [f for f in contract.functions if f.name == function_name]
        implemented = [f for f in candidates if f.is_implemented]
        own = [f for f in implemented if f.contract_declarer == contract]
        target_func = (own or implemented or candidates or [None])[0]

        if not target_func:
            return None

        source_code = ""
        try:
            mapping = target_func.source_mapping
            source_code = _function_excerpt(mapping.filename.absolute, mapping.start, mapping.length)
        except (OSError, AttributeError, TypeError):
            # Keep static metadata available when a source mapping is unavailable.
            pass

        # Extract NatSpec documentation
        natspec = {
            "notice": target_func.notice if hasattr(target_func, "notice") else "",
            "dev": target_func.dev if hasattr(target_func, "dev") else "",
        }

        # Check for use of tx.origin anywhere in function or its modifiers
        uses_tx_origin = False
        origin_nodes = []
        for node in target_func.nodes:
            if "tx.origin" in str(node):
                uses_tx_origin = True
                origin_nodes.append(str(node))

        for mod in target_func.modifiers:
            for node in mod.nodes:
                if "tx.origin" in str(node):
                    uses_tx_origin = True
                    origin_nodes.append(f"modifier {mod.name}: {node}")

        # Extract called function names
        internal_calls = []
        for call in target_func.internal_calls:
            called = getattr(call, "function", call)
            fname = getattr(called, "name", None) or getattr(call, "function_name", None) or ""
            if fname:
                internal_calls.append(str(fname))

        # Extract state variables read & written
        vars_read = [v.name for v in target_func.state_variables_read]
        vars_written = [v.name for v in target_func.state_variables_written]

        # Extract modifiers
        modifiers = [m.name for m in target_func.modifiers]

        # Check for storage removal patterns in role revocation
        has_storage_removal = any("remove" in str(n) for n in target_func.nodes)

        # Check for identity registration calls
        calls_register_identity = any("registerIdentity" in c for c in internal_calls) or any("registerIdentity" in str(n) for n in target_func.nodes)
        calls_delete_identity = any("deleteIdentity" in c for c in internal_calls) or any("deleteIdentity" in str(n) for n in target_func.nodes)
        checks_key_purpose = any("keyHasPurpose" in str(n) for n in target_func.nodes)

        return {
            "contract": contract.name,
            "function_name": target_func.name,
            "canonical_signature": target_func.canonical_name,
            "visibility": target_func.visibility,
            "modifiers": modifiers,
            "natspec": natspec,
            "uses_tx_origin": uses_tx_origin,
            "tx_origin_contexts": origin_nodes,
            "internal_calls": list(set(internal_calls)),
            "variables_read": vars_read,
            "variables_written": vars_written,
            "has_storage_removal": has_storage_removal,
            "calls_register_identity": calls_register_identity,
            "calls_delete_identity": calls_delete_identity,
            "checks_key_purpose": checks_key_purpose,
            "source_file": contract.source_mapping.filename.short if contract.source_mapping else "",
            "source_code": source_code
        }

    def _find_contract(self, name: str) -> Optional[Contract]:
        for c in self.slither.contracts:
            if c.name == name:
                return c
        return None


_DECL = (b"function", b"constructor", b"fallback", b"receive", b"modifier")


def _function_excerpt(path: str, start: int, length: int) -> str:
    """Source text of one function from its compiler offsets.

    The offsets are byte offsets into the text the compiler saw. Foundry
    normalises CRLF line endings to LF before compiling, Hardhat does not, so
    for a file with CRLF endings the offsets can refer to either version. Use
    the version in which the excerpt starts with a declaration keyword. (Before
    2 Dec 2026 the file was read as-is, which on CRLF files compiled by Foundry
    gave a shifted excerpt: the end of the previous function.)"""
    with open(path, "rb") as fh:
        raw = fh.read()
    candidates = [raw]
    if b"\r\n" in raw:
        candidates.insert(0, raw.replace(b"\r\n", b"\n"))
    for data in candidates:
        chunk = data[start:start + length]
        if chunk.lstrip().startswith(_DECL):
            return chunk.decode("utf-8", errors="replace").replace("\r\n", "\n")[:12000]
    return candidates[-1][start:start + length].decode("utf-8", errors="replace").replace("\r\n", "\n")[:12000]
