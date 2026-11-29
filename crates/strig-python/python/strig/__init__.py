"""Strig authorization engine: the same engine and JSON spec as the Rust and JavaScript APIs."""

from typing import Any, Dict, List

from . import dsl
from ._native import Context, Engine, Exclusive, audit_estimate, verify_audit_chain
from .errors import DslError, StrigError



def scope_from_string(text: str) -> Dict[str, Any]:
    """Build a resource from `"project:p1/org:o1"`, its steps from the most specific to the broadest.

    A segment without `:` is a step without an id, and empty segments are skipped. The result is the
    `{"path": [...]}` that requests, `capabilities` and the reverse queries take as `resource`.

    Example:
        >>> scope_from_string("project:p1/org:acme")
        {'path': [{'kind': 'project', 'id': 'p1'}, {'kind': 'org', 'id': 'acme'}]}
    """
    path: List[Dict[str, str]] = []
    for segment in filter(None, text.split("/")):
        kind, sep, ident = segment.partition(":")
        path.append({"kind": kind, "id": ident} if sep else {"kind": kind})
    return {"path": path}


__all__ = [
    "Context",
    "DslError",
    "Engine",
    "Exclusive",
    "StrigError",
    "audit_estimate",
    "dsl",
    "scope_from_string",
    "verify_audit_chain",
]
