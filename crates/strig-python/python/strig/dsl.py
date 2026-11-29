"""The policy language: compile, print, convert and format policy text, and load a project.

Every function raises `DslError` (a `StrigError`) with `code` and positioned `diagnostics`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from . import _native
from .errors import DslError

__all__ = [
    "compile",
    "print",
    "convert",
    "format",
    "is_formatted",
    "load_project",
    "load_project_dir",
    "run_tests",
]


def _open(envelope: Dict[str, Any]) -> Any:
    if envelope["ok"]:
        return envelope["value"]
    raise DslError(envelope["code"], envelope["message"], envelope["diagnostics"])


def _options(file: Optional[str]) -> Optional[Dict[str, Any]]:
    return None if file is None else {"file": file}


def compile(text: str, file: Optional[str] = None) -> Dict[str, Any]:
    """Compile policy text into the canonical policy document, the JSON spec that `Engine` takes.

    The text declares its syntax on the first line (`language blocks`, `rules` or `actors`). `file`
    is the name that the positioned diagnostics carry. Raises `DslError` with `DSL_PARSE` for a
    syntax error and `DSL_VALIDATE` for a policy that does not hold together.

    Example:
        >>> from strig import dsl
        >>> text = "language blocks\n\ntarget_kinds = [org]\n\npermission org.read {\n  targets = [org]\n}\n"
        >>> dsl.compile(text)["catalog"]["permissions"]
        [{'key': 'org.read', 'targets': ['org']}]
    """
    result: Dict[str, Any] = _open(_native.dsl_compile(text, _options(file)))
    return result


def print(policy: Dict[str, Any], language: str) -> str:  # noqa: A001
    """Write a policy document as text in `language` (`blocks`, `rules` or `actors`).

    Raises `DslError` (`DSL_UNREPRESENTABLE`) when the policy has something that syntax cannot say,
    and `INVALID_ARGUMENT` for an unknown language.
    """
    result: str = _open(_native.dsl_print(policy, language))
    return result


def convert(text: str, language: str) -> str:
    """Read `text` in whatever syntax it declares and write it in `language`.

    Raises `DslError` with the code of `compile` when `text` does not compile, and
    `INVALID_ARGUMENT` for an unknown language.
    """
    result: str = _open(_native.dsl_convert(text, language))
    return result


def format(text: str, file: Optional[str] = None) -> str:  # noqa: A001
    """Rewrite `text` in the canonical layout of the syntax it declares, comments kept.

    Formatting the result again changes nothing. Raises `DslError` (`DSL_PARSE` or `DSL_VALIDATE`)
    when `text` does not compile.
    """
    result: str = _open(_native.dsl_format(text, _options(file)))
    return result


def is_formatted(text: str, file: Optional[str] = None) -> bool:
    """Whether `text` is already in the canonical layout. Raises what `format` raises."""
    result: bool = _open(_native.dsl_is_formatted(text, _options(file)))
    return result


def load_project(sources: List[Dict[str, str]]) -> Dict[str, Any]:
    """Merge sources, each in its own syntax, into one policy.

    `sources` is a list of `{"path": ..., "text": ...}`. Raises `DslError` with `DSL_CONFLICT` (the
    diagnostics hold both positions) when two sources declare the same thing, `DSL_DUPLICATE_SOURCE`
    for a repeated `path` and `DSL_LIMIT` past the size and count limits.
    """
    result: Dict[str, Any] = _open(_native.dsl_load_project(sources))
    return result


def load_project_dir(directory: str) -> Dict[str, Any]:
    """Read every `.strig` file of a directory as one project.

    Raises `DslError` with `DSL_IO` when the directory or a file cannot be read, or when a `.strig`
    is a link (it is refused, never skipped). The directory is followed through links, so it must
    come from a trusted source, never from external input. The message carries the path: do not pass
    it on to a remote client.
    """
    result: Dict[str, Any] = _open(_native.dsl_load_project_dir(str(directory)))
    return result


def run_tests(policy: Dict[str, Any], tests: List[Any]) -> Dict[str, Any]:
    """Run test files (`TestFile` dicts or their JSON text) against a policy, without IO.

    Returns the report: `{"results": [...], ...}`, one entry per case with its `outcome`. A case that
    fails is in the report, never raised; a `fixture` given as a path makes its cases error. A file
    that is not a test file raises `INVALID_INPUT`, and an invalid policy `DSL_VALIDATE`.
    """
    result: Dict[str, Any] = _open(_native.dsl_run_tests(policy, tests))
    return result
