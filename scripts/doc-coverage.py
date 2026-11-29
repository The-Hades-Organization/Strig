#!/usr/bin/env python3
"""Documentation coverage of the public API of the Python, Go and JVM bindings.

    python3 scripts/doc-coverage.py python|go|java [--min 90] [--list]

Counts every public name that carries documentation and exits 1 when the covered share is below
`--min` (default 90). The TypeScript binding has its own counter in
`crates/strig-node/js/scripts/doc-coverage.mjs`, because it needs the TypeScript compiler.

What counts as public, per language:

* python: module, class, function and method names without a leading underscore in
  `crates/strig-python/python/strig/*.py` and the `.pyi` stubs (`__init__` is covered by the class
  docstring). Documented means a docstring.
* go: exported package-level functions, types, variables and constants, methods of exported types and
  exported struct fields in `bindings/go/*.go` except tests. Documented means a doc comment; for
  functions, methods and types it has to start with the name (the form `go doc` and revive expect).
* java: public and protected types and members in `bindings/jvm/src/main`, record components included.
  Documented means a Javadoc comment (a record component, an `@param` in the record's comment).
"""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------- python
def python_items() -> list[tuple[str, str, bool]]:
    base = ROOT / "crates/strig-python/python/strig"
    items: list[tuple[str, str, bool]] = []

    def visit(path: Path, body: list[ast.stmt], owner: str) -> None:
        seen: set[str] = set()
        for node in body:
            if isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                label = f"{owner}{node.name}"
                items.append((f"{path.name}:{node.lineno}", label, ast.get_docstring(node) is not None))
                visit(path, node.body, f"{label}.")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
                label = f"{owner}{node.name}"
                # Overloads and property setters share one docstring.
                if label in seen:
                    continue
                seen.add(label)
                documented = ast.get_docstring(node) is not None
                items.append((f"{path.name}:{node.lineno}", label, documented))

    for path in sorted(base.glob("*.py*")):
        if path.suffix not in {".py", ".pyi"} or path.name.startswith("_") and path.suffix == ".py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        items.append((f"{path.name}:1", f"{path.name} (module)", ast.get_docstring(tree) is not None))
        visit(path, tree.body, "")
    return items


# ---------------------------------------------------------------- go
def go_items() -> list[tuple[str, str, bool]]:
    items: list[tuple[str, str, bool]] = []
    exported_types: set[str] = set()
    files = sorted(p for p in (ROOT / "bindings/go").glob("*.go") if not p.name.endswith("_test.go"))
    texts = {p: p.read_text(encoding="utf-8").splitlines() for p in files}
    for lines in texts.values():
        for line in lines:
            m = re.match(r"type\s+([A-Z]\w*)", line)
            if m:
                exported_types.add(m.group(1))
        # Types declared inside a `type ( ... )` group.
        in_group = False
        for line in lines:
            if line.startswith("type ("):
                in_group = True
            elif in_group and line.startswith(")"):
                in_group = False
            elif in_group:
                m = re.match(r"\t([A-Z]\w*)\s", line)
                if m:
                    exported_types.add(m.group(1))

    def comment_before(lines: list[str], i: int) -> list[str]:
        out: list[str] = []
        j = i - 1
        while j >= 0 and lines[j].lstrip().startswith("//"):
            out.insert(0, lines[j].lstrip()[2:].strip())
            j -= 1
        return out

    def starts_with(comment: list[str], name: str) -> bool:
        if not comment:
            return False
        first = re.sub(r"^(A|An|The)\s+", "", comment[0])
        return comment[0].startswith(name) or first.startswith(name)

    for path, lines in texts.items():
        group: str | None = None  # the keyword of the open ( ... ) group
        group_doc: list[str] = []
        struct: str | None = None
        struct_exported = False
        for i, line in enumerate(lines):
            where = f"{path.name}:{i + 1}"
            if struct is not None:
                if line.startswith("}"):
                    struct = None
                    continue
                m = re.match(r"\t([A-Z]\w*)(\s|,)", line)
                if m and struct_exported:
                    c = comment_before(lines, i)
                    trailing = "//" in line
                    items.append((where, f"{struct}.{m.group(1)}", bool(c) or trailing))
                continue
            if group is not None:
                if line.startswith(")"):
                    group = None
                    continue
                m = re.match(r"\t([A-Z]\w*)\b", line)
                if m:
                    c = comment_before(lines, i)
                    items.append((where, m.group(1), bool(c) or bool(group_doc) or "//" in line))
                continue
            m = re.match(r"(var|const|type)\s+\($", line)
            if m:
                group, group_doc = m.group(1), comment_before(lines, i)
                continue
            m = re.match(r"func\s+(?:\((?:\w+\s+)?\*?([A-Za-z]\w*)\)\s*)?([A-Z]\w*)\s*[\[(]", line)
            if m:
                recv, name = m.group(1), m.group(2)
                if recv is not None and recv not in exported_types:
                    continue
                c = comment_before(lines, i)
                label = f"{recv}.{name}" if recv else name
                items.append((where, label, starts_with(c, name)))
                continue
            m = re.match(r"type\s+([A-Z]\w*)\b", line)
            if m:
                name = m.group(1)
                items.append((where, name, starts_with(comment_before(lines, i), name)))
                if re.search(r"\bstruct\s*\{\s*$", line):
                    struct, struct_exported = name, True
                continue
            m = re.match(r"type\s+([a-z]\w*)\b.*\bstruct\s*\{\s*$", line)
            if m:
                struct, struct_exported = m.group(1), False
                continue
            m = re.match(r"(?:var|const)\s+([A-Z]\w*)\b", line)
            if m:
                items.append((where, m.group(1), bool(comment_before(lines, i))))
    return items


# ---------------------------------------------------------------- java
def java_items() -> list[tuple[str, str, bool]]:
    items: list[tuple[str, str, bool]] = []
    base = ROOT / "bindings/jvm/src/main"
    decl = re.compile(
        r"^\s*(public|protected)\s+(?:(?:static|final|abstract|synchronized|default|sealed)\s+)*"
        r"(?:(class|interface|enum|record)\s+(\w+)|(?:<[^>]+>\s+)?[\w.<>\[\], ?]+?\s+(\w+)\s*\(|(\w+)\s*\(|[\w.<>\[\], ?]+\s+(\w+)\s*[=;])"
    )
    for path in sorted(base.rglob("*.java")):
        lines = path.read_text(encoding="utf-8").splitlines()
        # public members of a type that is not itself public are not part of the API
        top_public = any(re.match(r"\s*public\s+(?:final\s+|abstract\s+|sealed\s+)*(class|interface|enum|record)\b", l) for l in lines)
        if not top_public:
            continue
        for i, line in enumerate(lines):
            m = decl.match(line)
            if not m:
                continue
            kind, tname = m.group(2), m.group(3)
            name = tname or m.group(4) or m.group(5) or m.group(6)
            j = i - 1
            while j >= 0 and lines[j].strip().startswith("@"):
                j -= 1
            documented = j >= 0 and lines[j].strip().endswith("*/")
            items.append((f"{path.name}:{i + 1}", f"{path.stem}.{name}" if not kind else name, documented))
            if kind == "record":
                doc_text = ""
                if documented:
                    k = j
                    while k >= 0 and "/**" not in lines[k]:
                        k -= 1
                    doc_text = "\n".join(lines[k : j + 1])
                depth, comps, k = 0, "", i
                while k < len(lines):
                    comps += lines[k] + "\n"
                    if ")" in lines[k] and "(" in comps:
                        break
                    k += 1
                inner = comps[comps.index("(") + 1 : comps.rindex(")")]
                for comp in re.findall(r"[\w<>\[\],. ?]+\s+(\w+)\s*(?:,|$)", inner.replace("\n", " ")):
                    items.append((f"{path.name}:{i + 1}", f"{name}#{comp}", f"@param {comp}" in doc_text))
    return items


def main() -> int:
    args = sys.argv[1:]
    if not args or args[0] not in {"python", "go", "java"}:
        print(__doc__)
        return 2
    lang = args[0]
    minimum = float(args[args.index("--min") + 1]) if "--min" in args else 90.0
    items = {"python": python_items, "go": go_items, "java": java_items}[lang]()
    done = sum(1 for _, _, ok in items if ok)
    total = len(items)
    pct = 100.0 if total == 0 else 100.0 * done / total
    if "--list" in args:
        for where, label, ok in items:
            if not ok:
                print(f"{where}  {label}")
    print(f"{lang} doc coverage: {done}/{total} = {pct:.1f}% (minimum {minimum:g}%)")
    return 0 if pct + 1e-9 >= minimum else 1


if __name__ == "__main__":
    sys.exit(main())
