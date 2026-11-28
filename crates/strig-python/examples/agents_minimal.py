"""The minimal example of AGENTS.md: one catalog, one role grant, three questions.

    python examples/agents_minimal.py
"""

import strig

spec = {
    "catalog": {
        "targetKinds": ["project"],
        "broadTargets": ["org"],
        "permissions": [
            {"key": "project.view", "targets": ["project"]},
            {"key": "project.edit", "targets": ["project"]},
        ],
    }
}
engine = strig.Engine(spec)

# Members may view any project.
grants = [
    {
        "id": "g1",
        "subject": {"kind": "role", "id": "member"},
        "permission": "project.view",
        "target": {"kind": "project"},
        "effect": "allow",
    }
]
ctx = strig.Context(grants)

ana = {"kind": "user", "id": "ana", "roles": [{"role": "member"}]}
project = strig.scope_from_string("project:p1/org:acme")


def ask(permission):
    return {"subject": ana, "permission": permission, "resource": project}


# check: may she? A failed call raises strig.StrigError; it never answers True.
assert engine.check(ctx, ask("project.view")) is True
assert engine.check(ctx, ask("project.edit")) is False  # nothing grants it: deny is the default

# explain: why did it come out that way?
trace = engine.explain(ctx, ask("project.view"))
assert trace["decision"]["effect"] == "allow"

# why_not: what would turn the denial into an allow? None when it is already allowed.
assert engine.why_not(ctx, ask("project.edit"))["remedies"]
assert engine.why_not(ctx, ask("project.view")) is None

# who_can: everyone an allow grant of the permission names.
assert {"type": "role", "id": "member"} in engine.who_can(ctx, "project.view")

print("view: allow, edit: deny")
