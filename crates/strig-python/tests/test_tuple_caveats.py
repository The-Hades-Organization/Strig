import strig
from conftest import P1, SPEC, ask, user

NOW = 1_700_000_000_000

VIEWER = {
    "id": "g",
    "subject": {"kind": "relation", "relation": "viewer"},
    "permission": "project.view",
    "target": {"kind": "project", "id": "p1"},
    "effect": "allow",
}


def tuple_of(**extra):
    return {
        "object": {"kind": "project", "id": "p1"},
        "relation": "viewer",
        "subject": {"object": {"kind": "user", "id": "ana"}},
        **extra,
    }


def engine():
    return strig.Engine({**SPEC, "relations": []})


def test_an_expiry_ends_the_tuple_and_a_missing_instant_never_grants():
    tuples = [tuple_of(expiresAt=NOW + 1000)]
    ana = ask(user("ana"), "project.view", P1)
    assert engine().check(strig.Context([VIEWER], tuples=tuples, now=NOW), ana) is True
    assert engine().check(strig.Context([VIEWER], tuples=tuples), ana) is False
    assert engine().check(strig.Context([VIEWER], tuples=tuples, now=NOW + 1000), ana) is False


def test_a_condition_reads_the_stored_parameters_and_the_request():
    condition = {"op": "ge", "left": {"attr": "subject.clearance"}, "right": {"attr": "tuple.min"}}
    ctx = strig.Context([VIEWER], tuples=[tuple_of(condition=condition, params={"min": 3})])
    high = ask(user("ana", attrs={"clearance": 3}), "project.view", P1)
    low = ask(user("ana", attrs={"clearance": 2}), "project.view", P1)
    assert engine().check(ctx, high) is True
    assert engine().check(ctx, low) is False
    # no clearance at all: the condition cannot be told, the tuple does not grant
    assert engine().check(ctx, ask(user("ana"), "project.view", P1)) is False


def test_writing_a_tuple_again_replaces_its_expiry():
    ctx = strig.Context([VIEWER], tuples=[tuple_of(expiresAt=NOW + 1000)], now=NOW + 2000)
    ana = ask(user("ana"), "project.view", P1)
    assert engine().check(ctx, ana) is False
    assert ctx.add_tuple(tuple_of(expiresAt=NOW + 5000)) is False
    assert engine().check(ctx, ana) is True
