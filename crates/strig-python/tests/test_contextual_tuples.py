import pytest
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


def request(**extra):
    return {**ask(user("ana"), "project.view", P1), **extra}


def test_a_contextual_tuple_holds_for_one_request_only():
    ctx = strig.Context([VIEWER])
    assert engine().check(ctx, request()) is False
    assert engine().check(ctx, request(contextualTuples=[tuple_of()])) is True
    assert engine().check(ctx, request()) is False
    assert engine().explain(ctx, request(contextualTuples=[tuple_of()]))["decision"]["effect"] == "allow"


def test_its_expiry_and_a_missing_instant():
    tuples = [tuple_of(expiresAt=NOW + 1000)]
    ctx = strig.Context([VIEWER], now=NOW)
    assert engine().check(ctx, request(contextualTuples=tuples)) is True
    assert engine().check(strig.Context([VIEWER]), request(contextualTuples=tuples)) is False
    assert engine().check(strig.Context([VIEWER], now=NOW + 1000), request(contextualTuples=tuples)) is False


def test_it_replaces_a_stored_tuple_with_the_same_identity():
    ctx = strig.Context([VIEWER], tuples=[tuple_of()], now=NOW)
    assert engine().check(ctx, request()) is True
    expired = tuple_of(expiresAt=NOW - 1)
    assert engine().check(ctx, request(contextualTuples=[expired])) is False
    assert engine().check(ctx, request()) is True


def test_the_queries_take_options():
    eng, ctx = engine(), strig.Context([VIEWER])
    assert eng.who_can(ctx, "project.view") == []
    assert eng.who_can(ctx, "project.view", options={"contextualTuples": [tuple_of()]}) == [{"type": "user", "id": "ana"}]
    assert eng.who_can(ctx, "project.view") == []


def test_an_unknown_option_is_an_error_not_ignored():
    with pytest.raises(Exception):
        engine().who_can(strig.Context([VIEWER]), "project.view", options={"contextualTuple": []})
