package strig_test

import (
	"testing"
	"time"

	strig "github.com/The-Hades-Organization/Strig/bindings/go"
)

// A tuple carries a condition and an expiry; one that is not in force never grants, and writing the
// tuple again replaces them.
func TestTupleConditionAndExpiry(t *testing.T) {
	withRelations := map[string]any{"catalog": spec["catalog"], "relations": []any{}}
	engine, err := strig.NewEngine(withRelations)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	viewer := map[string]any{
		"id": "g", "subject": map[string]any{"kind": "relation", "relation": "viewer"},
		"permission": "project.view", "target": map[string]any{"kind": "project", "id": "p1"}, "effect": "allow",
	}
	now := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)
	tuple := func(expires time.Time) map[string]any {
		return map[string]any{
			"object": map[string]any{"kind": "project", "id": "p1"}, "relation": "viewer",
			"subject":   map[string]any{"object": map[string]any{"kind": "user", "id": "ana"}},
			"expiresAt": expires.UnixMilli(),
		}
	}
	ctx, err := engine.NewContext(map[string]any{"grants": []any{viewer}, "tuples": []any{tuple(now.Add(time.Hour))}})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := engine.Check(ctx, request("project.view", "p1"), strig.WithNow(now)); err != nil || !ok {
		t.Fatalf("before the expiry: %v %v", ok, err)
	}
	if ok, _ := engine.Check(ctx, request("project.view", "p1")); ok {
		t.Fatal("an expiry without an instant must not grant")
	}
	if ok, _ := engine.Check(ctx, request("project.view", "p1"), strig.WithNow(now.Add(2*time.Hour))); ok {
		t.Fatal("after the expiry")
	}
	// the same fact written again replaces the expiry, it is not a second tuple
	if added, err := ctx.AddTuple(tuple(now.Add(3 * time.Hour))); err != nil || added {
		t.Fatalf("a rewrite is not new: %v %v", added, err)
	}
	if ok, err := engine.Check(ctx, request("project.view", "p1"), strig.WithNow(now.Add(2*time.Hour))); err != nil || !ok {
		t.Fatalf("after the rewrite: %v %v", ok, err)
	}
}
