package strig_test

import (
	"testing"

	strig "github.com/The-Hades-Organization/Strig/bindings/go"
)

// Contextual tuples hold for one call: the request carries them for Check, an option for WhoCan.
func TestContextualTuples(t *testing.T) {
	engine, err := strig.NewEngine(map[string]any{"catalog": spec["catalog"], "relations": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	viewer := map[string]any{
		"id": "g", "subject": map[string]any{"kind": "relation", "relation": "viewer"},
		"permission": "project.view", "target": map[string]any{"kind": "project", "id": "p1"}, "effect": "allow",
	}
	ctx, err := engine.NewContext(map[string]any{"grants": []any{viewer}})
	if err != nil {
		t.Fatal(err)
	}
	tuples := []any{map[string]any{
		"object": map[string]any{"kind": "project", "id": "p1"}, "relation": "viewer",
		"subject": map[string]any{"object": map[string]any{"kind": "user", "id": "ana"}},
	}}

	if ok, err := engine.Check(ctx, request("project.view", "p1")); err != nil || ok {
		t.Fatalf("without the tuple: %v %v", ok, err)
	}
	with := request("project.view", "p1")
	with["contextualTuples"] = tuples
	if ok, err := engine.Check(ctx, with); err != nil || !ok {
		t.Fatalf("with the tuple: %v %v", ok, err)
	}
	// it did not stay behind
	if ok, _ := engine.Check(ctx, request("project.view", "p1")); ok {
		t.Fatal("a contextual tuple must not leak into the next request")
	}
	if parties, err := engine.WhoCan(ctx, "project.view", strig.WithContextualTuples(tuples)); err != nil || len(parties) == 0 {
		t.Fatalf("whoCan with the tuple: %v %v", parties, err)
	}
	if parties, _ := engine.WhoCan(ctx, "project.view"); len(parties) != 0 {
		t.Fatalf("whoCan without it: %v", parties)
	}
}
