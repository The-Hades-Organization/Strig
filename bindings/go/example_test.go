package strig_test

import (
	"fmt"

	strig "github.com/The-Hades-Organization/Strig/bindings/go"
)

// The minimal example of AGENTS.md: one catalog, one role grant, two questions.
func Example() {
	spec := map[string]any{
		"catalog": map[string]any{
			"targetKinds":  []string{"project"},
			"broadTargets": []string{"org"},
			"permissions": []map[string]any{
				{"key": "project.view", "targets": []string{"project"}},
				{"key": "project.edit", "targets": []string{"project"}},
			},
		},
	}
	engine, err := strig.NewEngine(spec)
	if err != nil {
		panic(err)
	}
	defer engine.Close()

	// Members may view any project.
	grants := []any{map[string]any{
		"id": "g1", "subject": map[string]any{"kind": "role", "id": "member"},
		"permission": "project.view", "target": map[string]any{"kind": "project"}, "effect": "allow",
	}}
	ctx, err := engine.NewContext(map[string]any{"grants": grants})
	if err != nil {
		panic(err)
	}

	ask := func(permission string) map[string]any {
		return map[string]any{
			"subject":    map[string]any{"kind": "user", "id": "ana", "roles": []map[string]any{{"role": "member"}}},
			"permission": permission,
			"resource": map[string]any{"path": []map[string]any{
				{"kind": "project", "id": "p1"}, {"kind": "org", "id": "acme"},
			}},
		}
	}

	// Check: may she? An error is never an allow.
	view, _ := engine.Check(ctx, ask("project.view"))
	edit, _ := engine.Check(ctx, ask("project.edit")) // nothing grants it: deny is the default

	// WhoCan: everyone an allow grant of the permission names.
	parties, _ := engine.WhoCan(ctx, "project.view")

	fmt.Println(view, edit, parties[0]["type"], parties[0]["id"])
	// Output: true false role member
}

// NewEngine builds an engine from a catalog and releases it with Close.
func ExampleNewEngine() {
	engine, err := strig.NewEngine(map[string]any{
		"catalog": map[string]any{
			"targetKinds":  []string{"project"},
			"broadTargets": []string{},
			"permissions":  []map[string]any{{"key": "project.view", "targets": []string{"project"}}},
		},
	})
	if err != nil {
		panic(err)
	}
	defer engine.Close()

	catalog, _ := engine.Catalog()
	fmt.Println(len(catalog) > 0)
	// Output: true
}

// Check answers true only when a grant allows the request; with no grant the answer is false.
func ExampleEngine_Check() {
	engine, err := strig.NewEngine(map[string]any{
		"catalog": map[string]any{
			"targetKinds":  []string{"project"},
			"broadTargets": []string{},
			"permissions":  []map[string]any{{"key": "project.view", "targets": []string{"project"}}},
		},
	})
	if err != nil {
		panic(err)
	}
	defer engine.Close()

	ctx, err := engine.NewContext(map[string]any{"grants": []any{}})
	if err != nil {
		panic(err)
	}
	request := map[string]any{
		"subject":    map[string]any{"kind": "user", "id": "ana"},
		"permission": "project.view",
		"resource":   map[string]any{"path": []map[string]any{{"kind": "project", "id": "p1"}}},
	}
	allowed, err := engine.Check(ctx, request)
	fmt.Println(allowed, err)
	// Output: false <nil>
}

// Compile reports a syntax error as DSL_PARSE.
func ExampleCompile() {
	_, err := strig.Compile("language blocks\n\npermission {")
	fmt.Println(strig.CodeOf(err))
	// Output: DSL_PARSE
}

// CodeOf reads the errorCode of an error, whatever wraps it.
func ExampleCodeOf() {
	err := fmt.Errorf("loading: %w", &strig.Error{Code: "INVALID_INPUT", Message: "bad spec"})
	fmt.Println(strig.CodeOf(err), strig.CodeOf(nil) == "")
	// Output: INVALID_INPUT true
}
