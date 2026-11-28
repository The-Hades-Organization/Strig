//! Runs the example that AGENTS.md shows, so the guide cannot drift from the API.

#[path = "../examples/agents_minimal.rs"]
mod agents_minimal;

#[test]
fn the_minimal_example_of_the_agents_guide_runs() {
    agents_minimal::main().expect("the example runs");
}
