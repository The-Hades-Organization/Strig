"""Runs the example that AGENTS.md shows, so the guide cannot drift from the API."""

import runpy
from pathlib import Path

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "agents_minimal.py"


def test_the_minimal_example_of_the_agents_guide_runs():
    runpy.run_path(str(EXAMPLE), run_name="__main__")
