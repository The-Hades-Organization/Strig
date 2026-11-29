package io.github.thehadesorganization.strig;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The minimal example of AGENTS.md: one catalog, one role grant, two questions. */
class AgentsGuideTest {
  @Test
  void theMinimalExampleOfTheAgentsGuideRuns() {
    Map<String, Object> spec =
        Map.of(
            "catalog",
            Map.of(
                "targetKinds", List.of("project"),
                "broadTargets", List.of("org"),
                "permissions",
                    List.of(
                        Map.of("key", "project.view", "targets", List.of("project")),
                        Map.of("key", "project.edit", "targets", List.of("project")))));
    // Members may view any project.
    Map<String, Object> grant =
        Map.of(
            "id", "g1",
            "subject", Map.of("kind", "role", "id", "member"),
            "permission", "project.view",
            "target", Map.of("kind", "project"),
            "effect", "allow");
    Map<String, Object> ana =
        Map.of("kind", "user", "id", "ana", "roles", List.of(Map.of("role", "member")));
    Map<String, Object> project =
        Map.of("path", List.of(Map.of("kind", "project", "id", "p1"), Map.of("kind", "org", "id", "acme")));

    try (Engine engine = new Engine(spec);
        Context ctx = engine.newContext(Map.of("grants", List.of(grant)))) {
      // check: may she? An exception is never an allow.
      assertTrue(engine.check(ctx, Map.of("subject", ana, "permission", "project.view", "resource", project)));
      // nothing grants it: deny is the default
      assertFalse(engine.check(ctx, Map.of("subject", ana, "permission", "project.edit", "resource", project)));
      // whoCan: everyone an allow grant of the permission names.
      Map<String, Object> party = engine.whoCan(ctx, "project.view").get(0);
      assertEquals("role", party.get("type"));
      assertEquals("member", party.get("id"));
    }
  }
}
