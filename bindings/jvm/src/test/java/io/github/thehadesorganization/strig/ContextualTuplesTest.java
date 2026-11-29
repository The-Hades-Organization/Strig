package io.github.thehadesorganization.strig;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Contextual tuples hold for one call: the request carries them for check, an option for whoCan. */
class ContextualTuplesTest {
  static final Map<String, Object> SPEC =
      Map.of("catalog", EngineTest.SPEC.get("catalog"), "relations", List.of());

  static final Map<String, Object> VIEWER =
      Map.of(
          "id", "g",
          "subject", Map.of("kind", "relation", "relation", "viewer"),
          "permission", "project.view",
          "target", Map.of("kind", "project", "id", "p1"),
          "effect", "allow");

  static final List<Object> TUPLES =
      List.of(
          Map.of(
              "object", Map.of("kind", "project", "id", "p1"),
              "relation", "viewer",
              "subject", Map.of("object", Map.of("kind", "user", "id", "ana"))));

  @Test
  void aContextualTupleHoldsForOneCallOnly() {
    try (Engine engine = new Engine(SPEC);
        Context ctx = engine.newContext(Map.of("grants", List.of(VIEWER)))) {
      assertFalse(engine.check(ctx, EngineTest.request("project.view", "p1")));
      Map<String, Object> with = new HashMap<>(EngineTest.request("project.view", "p1"));
      with.put("contextualTuples", TUPLES);
      assertTrue(engine.check(ctx, with));
      assertFalse(engine.check(ctx, EngineTest.request("project.view", "p1")));
      assertFalse(engine.whoCan(ctx, "project.view", Map.of("contextualTuples", TUPLES)).isEmpty());
      assertTrue(engine.whoCan(ctx, "project.view").isEmpty());
    }
  }
}
