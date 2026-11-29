package io.github.thehadesorganization.strig;

import com.fasterxml.jackson.core.type.TypeReference;
import java.util.HashMap;
import java.util.Map;

/** The policy language: compile and format text without an engine. */
public final class Strig {
  private static Engine shared;

  private Strig() {}

  private static synchronized Engine dsl() {
    if (shared == null) {
      shared = new Engine(Map.of("catalog", Map.of("targetKinds", java.util.List.of(), "broadTargets", java.util.List.of(), "permissions", java.util.List.of())));
    }
    return shared;
  }

  /**
   * Compiles policy-language text to the policy JSON, the same document {@link Engine} takes as its
   * spec.
   *
   * <p>A syntax error is {@code DSL_PARSE} and an invalid policy {@code DSL_VALIDATE}; both carry
   * {@link StrigException#diagnostics()}.
   *
   * <pre>{@code
   * Map<String, Object> policy = Strig.compile("""
   *     language blocks
   *
   *     target_kinds = [org]
   *
   *     permission org.read {
   *       targets = [org]
   *     }
   *     """);
   * try (Engine engine = new Engine(policy)) {
   *   // ...
   * }
   * }</pre>
   *
   * @param text the policy-language source
   * @return the policy JSON
   * @throws StrigException with {@code DSL_PARSE} or {@code DSL_VALIDATE}
   */
  public static Map<String, Object> compile(String text) {
    return compile(text, null);
  }

  /**
   * Compiles policy-language text, naming the file it came from in the diagnostics.
   *
   * @param text the policy-language source
   * @param file the file name for diagnostics, or {@code null}
   * @return the policy JSON
   * @throws StrigException with {@code DSL_PARSE} or {@code DSL_VALIDATE}
   */
  public static Map<String, Object> compile(String text, String file) {
    Map<String, Object> a = new HashMap<>();
    a.put("text", text);
    if (file != null) {
      a.put("options", Map.of("file", file));
    }
    return Wasm.JSON.convertValue(dsl().call("dsl.compile", a), new TypeReference<Map<String, Object>>() {});
  }

  /**
   * Formats policy-language text in the canonical layout.
   *
   * @param text the policy-language source
   * @return the formatted text
   * @throws StrigException with {@code DSL_PARSE} when the text does not parse
   */
  public static String format(String text) {
    Map<String, Object> a = new HashMap<>();
    a.put("text", text);
    return dsl().call("dsl.format", a).asText();
  }
}
