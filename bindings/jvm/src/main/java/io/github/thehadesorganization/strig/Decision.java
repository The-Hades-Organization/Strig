package io.github.thehadesorganization.strig;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.List;

/**
 * The answer of {@link Engine#decide}: an effect, the reason and what matched. {@code policyHash} and
 * {@code policyVersion} say which policy decided; they are {@code null} unless the engine was built
 * with them (see {@link Engine#Engine(Object, String, boolean)}).
 *
 * @param effect {@code "allow"} or {@code "deny"}
 * @param reason the reason as the engine's JSON: the grant, override or missing grant that decided
 * @param matched the ids of the grants that applied to the request
 * @param warnings conditions or relations the engine could not evaluate; such a condition never
 *     opens access
 * @param policyHash the canonical hash of the spec, or {@code null}
 * @param policyVersion the version label given to the engine, or {@code null}
 */
public record Decision(
    String effect,
    JsonNode reason,
    List<String> matched,
    List<String> warnings,
    String policyHash,
    String policyVersion) {
  /**
   * A decision that carries no policy hash or version.
   *
   * @param effect {@code "allow"} or {@code "deny"}
   * @param reason the reason as the engine's JSON
   * @param matched the ids of the grants that applied
   * @param warnings the conditions or relations that could not be evaluated
   */
  public Decision(String effect, JsonNode reason, List<String> matched, List<String> warnings) {
    this(effect, reason, matched, warnings, null, null);
  }

  /**
   * Whether the effect is allow.
   *
   * @return {@code true} when {@code effect} is {@code "allow"}
   */
  public boolean allowed() {
    return "allow".equals(effect);
  }
}
