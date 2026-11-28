package io.github.thehadesorganization.strig;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.List;

/**
 * The answer of {@link Engine#decide}: an effect, the reason and what matched. {@code policyHash} and
 * {@code policyVersion} say which policy decided; they are {@code null} unless the engine was built
 * with them (see {@link Engine#Engine(Object, String, boolean)}).
 */
public record Decision(
    String effect,
    JsonNode reason,
    List<String> matched,
    List<String> warnings,
    String policyHash,
    String policyVersion) {
  public Decision(String effect, JsonNode reason, List<String> matched, List<String> warnings) {
    this(effect, reason, matched, warnings, null, null);
  }

  public boolean allowed() {
    return "allow".equals(effect);
  }
}
