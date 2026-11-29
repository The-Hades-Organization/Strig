package io.github.thehadesorganization.strig;

import java.util.List;

/**
 * A failure reported by the engine. {@link #code()} is the stable {@code errorCode} of the
 * JavaScript binding ({@code INVALID_INPUT}, {@code UNKNOWN_SUBJECT}, {@code DSL_PARSE}, ...).
 */
public class StrigException extends RuntimeException {
  private final String code;
  private final transient List<Object> diagnostics;

  /**
   * Creates an exception without diagnostics.
   *
   * @param code the errorCode
   * @param message the description for people
   */
  public StrigException(String code, String message) {
    this(code, message, List.of());
  }

  /**
   * Creates an exception with the diagnostics of a policy-language failure.
   *
   * @param code the errorCode
   * @param message the description for people
   * @param diagnostics the diagnostics, or {@code null} for none
   */
  public StrigException(String code, String message, List<Object> diagnostics) {
    super(code + ": " + message);
    this.code = code;
    this.diagnostics = diagnostics == null ? List.of() : diagnostics;
  }

  /** The stable machine-readable code. */
  public String code() {
    return code;
  }

  /** Syntax and validation diagnostics of a policy-language failure; empty otherwise. */
  public List<Object> diagnostics() {
    return diagnostics;
  }
}
