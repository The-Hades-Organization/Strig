package io.github.thehadesorganization.strig;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The grants, tuples, environment and instant of the decisions of one {@link Engine}.
 *
 * <p>Create one with {@link Engine#newContext(Object)} and close it when done. A context works only
 * with the engine that created it; passing it to another engine fails with {@code INVALID_ARGUMENT}.
 * Without an instant ({@link #setNow} or the {@code now} argument of a call) the engine fails
 * closed: an allow with a validity window is ignored and a deny with one stands.
 *
 * <pre>{@code
 * try (Engine engine = new Engine(spec);
 *     Context ctx = engine.newContext(Map.of("grants", List.of(grant)))) {
 *   ctx.addGrant(anotherGrant);
 *   boolean allowed = engine.check(ctx, request);
 * }
 * }</pre>
 */
public final class Context implements AutoCloseable {
  private final Engine engine;
  private final long handle;
  private volatile boolean closed;

  Context(Engine engine, long handle) {
    this.engine = engine;
    this.handle = handle;
  }

  Engine engine() {
    return engine;
  }

  long handle() {
    return handle;
  }

  boolean isClosed() {
    return closed;
  }

  private com.fasterxml.jackson.databind.JsonNode op(String name, String key, Object value) {
    Map<String, Object> a = new HashMap<>();
    if (key != null) {
      a.put(key, value);
    }
    return engine.contextCall(name, this, a);
  }

  /** Replaces every grant. */
  public void setGrants(Object grants) {
    op("context.setGrants", "grants", grants);
  }

  /** Adds a grant, or replaces the one with the same id. */
  public void addGrant(Object grant) {
    op("context.addGrant", "grant", grant);
  }

  /**
   * Removes a grant by id.
   *
   * @param id the id of the grant
   * @return whether a grant with that id existed
   */
  public boolean removeGrant(String id) {
    return op("context.removeGrant", "id", id).asBoolean();
  }

  /**
   * Returns the grants of the context.
   *
   * @return the grants as JSON-shaped maps
   */
  public List<Map<String, Object>> grants() {
    return Wasm.JSON.convertValue(
        op("context.grants", null, null), new com.fasterxml.jackson.core.type.TypeReference<>() {});
  }

  /**
   * Adds a relationship tuple.
   *
   * @param tuple the tuple, anything Jackson turns into the tuple JSON
   * @return whether the tuple was new
   */
  public boolean addTuple(Object tuple) {
    return op("context.addTuple", "tuple", tuple).asBoolean();
  }

  /**
   * Removes a relationship tuple.
   *
   * @param tuple the tuple, anything Jackson turns into the tuple JSON
   * @return whether the tuple existed
   */
  public boolean removeTuple(Object tuple) {
    return op("context.removeTuple", "tuple", tuple).asBoolean();
  }

  /**
   * Replaces the environment attributes the conditions of grants read.
   *
   * @param env the attributes, anything Jackson turns into a JSON object
   */
  public void setEnv(Object env) {
    op("context.setEnv", "env", env);
  }

  /**
   * Fixes the instant of the context's decisions, in epoch milliseconds UTC.
   *
   * @param now the instant
   */
  public void setNow(Instant now) {
    op("context.setNow", "now", now.toEpochMilli());
  }

  /**
   * Sets the query limits of the context, such as {@code {maxParties: 100}}.
   *
   * @param limits the limits, anything Jackson turns into a JSON object
   */
  public void setLimits(Object limits) {
    op("context.setLimits", "limits", limits);
  }

  /**
   * Releases the context. Closing twice, or after the engine was closed, does nothing; a closed
   * context fails every later call with {@code INVALID_ARGUMENT}.
   */
  @Override
  public void close() {
    if (closed || engine.isClosed()) {
      return;
    }
    try {
      op("context.free", null, null);
    } finally {
      closed = true;
    }
  }
}
