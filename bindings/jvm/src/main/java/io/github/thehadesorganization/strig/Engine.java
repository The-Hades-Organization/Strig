package io.github.thehadesorganization.strig;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The Strig engine over an EngineSpec. Arguments are anything Jackson turns into the same JSON the
 * Rust, JavaScript and Python APIs take (maps, lists, records, {@link JsonNode}); results are the
 * same JSON as maps, lists and {@link Decision}.
 *
 * <p>Safe for concurrent use: calls are serialized, because a WebAssembly instance is
 * single-threaded. For parallel throughput give each worker its own engine with {@link #fork()}.
 * Kotlin uses this same class.
 *
 * <p>Anything that decides access denies when it cannot decide: a failure is a {@link
 * StrigException} with an {@code errorCode}, never an allow. Close the engine to release its
 * WebAssembly instance.
 *
 * <pre>{@code
 * Map<String, Object> spec = Map.of("catalog", Map.of(
 *     "targetKinds", List.of("project"),
 *     "broadTargets", List.of("org"),
 *     "permissions", List.of(Map.of("key", "project.view", "targets", List.of("project")))));
 * Map<String, Object> grant = Map.of(
 *     "id", "g1",
 *     "subject", Map.of("kind", "role", "id", "member"),
 *     "permission", "project.view",
 *     "target", Map.of("kind", "project"),
 *     "effect", "allow");
 * Map<String, Object> request = Map.of(
 *     "subject", Map.of("kind", "user", "id", "ana", "roles", List.of(Map.of("role", "member"))),
 *     "permission", "project.view",
 *     "resource", Map.of("path", List.of(
 *         Map.of("kind", "project", "id", "p1"), Map.of("kind", "org", "id", "acme"))));
 * try (Engine engine = new Engine(spec);
 *     Context ctx = engine.newContext(Map.of("grants", List.of(grant)))) {
 *   boolean allowed = engine.check(ctx, request); // true
 * }
 * }</pre>
 */
public final class Engine implements AutoCloseable {
  private static final TypeReference<Map<String, Object>> MAP = new TypeReference<>() {};
  private static final TypeReference<List<Map<String, Object>>> MAPS = new TypeReference<>() {};
  private static final TypeReference<List<Boolean>> BOOLS = new TypeReference<>() {};

  private final JsonNode spec;
  private final String policyVersion;
  private final boolean policyHash;
  private final Wasm wasm;
  private final long handle;
  private boolean closed;

  /**
   * Builds an engine from a spec.
   *
   * @param spec the EngineSpec, anything Jackson turns into its JSON (a map, a record, a {@link
   *     JsonNode})
   * @throws StrigException when the spec is invalid
   */
  public Engine(Object spec) {
    this(spec, null, false);
  }

  /**
   * An engine that stamps each decision with {@code policyVersion} (a label of your own, may be
   * {@code null}) and, when {@code policyHash} is true, with the canonical hash of the spec.
   *
   * @param spec the EngineSpec, anything Jackson turns into its JSON
   * @param policyVersion the version label, or {@code null} for none
   * @param policyHash whether to stamp decisions with the canonical hash of the spec
   * @throws StrigException when the spec is invalid
   */
  public Engine(Object spec, String policyVersion, boolean policyHash) {
    this(Wasm.JSON.valueToTree(spec), policyVersion, policyHash);
  }

  private Engine(JsonNode spec, String policyVersion, boolean policyHash) {
    this.spec = spec;
    this.policyVersion = policyVersion;
    this.policyHash = policyHash;
    this.wasm = new Wasm();
    Map<String, Object> a = new HashMap<>();
    a.put("spec", spec);
    if (policyVersion != null) {
      a.put("policyVersion", policyVersion);
    }
    if (policyHash) {
      a.put("policyHash", true);
    }
    this.handle = wasm.invoke("engine.new", a).asLong();
  }

  /**
   * Creates an independent engine over the same spec, with its own instance and no shared state,
   * for another thread.
   *
   * @return the new engine, which the caller closes
   */
  public Engine fork() {
    return new Engine(spec, policyVersion, policyHash);
  }

  /**
   * Creates a context with no grants, tuples or environment.
   *
   * @return the new context, which the caller closes
   */
  public Context newContext() {
    return newContext(null);
  }

  /**
   * Creates a context from the optional {@code {grants, tuples, env, now, limits}} object.
   *
   * @param init the initial state, or {@code null} for an empty context
   * @return the new context, which the caller closes
   */
  public Context newContext(Object init) {
    Map<String, Object> a = new HashMap<>();
    a.put("init", init);
    return new Context(this, call("context.new", a).asLong());
  }

  /**
   * Reports whether {@code request} is allowed. A failure to decide is an exception, never {@code
   * true}.
   *
   * @param context the context of the grants
   * @param request the subject, permission and resource, as JSON-shaped data
   * @return {@code true} when allowed
   * @throws StrigException when the request cannot be decided
   */
  public boolean check(Context context, Object request) {
    return check(context, request, null);
  }

  /**
   * Like {@link #check(Context, Object)} at a given instant, which overrides the context's.
   *
   * @param context the context of the grants
   * @param request the subject, permission and resource, as JSON-shaped data
   * @param now the instant of the call, or {@code null} to use the context's
   * @return {@code true} when allowed
   * @throws StrigException when the request cannot be decided
   */
  public boolean check(Context context, Object request, Instant now) {
    return decisionCall("check", context, "request", request, now).asBoolean();
  }

  /**
   * Answers a request with its effect and reason.
   *
   * @param context the context of the grants
   * @param request the subject, permission and resource, as JSON-shaped data
   * @return the decision
   * @throws StrigException when the request cannot be decided
   */
  public Decision decide(Context context, Object request) {
    return decide(context, request, null);
  }

  /**
   * Like {@link #decide(Context, Object)} at a given instant, which overrides the context's.
   *
   * @param context the context of the grants
   * @param request the subject, permission and resource, as JSON-shaped data
   * @param now the instant of the call, or {@code null} to use the context's
   * @return the decision
   * @throws StrigException when the request cannot be decided
   */
  public Decision decide(Context context, Object request, Instant now) {
    return Wasm.JSON.convertValue(decisionCall("decide", context, "request", request, now), Decision.class);
  }

  /**
   * Answers a request with the full explanation: effective grants, path and why.
   *
   * @param context the context of the grants
   * @param request the subject, permission and resource, as JSON-shaped data
   * @return the explanation as JSON-shaped data
   * @throws StrigException when the request cannot be decided
   */
  public Map<String, Object> explain(Context context, Object request) {
    return explain(context, request, null);
  }

  /**
   * Like {@link #explain(Context, Object)} at a given instant, which overrides the context's.
   *
   * @param context the context of the grants
   * @param request the subject, permission and resource, as JSON-shaped data
   * @param now the instant of the call, or {@code null} to use the context's
   * @return the explanation as JSON-shaped data
   * @throws StrigException when the request cannot be decided
   */
  public Map<String, Object> explain(Context context, Object request, Instant now) {
    return Wasm.JSON.convertValue(decisionCall("explain", context, "request", request, now), MAP);
  }

  /**
   * Answers each request, in order.
   *
   * @param context the context of the grants
   * @param requests a list of requests
   * @return one answer per request, {@code true} for allow
   * @throws StrigException when a request cannot be decided
   */
  public List<Boolean> checkMany(Context context, Object requests) {
    return checkMany(context, requests, null);
  }

  /**
   * Like {@link #checkMany(Context, Object)} at a given instant, which overrides the context's.
   *
   * @param context the context of the grants
   * @param requests a list of requests
   * @param now the instant of the call, or {@code null} to use the context's
   * @return one answer per request, {@code true} for allow
   * @throws StrigException when a request cannot be decided
   */
  public List<Boolean> checkMany(Context context, Object requests, Instant now) {
    return Wasm.JSON.convertValue(decisionCall("checkMany", context, "requests", requests, now), BOOLS);
  }

  /**
   * What {@code subject} can reach with {@code permission} over resources of {@code kind};
   * {@code options} is the optional {@code {layout, resources}} object.
   *
   * @param context the context of the grants
   * @param subject the subject, as JSON-shaped data
   * @param permission the permission key
   * @param kind the resource kind
   * @param options the optional {@code {layout, resources}} object, or {@code null}
   * @return the reachable resources as JSON-shaped data
   */
  public Map<String, Object> list(Context context, Object subject, String permission, String kind, Object options) {
    Map<String, Object> a = new HashMap<>();
    a.put("subject", subject);
    a.put("permission", permission);
    a.put("kind", kind);
    a.put("options", options);
    return Wasm.JSON.convertValue(contextCall("list", context, a), MAP);
  }

  /**
   * Names the parties some allow grant gives {@code permission} to.
   *
   * @param context the context of the grants
   * @param permission the permission key
   * @return the parties, such as {@code {type: "role", id: "member"}}
   */
  public List<Map<String, Object>> whoCan(Context context, String permission) {
    Map<String, Object> a = new HashMap<>();
    a.put("permission", permission);
    return Wasm.JSON.convertValue(contextCall("whoCan", context, a), MAPS);
  }

  /**
   * Like {@link #whoCan(Context, String)} with {@code options}, an optional
   * {@code {contextualTuples: [...]}} object: relation tuples that hold for this call only, read like
   * stored tuples (condition and expiry included) and never written. One with the identity of a stored
   * tuple replaces it, caveat included; among these the last one wins. For {@code check}, {@code
   * explain} and {@code checkMany} put a {@code contextualTuples} list in the request itself.
   *
   * @param context the context of the grants
   * @param permission the permission key
   * @param options the optional {@code {contextualTuples: [...]}} object, or {@code null}
   * @return the parties
   */
  public List<Map<String, Object>> whoCan(Context context, String permission, Object options) {
    Map<String, Object> a = new HashMap<>();
    a.put("permission", permission);
    a.put("options", options);
    return Wasm.JSON.convertValue(contextCall("whoCan", context, a), MAPS);
  }

  /**
   * Returns the permission catalog of the spec.
   *
   * @return the catalog as JSON-shaped data
   */
  public Map<String, Object> catalog() {
    return Wasm.JSON.convertValue(call("catalog", new HashMap<>()), MAP);
  }

  /**
   * Applies a grant or role change through the invariants: {@code {ok, grants?, subject?,
   * violations?, audit?}}. When the input has no {@code now}, the host clock fills it.
   *
   * @param input the change, as JSON-shaped data
   * @return the outcome
   */
  public Map<String, Object> apply(Object input) {
    return change("apply", input);
  }

  /**
   * Reports what a change would do to access ({@code {ok, impact?, violations?}}), without applying
   * it.
   *
   * @param input the change, shaped as for {@link #apply}
   * @return who gains and who loses access
   */
  public Map<String, Object> impact(Object input) {
    return change("impact", input);
  }

  /**
   * Reports the impact of a pending request as proposed and as it would be now, without resolving
   * it.
   *
   * @param input the pending request, as JSON-shaped data
   * @return the impact
   */
  public Map<String, Object> reviewImpact(Object input) {
    return change("reviewImpact", input);
  }

  /**
   * Files a change as a pending request for approval instead of applying it. The host clock fills a
   * missing {@code now}.
   *
   * @param input the change, shaped as for {@link #apply}
   * @return the outcome
   */
  public Map<String, Object> propose(Object input) {
    return change("propose", input);
  }

  /**
   * Approves or rejects a pending request. An approved change goes through the invariants like
   * {@link #apply}.
   *
   * @param input the resolution, as JSON-shaped data
   * @return the outcome
   */
  public Map<String, Object> resolve(Object input) {
    return change("resolve", input);
  }

  /**
   * Closes the pending requests whose time has passed, at the instant of the input or, without one,
   * of the host clock.
   *
   * @param input the expiry request, as JSON-shaped data
   * @return the outcome
   */
  public Map<String, Object> expire(Object input) {
    return change("expire", input);
  }

  /**
   * Releases the instance. Contexts of this engine become unusable and fail with {@code
   * INVALID_ARGUMENT}.
   */
  @Override
  public synchronized void close() {
    closed = true;
    wasm.close();
  }

  synchronized boolean isClosed() {
    return closed;
  }

  private Map<String, Object> change(String op, Object input) {
    JsonNode node = Wasm.JSON.valueToTree(input);
    Map<String, Object> a = new HashMap<>();
    a.put("input", node);
    if (node.path("now").isNull() || node.path("now").isMissingNode()) {
      a.put("now", Instant.now().toEpochMilli());
    }
    return Wasm.JSON.convertValue(call(op, a), MAP);
  }

  private JsonNode decisionCall(String op, Context context, String name, Object value, Instant now) {
    Map<String, Object> a = new HashMap<>();
    a.put(name, value);
    if (now != null) {
      a.put("now", now.toEpochMilli());
    }
    return contextCall(op, context, a);
  }

  JsonNode contextCall(String op, Context context, Map<String, Object> a) {
    if (context == null || context.engine() != this) {
      throw new StrigException("INVALID_ARGUMENT", "context belongs to another engine");
    }
    if (context.isClosed()) {
      throw new StrigException("INVALID_ARGUMENT", "engine or context is closed");
    }
    a.put("context", context.handle());
    return call(op, a);
  }

  synchronized JsonNode call(String op, Map<String, Object> a) {
    if (closed) {
      throw new StrigException("INVALID_ARGUMENT", "engine or context is closed");
    }
    a.put("engine", handle);
    return wasm.invoke(op, a);
  }

  private static Map<String, Object> args(String key, Object value) {
    Map<String, Object> a = new HashMap<>();
    a.put(key, value);
    return a;
  }
}
