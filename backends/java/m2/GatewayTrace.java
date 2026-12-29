// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.eclipse.scintx.sdk.Config;
import java.io.IOException;
import java.net.Authenticator;
import java.net.CookieHandler;
import java.net.ProxySelector;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

/** Observe the SDK's HTTP calls without recording URLs, headers or request and response bodies. */
final class GatewayTrace extends HttpClient implements AutoCloseable {
  private final HttpClient http;
  private static final ThreadLocal<Activity> CURRENT = new ThreadLocal<>();

  GatewayTrace(Config config) {
    // Keep the SDK's HTTP version, redirect policy and connection timeout.
    var timeout = config.timeout().compareTo(config.uploadTimeout()) > 0
        ? config.timeout() : config.uploadTimeout();
    http = HttpClient.newBuilder().version(Version.HTTP_1_1).followRedirects(Redirect.NEVER)
        .connectTimeout(timeout).build();
  }

  /** Scope a trace to one quick check, even when the registry reuses the HTTP handler thread. */
  static final class Activity implements AutoCloseable {
    private final ArrayNode rows = JsonNodeFactory.instance.arrayNode();

    Activity(String strategy) {
      add(strategy);
      CURRENT.set(this);
    }

    private synchronized ObjectNode add(String type) {
      return rows.addObject().put("type", type).put("at", Instant.now().toString());
    }

    String callback() {
      return add("callback").get("at").textValue();
    }

    // The JDK can deliver response headers on a different thread, even after a timeout.
    private synchronized void received(ObjectNode row, int status) {
      row.put("status", status);
    }

    synchronized ObjectNode finish(ObjectNode page, String type) {
      add(type);
      return page.set("activity", rows.deepCopy());
    }

    @Override public void close() { CURRENT.remove(); }
  }

  /** Only the selected background assessment shares its request's activity. */
  static Thread worker(Runnable task) {
    var activity = CURRENT.get();
    return new Thread(() -> {
      CURRENT.set(activity);
      try {
        task.run();
      } finally {
        CURRENT.remove();
      }
    }, "assessment");
  }

  @Override
  public <T> CompletableFuture<HttpResponse<T>> sendAsync(
      HttpRequest request, HttpResponse.BodyHandler<T> handler) {
    var activity = CURRENT.get();
    if (activity == null) return http.sendAsync(request, handler);
    String path = request.uri().getPath();
    String type = request.method().equals("POST") ? "http_create"
        : path.endsWith("/policy-report") ? "http_policy"
        : path.endsWith("/aggregate-report") ? "http_aggregate" : "http_status";
    var row = activity.add(type);
    // Return the original future so SDK cancellation still reaches the transport.
    return http.sendAsync(request, info -> {
      activity.received(row, info.statusCode());
      return handler.apply(info);
    });
  }

  @Override public Optional<CookieHandler> cookieHandler() { return http.cookieHandler(); }
  @Override public Optional<Duration> connectTimeout() { return http.connectTimeout(); }
  @Override public Redirect followRedirects() { return http.followRedirects(); }
  @Override public Optional<ProxySelector> proxy() { return http.proxy(); }
  @Override public SSLContext sslContext() { return http.sslContext(); }
  @Override public SSLParameters sslParameters() { return http.sslParameters(); }
  @Override public Optional<Authenticator> authenticator() { return http.authenticator(); }
  @Override public Version version() { return http.version(); }
  @Override public Optional<Executor> executor() { return http.executor(); }

  @Override
  public <T> HttpResponse<T> send(HttpRequest request, HttpResponse.BodyHandler<T> handler)
      throws IOException, InterruptedException {
    return http.send(request, handler);
  }

  @Override
  public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request,
      HttpResponse.BodyHandler<T> handler, HttpResponse.PushPromiseHandler<T> push) {
    return http.sendAsync(request, handler, push);
  }

  @Override
  public void close() {
    // HttpClient implements AutoCloseable only on newer JDKs.
    if (AutoCloseable.class.isInstance(http)) {
      try {
        AutoCloseable.class.cast(http).close();
      } catch (Exception failure) {
        if (failure instanceof InterruptedException) Thread.currentThread().interrupt();
        throw new IllegalStateException("Could not close HTTP client", failure);
      }
    }
  }
}
