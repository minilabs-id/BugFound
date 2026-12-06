# bugfound-proxy

Bounded, deterministic HTTP intercepting proxy — the headless analogue of
Burp Suite's Proxy interception decision. No LLM is involved.

## Usage

```sh
bugfound-proxy \
  --listen 127.0.0.1:8080 \
  --scope-in app.example.com \
  --scope-out '*.internal.example.com' \
  --require-ack \
  --max-requests 50 \
  --ca-dir ./bugfound-proxy-ca \
  --out proxy-history.jsonl
```

Configure the browser/client to use `127.0.0.1:8080` as its HTTP proxy.
Only absolute-form HTTP requests are accepted (standard proxy requests).

## Guarantees

- At least one `--scope-in` or `--scope-out` entry is required; an empty scope
  configuration fails closed at startup.
- Every forwarded request is checked with `bugfound_tools::scope_url_allowed`, so
  path-scoped out-of-scope rules (`host/admin/*`) are evaluated against the real
  request URL. A denied request returns `403` and is recorded as
  `decision: "drop"`.
- `CONNECT` exposes only a host, so a tunnel is refused
  (`path_exclusion_unknown_path`) when an out-of-scope path rule names that host;
  the proxy fails closed instead of forwarding an unchecked path.
- With `--require-ack`, the operator must answer `y` on stdin. EOF, an empty
  answer, or anything else is a fail-closed drop (`operator_declined`).
- `--max-requests` is a hard cap; the listener stops after that many requests.
- Redirects are never followed by the proxy itself; header bytes are bounded,
  hop-by-hop headers are stripped, and one request is handled per connection.

## HTTPS / TLS MITM

HTTPS is supported through operator-controlled MITM. On the first run a
self-signed CA is generated in `--ca-dir` (default `./bugfound-proxy-ca`) and
written as `ca-cert.pem` / `ca-key.pem`. The operator must explicitly trust
`ca-cert.pem` in the client, otherwise HTTPS interception will fail with a
certificate error. Per-host leaf certificates are cached in memory.

`CONNECT` targets pass through the SAME fail-closed scope gate as plain HTTP.
With `--require-ack`, an explicit `y` is required before a tunnel is allowed.
Pass `--no-mitm` to disable HTTPS interception; `CONNECT` then returns 403 with
reason `mitm_disabled`. The private key is never printed or logged.

## Limitations (deliberate)

- Plain HTTP and HTTPS/1.1 are supported; HTTP/2, QUIC/HTTP/3 and HSTS-bypass
  tricks are out of scope. Certificate generation is local and operator-trusted.
- This is an operator-controlled interception point, not an authorization
  bypass. Scope entries still come from the operator/engagement, never from
  the model or a tool flag.
- History is written as JSONL and redacted with `bugfound_tools::redact`.
