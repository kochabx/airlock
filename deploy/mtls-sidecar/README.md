# mTLS sidecar for MCP servers

Many community MCP servers only speak plaintext HTTP. Instead of changing
them, run them on `127.0.0.1` and put this nginx sidecar in front:

- it listens on `:8443` with a server certificate;
- it requires a client certificate that chains to the airlock client CA and
  has `CN=airlock` (anything else gets a TLS failure or 403);
- it proxies `/mcp` to `127.0.0.1:8080` with buffering off, so Streamable
  HTTP (SSE) responses and progress notifications pass through.

Files:

- `nginx.conf`: the sidecar configuration (mount it from a ConfigMap
  `community-mcp-mtls`).
- `deployment.example.yaml`: MCP server + sidecar in one pod, a Service and a
  NetworkPolicy that only admits the gateway.

On the gateway side, set `caFile`, `certFile` and `keyFile` on the server and
turn on `tls.requireDownstreamMtls`, so a server without a client certificate
is a configuration error. The gateway re-reads `certFile`/`keyFile` when
cert-manager rotates them; no restart is needed.
