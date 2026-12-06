---
'mcp-authz': minor
---

`createMcpProxy` takes `onSecurityEvent`, which receives an `mcp_authz.security.v1` event with both definition hashes when the proxy hides a changed tool, prompt, resource or instructions, and when it withholds or flags a tool answer. `createOtelSecuritySink` records these under autotel-audit's `security.*` names and counter. `mcp-authz wrap` sends the same events, and starts autotel itself when `OTEL_EXPORTER_OTLP_ENDPOINT` is set (`npx -y -p mcp-authz@<version> -p autotel@<version> mcp-authz wrap <config>`). `doctor` and `init` read every client config they find, say whether each is a project config or your own, warn when a project config starts a shell, inline code, a preloaded module, an unpinned package or code-loading `env`, and do not start that server without `--trust-launch`.
