import { compileOrThrow, definePolicy } from 'mcp-authz';
import type { PolicySpec } from 'mcp-authz';
import { createMcpProxy } from 'mcp-authz/proxy';
import { recordFrom } from 'mcp-contract';
import { createOtelAuthzSinks, createTracedFetch } from 'mcp-authz/otel';
import cases from './contracts/cases.schema.json' with { type: 'json' };
import document from './policy.json' with { type: 'json' };

/**
 * The policy prices each capability on `cases`; the contract is what
 * `mcp-contract record` saw the upstream offer. Check both without a server:
 *
 *   npx mcp-authz check src/policy.json
 */
const POLICY: PolicySpec = document;

function required(env: Record<string, string | undefined>, name: string): string {
  const value = env[name];

  if (value === undefined || value === '') {
    throw new Error(`${name} is required.`);
  }

  return value;
}

export async function proxyFromEnv(
  env: Record<string, string | undefined> = process.env,
): Promise<(request: Request) => Promise<Response>> {
  const { onAudit, onDecision } = createOtelAuthzSinks({ hashKey: env.AUDIT_HASH_KEY });
  const resourceServerUrl = new URL(required(env, 'MCP_PUBLIC_URL'));
  const issuer = required(env, 'OAUTH_ISSUER');

  const compiled = await compileOrThrow({
    policy: definePolicy(POLICY),
    contracts: { cases: recordFrom(cases) },
  });

  return createMcpProxy({
    resourceServerUrl,
    oauthMetadata: {
      issuer,
      authorization_endpoint: required(env, 'OAUTH_AUTHORIZATION_ENDPOINT'),
      token_endpoint: required(env, 'OAUTH_TOKEN_ENDPOINT'),
      response_types_supported: ['code'],
    },
    verifier: {
      jwksUri: required(env, 'OAUTH_JWKS_URI'),
    },
    compiled,
    server: 'cases',
    emitter: 'mcp-authz-proxy-example',
    onAudit,
    onDecision,
    upstream: {
      url: required(env, 'UPSTREAM_URL'),
      bearer: required(env, 'UPSTREAM_TOKEN'),
      fetch: createTracedFetch(),
    },
  });
}
