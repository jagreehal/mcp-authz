import { definePolicy } from 'mcp-authz';
import type { PermissionOf, Policy } from 'mcp-authz';
import { z } from 'zod';

/**
 * Written as a literal so the permission names become a type. `cases:wrtie` in
 * a tool is a build error, not a 403 nobody sees until Monday.
 */
const typedPolicy = definePolicy({
  roles: {
    reader: ['cases:read'],
    editor: ['cases:read', 'cases:write'],
    admin: ['*'],
  },
  rules: [
    // Order does not matter: every matching rule applies, and the permissions union.
    { match: { domain: 'acme.com' }, role: 'reader' },
    { match: { email: 'alice@acme.com' }, role: 'editor' },
    // Groups the IdP already maintains, rather than a list kept in step by hand.
    { match: { claim: { 'https://acme.com/groups': 'qa-leads' } }, role: 'editor' },
    { match: { sub: 'auth0|departed-contractor' }, deny: true },
  ],
});

// Only the outline definePolicy needs to type-check. Unknown fields pass
// through so definePolicy reports them with its own messages.
const policySpec = z.looseObject({
  permissions: z.array(z.string()).optional(),
  roles: z.record(z.string(), z.array(z.string())),
  rules: z.array(z.looseObject({})),
});

const typedPermissions = new Set<string>(typedPolicy.permissions);

// Policy is invariant in its permission type, so the parameter names both sides.
function speaksTypedVocabulary(candidate: Policy | typeof typedPolicy): candidate is typeof typedPolicy {
  return candidate.permissions.every((permission) => typedPermissions.has(permission));
}

/**
 * The no-backend path: the whole policy in one environment variable, edited by
 * an administrator without a rebuild.
 *
 *   MCP_POLICY='{"roles":{"reader":["cases:read"]},
 *                "rules":[{"match":{"domain":"acme.com"},"role":"reader"}]}'
 *
 * Same shape validation and the same boot-time reconciliation against the
 * tools. The compile-time name check becomes a boot-time one, because there
 * was never a literal for TypeScript to look at: a permission the typed
 * policy does not name stops the server rather than reaching the first caller.
 */
function policyFromJson(json: string): typeof typedPolicy {
  const loaded = definePolicy(policySpec.parse(JSON.parse(json)));

  if (!speaksTypedVocabulary(loaded)) {
    const unknown = loaded.permissions.filter((permission) => !typedPermissions.has(permission));
    throw new Error(`MCP_POLICY grants permissions this server does not define: ${unknown.join(', ')}.`);
  }

  return loaded;
}

const policyJson = process.env.MCP_POLICY;

export const policy =
  policyJson === undefined || policyJson === '' ? typedPolicy : policyFromJson(policyJson);

export type Permission = PermissionOf<typeof policy>;
