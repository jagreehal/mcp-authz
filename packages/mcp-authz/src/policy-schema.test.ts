import { readFileSync, writeFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { definePolicy } from './policy';
import type { PolicySpec } from './policy';
import { POLICY_DOCUMENT, policyJsonSchema } from './policy-schema';

const PUBLISHED = new URL('../../../apps/docs/public/schemas/policy.v1.json', import.meta.url);
const EXAMPLE = new URL('../../../apps/proxy-example/src/policy.json', import.meta.url);

// definePolicy checks the shape itself; this only names the type, as the CLI does.
const AS_SPEC = z.custom<PolicySpec>();

describe('the published policy schema', () => {
  it('is the one this version generates', () => {
    const generated = `${JSON.stringify(policyJsonSchema(), null, 2)}\n`;

    // UPDATE_SCHEMA=1 pnpm test rewrites it; review the diff like any other.
    if (process.env.UPDATE_SCHEMA === '1') {
      writeFileSync(PUBLISHED, generated);
    }

    expect(readFileSync(PUBLISHED, 'utf8')).toBe(generated);
  });

  it('accepts the example policy, which definePolicy accepts too', () => {
    const example = JSON.parse(readFileSync(EXAMPLE, 'utf8'));

    expect(POLICY_DOCUMENT.safeParse(example).success).toBe(true);
    expect(() => definePolicy(example)).not.toThrow();
  });

  it.each([
    [{ version: 2 }, "Policy 'version' must be 1"],
    [{ extra: true }, 'extra'],
    [{ servers: { a__b: {} } }, "Policy server 'a__b' must be letters and digits"],
    [
      { servers: { cases: { tools: { get_case: true } } } },
      "Policy server 'cases' tools 'get_case' must be a permission",
    ],
    [{ rules: [{ match: { mail: 'x@y.z' }, role: 'reader' }] }, 'mail'],
  ])('rejects %j, as definePolicy does', (change, message) => {
    const document = { roles: { reader: ['cases:read'] }, rules: [], ...change };

    expect(POLICY_DOCUMENT.safeParse(document).success).toBe(false);
    expect(() => definePolicy(AS_SPEC.parse(document))).toThrow(message);
  });
});
