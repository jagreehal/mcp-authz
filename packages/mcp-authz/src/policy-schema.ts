import { z } from 'zod';
import { CONDITIONS } from './conditions';

/**
 * The policy document's shape, for editors and other languages.
 *
 * `definePolicy` checks a document itself, with messages that name the field,
 * and checks what a schema cannot say: that a rule's role exists, that a price
 * names a permission some role grants. This is what an editor reads to complete
 * and underline a `policy.json`; the published copy is generated from it, and a
 * test fails when the two differ.
 */

export const POLICY_SCHEMA_URL = 'https://jagreehal.github.io/mcp-authz/schemas/policy.v1.json';

/**
 * A server name becomes the prefix of every tool name a portal lists, joined
 * with `__`, so it may not hold a `__` itself: the split must be unambiguous.
 */
export const SERVER_NAME = z.string().regex(/^[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*$/u);

export const EMAIL = z.string().regex(/@/u);

const permission = z.string().min(1).describe('A permission, such as cases:read.');

const entry = z
  .union([
    permission,
    z.literal(false).describe('Switched off: nobody reaches it, whatever their roles.'),
    z.strictObject({
      permission,
      approval: z
        .union([
          z.literal('always').describe('A person approves each call, with its arguments, before it runs.'),
          z
            .strictObject({ when: CONDITIONS })
            .describe(
              "A person approves only calls whose arguments meet a condition, e.g. { argument: 'amount', above: 20 }.",
            ),
        ])
        .describe('When a person must also say yes.')
        .optional(),
      requires: z
        .array(
          z.strictObject({
            permission,
            when: CONDITIONS.describe(
              'Any one holding is enough, and so is one that cannot read its argument.',
            ),
          }),
        )
        .min(1)
        .describe(
          "Permissions some calls also need, judged on their arguments, e.g. data:eu when { argument: 'region', equals: 'EU' }.",
        )
        .optional(),
    }),
  ])
  .describe('What it costs to reach this capability.');

const priced = (what: string) =>
  z
    .record(z.string().min(1), entry)
    .describe(`Each ${what} by name. One the server offers but this leaves out is unreachable.`);

const match = z
  .strictObject({
    issuer: z.string().min(1).describe("The token's issuer, exactly."),
    sub: z.string().min(1).describe('The subject, exactly. Only unique within its issuer: name one.'),
    client: z
      .string()
      .min(1)
      .describe("The agent's client_id or azp, exactly. Set only for an issuer trusted to vouch for it."),
    email: EMAIL.describe(
      'A verified email. The part before the @ is exact; the domain is matched in any case.',
    ),
    domain: z
      .string()
      .min(1)
      .describe("The verified email's domain, in any case. Use claim { hd } for a Workspace."),
    claim: z
      .record(z.string().min(1), z.string().min(1))
      .describe('Token claims by dotted path. A list claim matches when it contains the value.'),
  })
  .partial()
  .describe('Every field given must hold. An empty match matches every caller.');

const rule = z
  .strictObject({
    id: z.string().min(1).describe('Names the rule in explain, audit and diffs. Defaults to rules[i].'),
    match,
    role: z
      .union([z.string().min(1), z.array(z.string().min(1)).min(1)])
      .describe('The role or roles it grants.'),
    deny: z.literal(true).describe('Grants nothing, whatever else matched.'),
  })
  .partial({ id: true, role: true, deny: true });

const boundary = z
  .strictObject({
    id: z.string().min(1).describe('Names the boundary in explain and decisions. Defaults to boundaries[i].'),
    match,
    allow: z.array(permission).describe('The most anyone it matches may hold, whatever their roles grant.'),
  })
  .partial({ id: true });

export const POLICY_DOCUMENT = z
  .strictObject({
    $schema: z.string(),
    version: z.literal(1),
    permissions: z.array(permission).describe('The permission catalogue, when you keep one.'),
    roles: z
      .record(z.string().min(1), z.array(z.string().min(1)))
      .describe("Each role's permissions. '*' grants every permission, including ones priced later."),
    rules: z.array(rule).describe('Who holds which role. A deny that matches wins.'),
    servers: z
      .record(
        SERVER_NAME,
        z
          .strictObject({
            tools: priced('tool'),
            prompts: priced('prompt'),
            resources: priced('resource'),
            skills: z
              .record(
                z.string().min(1),
                z.union([permission, z.literal(false), z.strictObject({ permission })]),
              )
              .describe(
                'Each skill by name: a permission, or false. The price covers every file the skill holds.',
              ),
          })
          .partial(),
      )
      .describe("What each server's capabilities cost, by the server's name."),
    boundaries: z
      .array(boundary)
      .describe('Ceilings. Every boundary that matches caps the grant; none grants.'),
  })
  .partial({ $schema: true, version: true, permissions: true, servers: true, boundaries: true })
  .describe('An mcp-authz policy document.');

/** The JSON Schema published at POLICY_SCHEMA_URL. */
export function policyJsonSchema(): z.core.JSONSchema.BaseSchema {
  return { $id: POLICY_SCHEMA_URL, ...z.toJSONSchema(POLICY_DOCUMENT, { target: 'draft-2020-12' }) };
}
