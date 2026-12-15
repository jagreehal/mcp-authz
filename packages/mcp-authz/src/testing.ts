import { definitionOf, INSTRUCTIONS, listCatalogue } from 'mcp-contract';
import { compileOrThrow } from './compile';
import type { CompiledPolicy } from './compile';
import { definePolicy } from './policy';
import type { CapabilityEntry, Policy, PolicySpec, ServerSpec } from './policy';
import type { Definition } from 'mcp-contract';
import { Client } from '@modelcontextprotocol/client';
import { InMemoryTransport } from '@modelcontextprotocol/server';
import type { McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';

// A skill is priced with a permission or false: it is read, never run, so nothing waits for approval.
const SKILL_PRICE = z.union([z.string().min(1), z.literal(false)]);

/**
 * What a caller can reach, read from the server rather than from your notes.
 *
 * A permission map has to name every capability a server registers, and nothing
 * generates that list today — you write it by hand and hope. This connects a
 * real client to your own server over an in-memory pair and asks it, so the
 * answer is the one a caller would get.
 *
 * Build the server *ungated* here. A gated server answers per principal, so
 * listing one would hand you a map missing exactly the capabilities that most
 * need a price.
 */

export type CapabilityRecord = {
  /** Every capability, labelled as `gate()` labels them, sorted. */
  names: Array<string>;
  /**
   * What each capability says to the model, as served, resources with their
   * URI or URI template. A snapshot catches one changing under you, and
   * `compileFlat` compiles a policy against it.
   */
  definitions: Record<string, Definition>;
};

/** Your own server, connected in process, is recorded in whichever era it offers. */
const EITHER = { versionNegotiation: { mode: 'auto' } } as const;

export async function recordCapabilities(
  factory: () => McpServer | Promise<McpServer>,
): Promise<CapabilityRecord> {
  const server = await factory();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  const client = new Client({ name: 'mcp-authz-record-capabilities', version: '1.0.0' }, EITHER);

  try {
    return recordFrom(await listCatalogue(client, clientTransport));
  } finally {
    await client.close();
    await server.close();
  }
}

/**
 * The record, built from the listings as the server wrote them, which is what
 * the proxy will compare against later.
 *
 * Built from entries rather than by assignment. A server may advertise a
 * capability called `__proto__`, and `dict['__proto__'] = definition` runs the
 * inherited setter instead of storing anything — losing exactly the record that
 * would have caught that capability changing under you. `fromEntries` defines
 * own properties, while the result stays an ordinary object.
 */
function recordFrom(listed: ReadonlyMap<string, Definition>): CapabilityRecord {
  const names = [...listed.keys()].filter((label) => label !== INSTRUCTIONS).toSorted();

  const definitions = Object.fromEntries(
    [...listed].map(([label, item]) => [label, definitionOf(item)] as const),
  );

  return { names, definitions };
}

/**
 * A compiled policy for one server from a flat label-to-price map, the shape
 * `gate()` and `recordCapabilities` use: `get_case`, `prompt:triage`,
 * `resource:cases`. For tests and quick experiments; a deployment writes
 * `servers` in its policy document and compiles that. Throws with the
 * compiler's errors when the policy does not compile.
 */
export async function compileFlat({
  policy,
  permissions,
  definitions,
  server = 'upstream',
}: {
  /** Its roles and rules are kept; its servers are replaced by the one built from `permissions`. */
  policy: Pick<Policy, 'document'>;
  permissions: Readonly<Record<string, CapabilityEntry>>;
  definitions: Readonly<Record<string, Definition>>;
  server?: string;
}): Promise<CompiledPolicy> {
  const tools: Record<string, CapabilityEntry> = {};
  const prompts: Record<string, CapabilityEntry> = {};
  const resources: Record<string, CapabilityEntry> = {};
  const skills: Record<string, string | false> = {};

  for (const [label, entry] of Object.entries(permissions)) {
    if (label.startsWith('skill:')) {
      skills[label.slice('skill:'.length)] = SKILL_PRICE.parse(entry);
    } else if (label.startsWith('prompt:')) {
      prompts[label.slice('prompt:'.length)] = entry;
    } else if (label.startsWith('resource:')) {
      resources[label.slice('resource:'.length)] = entry;
    } else {
      tools[label.startsWith('tool:') ? label.slice('tool:'.length) : label] = entry;
    }
  }

  const priced: ServerSpec = { tools, prompts, resources, skills };
  const { document } = policy;
  const spec: PolicySpec = { roles: document.roles, rules: document.rules, servers: { [server]: priced } };

  if (document.permissions !== undefined) {
    spec.permissions = document.permissions;
  }

  return compileOrThrow({ policy: definePolicy(spec), contracts: { [server]: definitions } });
}
