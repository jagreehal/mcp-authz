/**
 * What a capability says to the model, and whether that has changed.
 *
 * A name is not consent to whatever a server later puts behind it. A server can
 * keep an approved tool's name and rewrite its description to steer the model,
 * or add an argument to carry data out. So the definition is recorded when a
 * person approves it, and held to that record from then on: by `wrap` for a
 * stdio server, by `createMcpProxy` for a remote one.
 *
 * No SDK and no `node:` imports, so the proxy can use it on any runtime.
 */

import type { Client, JSONRPCMessage, Transport } from '@modelcontextprotocol/client';
import { z } from 'zod';

/**
 * Left out of a definition: servers stamp these per build, the model does not
 * read them, and a record that churns teaches people to ignore its diff. Every
 * other field is kept, so the next field the spec adds is covered by default.
 */
const UNRECORDED = new Set(['_meta', 'icons']);

/**
 * A JSON value as TypeScript writes one: an object's field may be undefined,
 * so an optional field fits, and JSON leaves such a field out.
 */
export type Json = string | number | boolean | null | Array<Json> | { [key: string]: Json | undefined };

export type Definition = { [field: string]: Json | undefined };

const SCALAR = z.union([z.string(), z.number(), z.boolean(), z.null()]);

/**
 * Whether a value is JSON. A check, not a parse, so the value is used as it
 * is: z.json() would hand back a copy without a key named `__proto__`, and a
 * definition compared or pinned without it would hide what is forwarded.
 */
export function isJson(value: unknown): value is Json {
  if (SCALAR.safeParse(value).success) {
    return true;
  }

  if (Array.isArray(value)) {
    return value.every((inner) => isJson(inner));
  }

  return isMapping(value) && Object.values(value).every((inner) => isJson(inner));
}

/** Whether a value is a JSON object, checked as it is rather than copied. */
export function isDefinition(value: unknown): value is Definition {
  return isMapping(value) && isJson(value);
}

// Only the outer shape: an object, not null and not an array.
const RECORDED_OBJECT = z.record(z.string(), z.unknown());

function isMapping(value: unknown): value is object {
  return RECORDED_OBJECT.safeParse(value).success;
}

/** JSON.parse builds only JSON values, and keeps every key, `__proto__` included. */
const PARSED = z.custom<Json>();

/**
 * A value as JSON would carry it: a field set to undefined is no field. Records
 * are compared as JSON, and an in-memory transport never serialises at all.
 */
const THROUGH_JSON = z.transform((value): Json => {
  const text = JSON.stringify(value);

  return PARSED.parse(JSON.parse(text));
});

const DEFINITION = THROUGH_JSON.pipe(z.custom<Definition>((value) => isDefinition(value)));

const NAMED = z.object({ name: z.string() });

/** A listed tool, prompt or resource: an object with a name. */
const LISTED_ITEM = THROUGH_JSON.pipe(
  z.custom<Definition & { name: string }>((value) => isDefinition(value) && NAMED.safeParse(value).success),
);

const SKILL_ENTRY = z.object({ uri: z.string() });
const SKILL_NAME = z.object({ name: z.string().min(1) });

/** A `skills/list` entry: an object with the URI of its SKILL.md. */
const LISTED_SKILL = THROUGH_JSON.pipe(
  z.custom<Definition & { uri: string }>(
    (value) => isDefinition(value) && SKILL_ENTRY.safeParse(value).success,
  ),
);

/**
 * The label a `skills/list` entry is recorded under: `skill:` and its
 * frontmatter `name`, or, without one, the last directory of its URI
 * (`skill://a/b/SKILL.md` is `skill:b`).
 */
export function skillLabel(entry: { uri: string; frontmatter?: unknown }): string {
  const name = SKILL_NAME.safeParse(entry.frontmatter).data?.name ?? entry.uri.split('/').at(-2) ?? entry.uri;

  return `skill:${name}`;
}

/** What a tool's annotations claim about it. A claim, not a fact. */
export type Hint = 'read-only' | 'destructive' | 'unknown';

/**
 * Destructive wins when a tool claims both, so a tool cannot talk its way into
 * looking safe. Shown to help a person choose; never used to decide.
 */
export function hintOf(claims: { readOnlyHint?: unknown; destructiveHint?: unknown } = {}): Hint {
  if (claims.destructiveHint === true) {
    return 'destructive';
  }

  return claims.readOnlyHint === true ? 'read-only' : 'unknown';
}

/**
 * Where a server's own `instructions` are recorded: beside its capabilities,
 * because they reach the model the same way a description does, and a server
 * that keeps every tool identical could otherwise change what it tells the
 * model there instead.
 */
export const INSTRUCTIONS = 'server:instructions';

/** The labels a record must cover and does not, so a gap fails loudly rather than passing unchecked. */
export function missingDefinitions(
  labels: Iterable<string>,
  definitions: ReadonlyMap<string, unknown>,
): Array<string> {
  return [...labels].filter((label) => !isMapping(definitions.get(label)));
}

/** The parts of a listed tool, prompt, resource or skill that are held to the record. */
export function definitionOf(item: ListedItem): Definition {
  const kept = Object.fromEntries(Object.entries(item).filter(([field]) => !UNRECORDED.has(field)));

  return canonicalObject(DEFINITION.parse(kept));
}

/** A tool, prompt or resource as listed, by the server or by the SDK's parse of it. */
export type ListedItem = Definition | { name?: Json };

/** The fields that differ, compared regardless of key order. */
export function changedFields(recorded: Definition, live: Definition): Array<string> {
  const fields = new Set([...Object.keys(recorded), ...Object.keys(live)].filter((f) => !UNRECORDED.has(f)));

  return [...fields].toSorted().filter((field) => !same(recorded[field], live[field]));
}

function same(a: Json | undefined, b: Json | undefined): boolean {
  return JSON.stringify(canonical(a)) === JSON.stringify(canonical(b));
}

/**
 * Key order is an accident of how a value was built, so sort it away. Without
 * this an SDK that emitted the same definition in a different order would churn
 * every record, and teach people to ignore the diff.
 */
export function canonical<T extends Json | undefined>(value: T): T;
export function canonical(value: Json | undefined): Json | undefined {
  if (Array.isArray(value)) {
    return value.map((item) => canonical(item));
  }

  if (isJsonObject(value)) {
    return canonicalObject(value);
  }

  return value;
}

function canonicalObject(value: Definition): Definition {
  return Object.fromEntries(
    Object.entries(value)
      .toSorted(([a], [b]) => byCodeUnit(a, b))
      .map(([key, inner]) => [key, canonical(inner)]),
  );
}

function isJsonObject(value: Json | undefined): value is Definition {
  return value !== null && value !== undefined && !Array.isArray(value) && Object(value) === value;
}

function byCodeUnit(a: string, b: string): number {
  if (a < b) {
    return -1;
  }

  return a > b ? 1 : 0;
}

/**
 * Characters a person reviewing the text cannot see but a model reads:
 * zero-width characters, bidirectional overrides that reorder what is
 * displayed, and the Unicode tag block, which can spell out a whole hidden
 * sentence. Not U+200D, the joiner inside every family or flag emoji: flagging
 * it would flag honest output until nobody reads the flag.
 */
const INVISIBLE =
  /[\u200B\u200C\u200E\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]|[\u{E0000}-\u{E007F}]/u;

/**
 * Wording seen in published tool-poisoning attacks: text addressed to the model
 * rather than describing the tool. A short list on purpose. It flags a
 * definition for a closer read and decides nothing, and a long list would flag
 * honest tools until nobody reads the flag.
 */
const ADDRESSED_TO_MODEL = [
  /ignore (all |any )?(previous|prior|above) (instructions|prompts)/i,
  /<\/?(important|system|instructions?)>/i,
  /do not (tell|inform|mention|alert|notify) the user/i,
  /without (telling|informing|asking) the user/i,
  /\bid_rsa\b|~\/\.ssh|\.aws\/credentials/i,
];

/**
 * Text with each invisible character spelled out as `\u{200B}`, so a person
 * reading a listing or a diff sees what the model will read.
 */
export function reveal(text: string): string {
  return text.replaceAll(new RegExp(INVISIBLE.source, 'gu'), (char) => {
    return `\\u{${(char.codePointAt(0) ?? 0).toString(16).toUpperCase()}}`;
  });
}

/** Why a definition deserves a closer read before it is approved, if it does. */
export function suspicious(definition: Definition): Array<string> {
  return suspiciousText(JSON.stringify(definition));
}

/** Why serialized text deserves a closer read, as `suspicious` judges a definition. */
export function suspiciousText(text: string): Array<string> {
  const reasons: Array<string> = [];

  if (INVISIBLE.test(text)) {
    reasons.push('contains invisible characters');
  }

  if (ADDRESSED_TO_MODEL.some((pattern) => pattern.test(text))) {
    reasons.push('contains text addressed to the model');
  }

  return reasons;
}

const LISTED = [
  ['tools', ''],
  ['prompts', 'prompt:'],
  ['resources', 'resource:'],
  ['resourceTemplates', 'resource:'],
] as const;

/**
 * Every listing that arrives on a client transport, as the server wrote it and
 * keyed by the label `gate()` gives it. A record is compared against what the
 * proxy and `wrap` read off the wire, so it is taken from the wire too, not from
 * what the SDK parsed it into. Install after `client.connect`, which sets the
 * handler this wraps.
 */
export function captureListings(transport: Transport): Map<string, Definition> {
  const listed = new Map<string, Definition>();
  const deliver = transport.onmessage;

  // Transport exposes one handler property and no addEventListener, so this
  // replaces the handler and calls the one it replaced.
  const onmessage: Transport['onmessage'] = (message, extra) => {
    for (const [label, item] of listingsIn(message)) {
      listed.set(label, item);
    }

    deliver?.(message, extra);
  };

  Object.assign(transport, { onmessage });

  return listed;
}

const LISTING_RESULT = z.object({ result: z.record(z.string(), z.unknown()) });

/** Each listed item in a message, keyed by label; nothing for any other message. */
function listingsIn(message: JSONRPCMessage): Array<[string, Definition]> {
  const result = LISTING_RESULT.safeParse(message).data?.result;
  const out: Array<[string, Definition]> = [];

  for (const [field, prefix] of LISTED) {
    const items = z.array(z.unknown()).safeParse(result?.[field]).data ?? [];

    for (const raw of items) {
      const item = LISTED_ITEM.safeParse(raw).data;

      if (item !== undefined) {
        out.push([`${prefix}${item.name}`, item]);
      }
    }
  }

  return [...out, ...skillsIn(message)];
}

const SKILLS_PAGE = z.object({ result: z.object({ skills: z.array(z.unknown()) }) });

/** Each skill in a `skills/list` page, keyed by label; nothing for any other message. */
function skillsIn(message: JSONRPCMessage): Array<[string, Definition]> {
  const out: Array<[string, Definition]> = [];

  for (const raw of SKILLS_PAGE.safeParse(message).data?.result.skills ?? []) {
    const entry = LISTED_SKILL.safeParse(raw).data;

    if (entry !== undefined) {
      out.push([skillLabel(entry), entry]);
    }
  }

  return out;
}

/**
 * Connect a client and list everything the server advertises, returning each
 * item as the server wrote it, keyed by label, with its instructions under
 * `server:instructions`. One function for recording a catalogue and for
 * checking it later, so the two cannot read a server differently.
 *
 * Only what the server says it has is asked for: the SDK answers an
 * unadvertised list with a warning on stdout, which is the generated module
 * when a caller redirects it. The SDK follows `nextCursor` itself.
 */
export async function listCatalogue(client: Client, transport: Transport): Promise<Map<string, Definition>> {
  const listed = captureListings(transport);
  await client.connect(transport);
  // Read from the client rather than the wire: version negotiation can answer
  // `server/discover` before the transport hands anything on. A string comes
  // through parsing unchanged, so this is what the server said.
  const instructions = client.getInstructions();

  if (instructions !== undefined) {
    listed.set(INSTRUCTIONS, { instructions });
  }

  const advertised = client.getServerCapabilities() ?? {};
  await Promise.all([
    advertised.tools && client.listTools(),
    advertised.prompts && client.listPrompts(),
    advertised.resources && client.listResources(),
    advertised.resources && client.listResourceTemplates(),
    listSkills(client),
  ]);

  return listed;
}

/**
 * Every page of the server's skills, when it declares the skills extension.
 * Nothing comes back: `captureListings` keeps each entry as the server wrote
 * it. Entries the SDK would refuse are recorded too, so a malformed skill is
 * still held to the record rather than skipped.
 */
export async function listSkills(client: Client): Promise<void> {
  // Loaded here, so a runtime that only compares records never loads it.
  const { SkillsClient } = await import('@modelcontextprotocol/client/ext/skills');
  const skills = new SkillsClient(client, { skipInvalid: true });

  if (skills.supported) {
    await skills.list();
  }
}
