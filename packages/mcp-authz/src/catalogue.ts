import { z } from 'zod';
import { skillLabel } from 'mcp-contract';
import type { ListedItem } from 'mcp-contract';
import { capabilityLabel } from './ladder';
import type { Principal } from './policy';

type Named = { name: string };

/** Who is asking, and the permission each label costs. */
type Access<P extends string> = { principal: Principal<P>; permissions: ReadonlyMap<string, P> };

function permitted<P extends string>(label: string, { principal, permissions }: Access<P>): boolean {
  const permission = permissions.get(label);

  if (permission === undefined) {
    return false;
  }

  return principal.can(permission);
}

export function filterToolsList<T extends Named, P extends string>(
  tools: ReadonlyArray<T>,
  principal: Principal<P>,
  permissions: ReadonlyMap<string, P>,
): Array<T> {
  return tools.filter((tool) => permitted(capabilityLabel('tool', tool.name), { principal, permissions }));
}

export function filterPromptsList<T extends Named, P extends string>(
  prompts: ReadonlyArray<T>,
  principal: Principal<P>,
  permissions: ReadonlyMap<string, P>,
): Array<T> {
  return prompts.filter((prompt) =>
    permitted(capabilityLabel('prompt', prompt.name), { principal, permissions }),
  );
}

export function filterResourcesList<T extends Named, P extends string>(
  resources: ReadonlyArray<T>,
  principal: Principal<P>,
  permissions: ReadonlyMap<string, P>,
): Array<T> {
  return resources.filter((resource) =>
    permitted(capabilityLabel('resource', resource.name), { principal, permissions }),
  );
}

export function filterResourceTemplatesList<T extends Named, P extends string>(
  templates: ReadonlyArray<T>,
  principal: Principal<P>,
  permissions: ReadonlyMap<string, P>,
): Array<T> {
  return filterResourcesList(templates, principal, permissions);
}

const LISTING_FIELDS = {
  'tools/list': 'tools',
  'prompts/list': 'prompts',
  'resources/list': 'resources',
  'resources/templates/list': 'resourceTemplates',
  'skills/list': 'skills',
} as const;

export type ListingMethod = keyof typeof LISTING_FIELDS;

const LISTING_KINDS = {
  tools: 'tool',
  prompts: 'prompt',
  resources: 'resource',
  resourceTemplates: 'resource',
} as const;

// A skill is listed by URI and frontmatter rather than by name.
const SKILL_ENTRY = z.looseObject({ uri: z.string() });

/** A listing result: only the field a method lists is read, and the rest passes through. */
export type ListingResult = {
  tools?: unknown;
  prompts?: unknown;
  resources?: unknown;
  resourceTemplates?: unknown;
  skills?: unknown;
};

const ITEMS = z.array(z.unknown());
const LISTED = z.looseObject({ name: z.string() });
const OBJECT = z.record(z.string(), z.unknown());

/** Checked, not parsed: the item kept is the one forwarded, and a parsed copy drops a key named `__proto__`. */
function isNamed(item: unknown): item is Named & ListedItem {
  return LISTED.safeParse(item).success;
}

function isListed(item: unknown): item is ListedItem {
  return OBJECT.safeParse(item).success;
}

/**
 * The listed items `keep` accepts, judged by the label the gate gives each, or
 * `undefined` when the field holds no list. An item without a name has no
 * label to price, so it is dropped.
 */
function keptItems(
  method: ListingMethod,
  result: ListingResult,
  keep: (label: string, item: ListedItem) => boolean,
): Array<unknown> | undefined {
  const field = LISTING_FIELDS[method];
  const items = ITEMS.safeParse(result[field]).data;

  return items?.filter((item) => {
    if (field === 'skills') {
      const skill = SKILL_ENTRY.safeParse(item);

      return skill.success && isListed(item) && keep(skillLabel(skill.data), item);
    }

    return isNamed(item) && keep(capabilityLabel(LISTING_KINDS[field], item.name), item);
  });
}

/** A listing with the items `keep` refuses taken out, judged by the label the gate gives each. */
export function retainListed<R extends ListingResult>(
  method: ListingMethod,
  result: R,
  keep: (label: string, item: ListedItem) => boolean,
): R {
  const kept = keptItems(method, result, keep);

  return kept === undefined ? result : { ...result, [LISTING_FIELDS[method]]: kept };
}

export function isListingMethod(method: string | undefined): method is ListingMethod {
  return method !== undefined && Object.hasOwn(LISTING_FIELDS, method);
}

export function isInvocationMethod(method: string | undefined): boolean {
  return method === 'tools/call' || method === 'prompts/get' || method === 'resources/read';
}

export function filterListingResult<R extends ListingResult, P extends string>(
  method: ListingMethod,
  result: R,
  access: Access<P>,
): R {
  return retainListed(method, result, (label) => permitted(label, access));
}
