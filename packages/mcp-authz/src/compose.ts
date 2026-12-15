import { canonicalJson } from './canonical-json';
import type { PolicySpec } from './policy';

/**
 * One policy from modules each team owns: an identity module with the roles
 * and rules, and a module per server with its prices.
 *
 * Nothing is merged deeply and nothing depends on order. Each top-level part
 * (`roles`, `rules`, `permissions`) and each `servers.<name>` has one owner;
 * a second definition is an error naming both modules, because a silent
 * override is a grant nobody reviewed.
 *
 * Boundaries are the exception: each module may add its own, and all of them
 * apply, because a boundary only ever takes away.
 */

export type PolicyModule = Partial<PolicySpec>;

const OWNED = ['roles', 'rules', 'permissions'] as const;

/** Every part each module defines, as `roles` or `servers.payments`. */
function partsOf(module: PolicyModule): Array<string> {
  return [
    ...OWNED.filter((part) => module[part] !== undefined),
    ...Object.keys(module.servers ?? {}).map((name) => `servers.${name}`),
  ];
}

/** Checks each part has one owner, and each module is version 1. */
function checkOwnership(modules: ReadonlyArray<PolicyModule>): void {
  const owner = new Map<string, number>();

  for (const [index, module] of modules.entries()) {
    if (module.version !== undefined && module.version !== 1) {
      throw new Error(
        `Policy module ${index} has version ${module.version}; every module must be version 1.`,
      );
    }

    for (const part of partsOf(module)) {
      const first = owner.get(part);

      if (first !== undefined) {
        throw new Error(
          `'${part}' is defined in policy modules ${first} and ${index}: each part has one owner.`,
        );
      }

      owner.set(part, index);
    }
  }
}

export function composePolicies(modules: ReadonlyArray<PolicyModule>): PolicySpec {
  checkOwnership(modules);

  const composed: PolicySpec = {
    version: 1,
    roles: modules.find((module) => module.roles !== undefined)?.roles ?? {},
    rules: modules.find((module) => module.rules !== undefined)?.rules ?? [],
  };

  const permissions = modules.find((module) => module.permissions !== undefined)?.permissions;
  const servers = Object.fromEntries(modules.flatMap((module) => Object.entries(module.servers ?? {})));

  // Sorted, so the document (and its digest) does not depend on module order either.
  const boundaries = modules
    .flatMap((module) => module.boundaries ?? [])
    .toSorted((a, b) => canonicalJson(a).localeCompare(canonicalJson(b)));

  if (permissions !== undefined) {
    composed.permissions = permissions;
  }

  if (boundaries.length > 0) {
    composed.boundaries = boundaries;
  }

  if (Object.keys(servers).length > 0) {
    composed.servers = servers;
  }

  return composed;
}
