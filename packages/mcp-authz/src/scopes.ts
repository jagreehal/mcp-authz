import { z } from 'zod';

/**
 * Helpers for deriving required OAuth scopes from Streamable HTTP headers
 * (SEP-2243). Use with `createMcpFetch({ scopesForRequest })`.
 */

export type ScopeRequirement = string | ReadonlyArray<string>;

export type ToolScopeMap = Readonly<Record<string, ScopeRequirement>>;

export type CapabilityScopeMap = ToolScopeMap;

const SCOPE_REQUIREMENT = z.union([z.string(), z.array(z.string())]);

const BASE64_SENTINEL = /^=\?base64\?([A-Za-z0-9+/]*(?:={0,2}))\?=$/;
const CANONICAL_BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/**
 * Tools use their bare name (or `tool:name`); prompts use `prompt:name`; and
 * resources use `resource:<uri>`. Everything else needs only the baseline.
 */
export function scopesFromMcpHeaders(
  request: Request,
  toolScopes: ToolScopeMap,
  baseline = 'mcp',
): Array<string> {
  const method = request.headers.get('mcp-method');
  const rawName = request.headers.get('mcp-name');
  const name = rawName === null ? undefined : decodeMcpNameHeader(rawName);

  return scopesForCapability({ method: method ?? undefined, name }, toolScopes, baseline);
}

/** Select scopes from an already validated MCP method/name pair. */
export function scopesForCapability(
  { method, name }: { method?: string; name?: string },
  capabilityScopes: CapabilityScopeMap,
  baseline = 'mcp',
): Array<string> {
  if (name === undefined || name === '') {
    return [baseline];
  }

  const key = capabilityKey(method, name, capabilityScopes);
  const required = (key === undefined ? undefined : configured(capabilityScopes, key)) ?? baseline;

  return [required].flat();
}

/** The map key a capability is priced under, or `undefined` for a method that names none. */
function capabilityKey(
  method: string | undefined,
  name: string,
  capabilityScopes: CapabilityScopeMap,
): string | undefined {
  switch (method) {
    case 'tools/call': {
      return configured(capabilityScopes, name) === undefined ? `tool:${name}` : name;
    }

    case 'prompts/get': {
      return `prompt:${name}`;
    }

    case 'resources/read': {
      return `resource:${name}`;
    }

    case 'skills/get': {
      return `skill:${name}`;
    }

    default: {
      return undefined;
    }
  }
}

/**
 * What the map actually says about this capability, and nothing it inherited.
 *
 * A capability may be named anything the server likes, `__proto__` included,
 * and a plain `map[name]` answers that one with `Object.prototype` — which is
 * not `undefined`, so it reads as a configured scope, and then is not a string
 * or a list either. Own properties only, and only values that are one of the
 * two shapes a scope can take.
 */
function configured(
  capabilityScopes: CapabilityScopeMap,
  key: string,
): string | ReadonlyArray<string> | undefined {
  if (!Object.hasOwn(capabilityScopes, key)) {
    return undefined;
  }

  return SCOPE_REQUIREMENT.safeParse(capabilityScopes[key]).data;
}

/** Decode SEP-2243's optional Base64 sentinel without accepting non-canonical input. */
export function decodeMcpNameHeader(value: string): string | undefined {
  const normalized = value.trim();

  if (!normalized.startsWith('=?base64?') || !normalized.endsWith('?=')) {
    return normalized;
  }

  const match = BASE64_SENTINEL.exec(normalized);
  const encoded = match?.[1];

  if (encoded === undefined || !CANONICAL_BASE64.test(encoded)) {
    return undefined;
  }

  try {
    const binary = atob(encoded);
    const bytes = Uint8Array.from(binary, (character) => character.codePointAt(0) ?? 0);

    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return undefined;
  }
}
