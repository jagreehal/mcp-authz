import { classifyInboundRequest } from '@modelcontextprotocol/server';
import type { InboundClassificationOutcome } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { decodeMcpNameHeader } from './scopes';
import type { parseChecked } from 'mcp-contract';

/** A request body as `parseChecked` read it: JSON, not yet known to be JSON-RPC. */
export type RequestBody = ReturnType<typeof parseChecked>;

export type TrustedMcpRoute = {
  kind: 'modern';
  body: RequestBody;
  /** Absent on a route derived from the body alone; nothing downstream reads it. */
  outcome?: Extract<InboundClassificationOutcome, { kind: 'modern' }>;
  method: string;
  name?: string;
};

export type UntrustedMcpRoute = {
  kind: 'legacy';
  body: RequestBody | undefined;
  outcome: Extract<InboundClassificationOutcome, { kind: 'legacy' }>;
};

export type RejectedMcpRoute = {
  kind: 'reject';
  httpStatus: number;
  code: number;
  message: string;
  data?: unknown;
  id: string | number | null;
};

export type ScopedRoute = TrustedMcpRoute | UntrustedMcpRoute | RejectedMcpRoute;

type ModernRequestRoute = TrustedMcpRoute & {
  outcome: Extract<InboundClassificationOutcome, { kind: 'modern'; messageKind: 'request' }>;
};

const NAME_SOURCE = {
  'tools/call': 'name',
  'prompts/get': 'name',
  'resources/read': 'uri',
  'tasks/get': 'taskId',
  'tasks/update': 'taskId',
  'tasks/cancel': 'taskId',
} as const;

type NameSource = (typeof NAME_SOURCE)[keyof typeof NAME_SOURCE];

const ROUTABLE_BODY = z.object({ method: z.string(), params: z.unknown().optional() });

type RoutableMessage = z.infer<typeof ROUTABLE_BODY>;

const PARAMS = z.record(z.string(), z.unknown());
const NAME = z.string();

const REQUEST_ID = z.object({ id: z.union([z.string(), z.number()]) });

/**
 * Parse and validate every routing input before it can influence OAuth scopes.
 * This mirrors the SDK's standard-header rung, including Base64 sentinel
 * decoding, but runs before bearer authorization rather than during dispatch.
 */
export function classifyScopedRequest(request: Request, body: RequestBody): ScopedRoute {
  if (request.method.toUpperCase() !== 'POST') {
    return {
      kind: 'legacy',
      body: undefined,
      outcome: { kind: 'legacy', reason: 'http-method' },
    };
  }

  const outcome = classifyInboundRequest({
    httpMethod: request.method,
    ...header(request, 'mcp-protocol-version', 'protocolVersionHeader'),
    ...header(request, 'mcp-method', 'mcpMethodHeader'),
    ...header(request, 'mcp-name', 'mcpNameHeader'),
    body,
  });

  if (outcome.kind === 'reject') {
    const rejected: RejectedMcpRoute = {
      kind: 'reject',
      httpStatus: outcome.httpStatus,
      code: outcome.code,
      message: outcome.message,
      id: requestId(body),
    };

    if (outcome.data !== undefined) {
      rejected.data = outcome.data;
    }

    return rejected;
  }

  if (outcome.kind === 'legacy') {
    return { kind: 'legacy', body, outcome };
  }

  const method = outcome.message.method;

  if (outcome.messageKind !== 'request') {
    return { kind: 'modern', body, outcome, method };
  }

  return crossCheck(request, { kind: 'modern', body, outcome, method });
}

/** A request's routing headers held against the body they describe. */
function crossCheck(request: Request, route: ModernRequestRoute): TrustedMcpRoute | RejectedMcpRoute {
  const { method } = route;
  const id = requestId(route.body);

  if (request.headers.get('mcp-method') === null) {
    return mismatch(
      {
        header: '(missing)',
        body: `the body names method ${method} but the required Mcp-Method header is absent`,
      },
      id,
    );
  }

  const source = nameSource(method);

  if (source === undefined) {
    return route;
  }

  const bodyName = nameIn(route.outcome.message, source);
  const disagreement = nameDisagreement(request.headers.get('mcp-name'), source, bodyName);

  if (disagreement !== undefined) {
    return mismatch(disagreement, id);
  }

  return bodyName === undefined ? route : { ...route, name: bodyName };
}

/** How the Mcp-Name header and the name in the body disagree, or `undefined` when they do not. */
function nameDisagreement(
  rawName: string | null,
  source: NameSource,
  bodyName: string | undefined,
): Mismatch | undefined {
  if (rawName === null) {
    return bodyName === undefined
      ? undefined
      : {
          header: '(missing)',
          body: `the body carries params.${source}="${bodyName}" but the required Mcp-Name header is absent`,
        };
  }

  const decodedName = decodeMcpNameHeader(rawName);

  if (decodedName === undefined) {
    return { header: rawName.trim(), body: 'the Mcp-Name header carries an invalid Base64 sentinel value' };
  }

  if (bodyName !== undefined && decodedName !== bodyName) {
    return {
      header: rawName.trim(),
      body: `the body carries params.${source}="${bodyName}" but the Mcp-Name header names "${decodedName}"`,
    };
  }

  return undefined;
}

function header(
  request: Request,
  name: string,
  property: 'protocolVersionHeader' | 'mcpMethodHeader' | 'mcpNameHeader',
): Partial<Record<typeof property, string>> {
  const value = request.headers.get(name);

  return value === null ? {} : { [property]: value };
}

type Mismatch = { header: string; body: string };

function mismatch(mismatch: Mismatch, id: string | number | null): RejectedMcpRoute {
  return {
    kind: 'reject',
    httpStatus: 400,
    code: -32_020,
    message: `Bad Request: the request headers and body disagree: ${mismatch.body}`,
    data: { mismatch },
    id,
  };
}

function nameSource(method: string): NameSource | undefined {
  return isNamedMethod(method) ? NAME_SOURCE[method] : undefined;
}

function isNamedMethod(method: string): method is keyof typeof NAME_SOURCE {
  return Object.hasOwn(NAME_SOURCE, method);
}

function nameIn(message: RoutableMessage, source: NameSource): string | undefined {
  const params = PARAMS.safeParse(message.params);
  const name = NAME.safeParse(params.success ? params.data[source] : undefined);

  return name.success ? name.data : undefined;
}

/** The JSON-RPC id a body carries, or `null` when it carries none a reply could echo. */
export function requestId(body: RequestBody): string | number | null {
  const parsed = REQUEST_ID.safeParse(body);

  return parsed.success ? parsed.data.id : null;
}

/**
 * The route a JSON-RPC body names, ignoring headers entirely.
 *
 * For a request that carries no trustworthy 2026 routing headers there is
 * nothing to cross-check, and the choice is between reading the body and
 * refusing to say what the request does. A caller that has to price every
 * capability it forwards needs the former: the body is the only claim the
 * upstream will act on, so it is the claim to authorize against.
 */
export function routeFromBody(body: RequestBody): TrustedMcpRoute | undefined {
  const parsed = ROUTABLE_BODY.safeParse(body);

  if (!parsed.success) {
    return undefined;
  }

  const { method } = parsed.data;
  const source = nameSource(method);
  const name = source === undefined ? undefined : nameIn(parsed.data, source);
  const route: TrustedMcpRoute = { kind: 'modern', body, method };

  if (name !== undefined) {
    route.name = name;
  }

  return route;
}
