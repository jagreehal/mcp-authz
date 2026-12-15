import { hasDuplicateKey } from 'mcp-contract';
import type { ParsedJson } from 'mcp-contract';
import { z } from 'zod';
import type { Authenticate } from './authenticate';
import type { CompiledPolicy } from './compile';
import { answerOf, forwarded, MESSAGE, parsed, SEPARATOR, splitWire } from './portal-wire';
import type { Edge, Message } from './portal-wire';
import { coveringResources, uriEntry } from './resource-uris';
import type { UriEntry } from './resource-uris';

/**
 * One MCP endpoint in front of several upstreams, each behind its own proxy.
 *
 * The portal decides nothing but who is calling. It checks the caller's
 * credentials once, as the incoming request arrives, then each request it makes
 * goes through the proxy for the server it reaches, vouched for as that caller,
 * and the proxy prices the capability and holds the upstream to its contract. What the portal adds is naming: a tool
 * `list_clients` on `payments` is `payments__list_clients` on the wire, so
 * two servers can each have a `search` and a caller can tell them apart. `.`
 * is avoided because some clients allow only `[A-Za-z0-9_-]{1,64}`.
 *
 * A server that fails is left out of a listing rather than failing it, so one
 * upstream down does not take the others with it.
 */

export type Handler = (request: Request) => Promise<Response>;

export type PortalOptions = {
  /** Each server's proxy, by the name the policy gives it. */
  servers: Readonly<Record<string, Handler>>;
  /** The policy the proxies serve: it says which server a resource URI belongs to. */
  compiled: Pick<CompiledPolicy, 'servers'>;
  /**
   * The check each incoming request gets, once: the proxies' own, from
   * `authenticatorFor` with the options they share. Checking at each proxy
   * instead would accept one DPoP proof once per server.
   */
  authenticate: Authenticate;
  /** Told when a server is left out of a listing, and why. */
  onServerError?: (server: string, reason: string) => void;
  /** `serverInfo.name` in `server/discover`. Defaults to `mcp-authz-portal`. */
  name?: string;
};

const REQUEST = z.object({ method: z.string() }).loose();
const PARAMS = z.object({ name: z.string().optional(), uri: z.string().optional() }).loose();
const LISTING = z.object({ nextCursor: z.string().optional() }).loose();
const NAMED = z.object({ name: z.string() }).loose();
const ITEMS = z.array(z.unknown());

/** One request as the portal read it: the message, and the method it was checked to name. */
type Call = Edge & { message: Message; method: string; id: ParsedJson };

const LISTED = {
  'tools/list': { key: 'tools', prefixed: true },
  'prompts/list': { key: 'prompts', prefixed: true },
  'resources/list': { key: 'resources', prefixed: false },
  'resources/templates/list': { key: 'resourceTemplates', prefixed: false },
  'skills/list': { key: 'skills', prefixed: false },
} as const;

const LISTING_METHOD = z.enum([
  'tools/list',
  'prompts/list',
  'resources/list',
  'resources/templates/list',
  'skills/list',
]);

type Listed = (typeof LISTED)[keyof typeof LISTED];

/** Listing pages followed per server before the rest is left out, so an upstream cannot hold a listing open. */
const MAX_PAGES = 50;

function rpcError(id: ParsedJson, code: number, message: string): Response {
  return Response.json(
    { jsonrpc: '2.0', id, error: { code, message } },
    { status: code === -32_700 ? 400 : 200 },
  );
}

/** The result in a response, when it carries one that is an object. */
async function resultOf(response: Response): Promise<Message | undefined> {
  return MESSAGE.safeParse((await answerOf(response)).result).data;
}

/** The options, the proxy that answers for all of them, and each server's resources as matchers built once. */
type Portal = PortalOptions & { first: Handler; resources: ReadonlyMap<string, ReadonlyArray<UriEntry>> };

/** One server's answer, or nothing when its proxy threw: a server that is down is left out, not fatal. */
async function ask(portal: Portal, server: string, request: Request): Promise<Response | undefined> {
  try {
    return await portal.servers[server]?.(request);
  } catch (error) {
    portal.onServerError?.(server, error instanceof Error ? error.message : String(error));

    return undefined;
  }
}

/** A page of a listing, and the rest of the result it came in (`ttlMs`, `_meta`…). */
type Page =
  { ok: true; items: Array<ParsedJson>; rest: Message; next?: string } | { ok: false; reason: string };

// A number arrives as the raw text it was sent as (parseVerbatim), so it is read through that text.
const TTL = z.object({ ttlMs: z.custom<ParsedJson>().optional() }).loose();

function ttlOf(rest: Message): number {
  const ttl = Number(JSON.stringify(TTL.parse(rest).ttlMs ?? 0));

  return Number.isFinite(ttl) && ttl > 0 ? ttl : 0;
}

/** A listing result as a page: its items, and the cursor to the next, if any. */
function pageFrom(result: Message | undefined, listed: Listed): Page {
  const items = ITEMS.safeParse(result?.[listed.key]).data;

  if (result === undefined || items === undefined) {
    return { ok: false, reason: 'answered something that is not a listing' };
  }

  const { [listed.key]: _items, nextCursor: _cursor, ...rest } = result;
  const listing = LISTING.safeParse(result);

  if (!listing.success) {
    return { ok: false, reason: 'answered a listing whose nextCursor is not a string' };
  }

  const page: Page = { ok: true, items: items.flatMap((item) => MESSAGE.safeParse(item).data ?? []), rest };
  const next = listing.data.nextCursor;

  return next === undefined ? page : { ...page, next };
}

/** One page of one server's listing. */
async function pageOf(
  portal: Portal,
  call: Call,
  at: { server: string; listed: Listed; cursor?: string },
): Promise<Page> {
  const params = MESSAGE.parse(call.message['params'] ?? {});

  const body = {
    ...call.message,
    params: at.cursor === undefined ? params : { ...params, cursor: at.cursor },
  };

  const response = await ask(portal, at.server, forwarded(call, body));

  if (response === undefined || !response.ok) {
    return { ok: false, reason: `answered ${response?.status ?? 'nothing'}` };
  }

  return pageFrom(await resultOf(response), at.listed);
}

/** Every page of one server's listing, or why it was left out. */
async function listAll(portal: Portal, call: Call, at: { server: string; listed: Listed }): Promise<Page> {
  const items: Array<ParsedJson> = [];
  let rest: Message = {};
  let cursor: string | undefined;

  for (let count = 0; count < MAX_PAGES; count += 1) {
    const page = await pageOf(portal, call, cursor === undefined ? at : { ...at, cursor });

    if (!page.ok) {
      return page;
    }

    rest = count === 0 ? page.rest : rest;
    items.push(...page.items);
    cursor = page.next;

    if (cursor === undefined) {
      return { ok: true, items, rest };
    }
  }

  // Half a listing would read as the whole of it: a server with more pages is left out, and says so.
  return { ok: false, reason: `listed more than ${MAX_PAGES} pages` };
}

function prefixed(server: string, item: ParsedJson): ParsedJson {
  const entry = NAMED.safeParse(item).data;

  return entry === undefined ? item : { ...MESSAGE.parse(item), name: `${server}${SEPARATOR}${entry.name}` };
}

async function listing(portal: Portal, call: Call, listed: Listed): Promise<Response> {
  const servers = Object.keys(portal.servers);
  const pages = await Promise.all(servers.map((server) => listAll(portal, call, { server, listed })));

  const merged = servers.flatMap((server, index) => {
    const page = pages[index];

    if (page?.ok !== true) {
      portal.onServerError?.(server, page?.reason ?? 'did not answer');

      return [];
    }

    return listed.prefixed ? page.items.map((item) => prefixed(server, item)) : page.items;
  });

  if (pages.every((page) => !page.ok)) {
    // Nobody answered: the first proxy's refusal (a 401 with its challenge, say) is the honest answer.
    return portal.first(forwarded(call, call.message));
  }

  const answered = pages.flatMap((page) => (page.ok ? [page.rest] : []));
  // Cached no longer than the server that allows least, and for this caller only: it is their view.
  const ttlMs = Math.min(...answered.map((rest) => ttlOf(rest)));

  return Response.json(
    {
      jsonrpc: '2.0',
      id: call.id,
      // Every page of every server is in it, so the listing is complete.
      result: { ...answered[0], resultType: 'complete', cacheScope: 'private', ttlMs, [listed.key]: merged },
    },
    { headers: { 'Cache-Control': 'private, no-store' } },
  );
}

async function discover(portal: Portal, call: Call): Promise<Response> {
  const servers = Object.keys(portal.servers);

  const answers = await Promise.all(
    servers.map(async (server) => {
      const response = await ask(portal, server, forwarded(call, call.message));

      return response?.ok === true ? resultOf(response) : undefined;
    }),
  );

  const base = answers.find((answer) => answer !== undefined);

  if (base === undefined) {
    return portal.first(forwarded(call, call.message));
  }

  const instructions = servers.flatMap((server, index) => {
    const text = z.string().safeParse(answers[index]?.['instructions']).data;

    return text === undefined || text === '' ? [] : [`## ${server}\n\n${text}`];
  });

  return Response.json({
    jsonrpc: '2.0',
    id: call.id,
    result: {
      ...base,
      serverInfo: { name: portal.name ?? 'mcp-authz-portal', version: '1.0.0' },
      instructions: instructions.join('\n\n'),
    },
  });
}

/** A tool call or prompt to its server's proxy, under the name that server knows it by. */
async function byName(portal: Portal, call: Call): Promise<Response> {
  const params = MESSAGE.parse(call.message['params'] ?? {});
  const wire = PARAMS.parse(params).name ?? '';
  const { server, name } = splitWire(wire);
  const handler = portal.servers[server];

  if (handler === undefined) {
    return rpcError(call.id, -32_602, `'${wire}' names no server here: capabilities are <server>__<name>.`);
  }

  return handler(forwarded(call, { ...call.message, params: { ...params, name } }, name));
}

/** The servers whose contract records a resource or template covering this URI. */
function serversFor(portal: Portal, uri: string): Array<string> {
  return Object.keys(portal.servers).filter(
    (server) => coveringResources(portal.resources.get(server) ?? [], uri).length > 0,
  );
}

/** A URI goes to the one server that records it. Two claiming it is refused: neither can be trusted over the other. */
async function byUri(portal: Portal, call: Call, uris: ReadonlyArray<string>): Promise<Response> {
  return toOwner(portal, call, {
    asked: uris,
    owners: uris.flatMap((uri) => serversFor(portal, uri)),
    // A read names its URI in Mcp-Name; a skill, a folder, a completion or a subscription names none.
    name: call.method === 'resources/read' ? uris[0] : undefined,
  });
}

/** The one server that owns everything a request names, or a refusal that says why there is not one. */
async function toOwner(
  portal: Portal,
  call: Call,
  {
    asked,
    owners,
    name,
  }: { asked: ReadonlyArray<string>; owners: ReadonlyArray<string>; name: string | undefined },
): Promise<Response> {
  const servers = [...new Set(owners)];
  const handler = servers.length === 1 ? portal.servers[servers[0] ?? ''] : undefined;

  if (handler === undefined) {
    const why =
      servers.length === 0 ? 'no server here records it' : `it is recorded by ${servers.join(' and ')}`;

    return rpcError(call.id, -32_602, `Refused ${asked.join(', ')}: ${why}.`);
  }

  return handler(forwarded(call, call.message, name));
}

const TASK = z.object({ taskId: z.string() }).loose();

/**
 * The server that started a task for this caller. Each proxy answers only
 * for the tasks its caller started on it, so the one that answers `tasks/get`
 * is the owner; the others refuse without asking their upstream.
 */
async function taskOwner(portal: Portal, call: Call, taskId: string): Promise<string | undefined> {
  const probe = { jsonrpc: '2.0', id: call.id, method: 'tasks/get', params: { taskId } };
  const servers = Object.keys(portal.servers);

  const answers = await Promise.all(
    servers.map(async (server) => {
      const response = await ask(portal, server, forwarded(call, probe, taskId));

      return response?.ok === true && (await resultOf(response)) !== undefined;
    }),
  );

  return servers.find((_server, index) => answers[index] === true);
}

/** A request about tasks, and the resources it subscribes to, to the one server that holds them all. */
async function byTask(
  portal: Portal,
  call: Call,
  { taskIds, uris }: { taskIds: ReadonlyArray<string>; uris: ReadonlyArray<string> },
): Promise<Response> {
  const tasks = await Promise.all(taskIds.map((taskId) => taskOwner(portal, call, taskId)));

  if (tasks.includes(undefined)) {
    return rpcError(
      call.id,
      -32_602,
      `Invalid params: no task '${taskIds[tasks.indexOf(undefined)] ?? ''}'.`,
    );
  }

  return toOwner(portal, call, {
    asked: [...taskIds, ...uris],
    owners: [...tasks.flatMap((owner) => owner ?? []), ...uris.flatMap((uri) => serversFor(portal, uri))],
    name: call.method.startsWith('tasks/') ? taskIds[0] : undefined,
  });
}

const COMPLETION = z
  .object({ ref: z.object({ type: z.string(), name: z.string().optional(), uri: z.string().optional() }) })
  .loose();

const SUBSCRIPTION = z
  .object({
    notifications: z
      .object({
        resourceSubscriptions: z.array(z.string()).optional(),
        taskIds: z.array(z.string()).optional(),
      })
      .loose()
      .optional(),
  })
  .loose();

/** A prompt completion names its prompt inside `ref`, so the name is rewritten there. */
async function completion(portal: Portal, call: Call): Promise<Response> {
  const { ref } = COMPLETION.parse(call.message['params'] ?? {});

  if (ref.type !== 'ref/prompt') {
    return byUri(portal, call, [ref.uri ?? '']);
  }

  const { server, name } = splitWire(ref.name ?? '');
  const handler = portal.servers[server];
  const params = MESSAGE.parse(call.message['params']);

  return handler === undefined
    ? rpcError(call.id, -32_602, `'${ref.name ?? ''}' names no server here.`)
    : handler(
        forwarded(call, {
          ...call.message,
          params: { ...params, ref: { ...MESSAGE.parse(params['ref']), name } },
        }),
      );
}

/** Delivered to every server: a cancellation or progress note names a request only one of them holds. */
async function broadcast(portal: Portal, call: Call): Promise<Response> {
  await Promise.all(
    Object.keys(portal.servers).map((server) => ask(portal, server, forwarded(call, call.message))),
  );

  return new Response(null, { status: 202 });
}

type Route = (portal: Portal, call: Call) => Promise<Response>;

const byParamUri: Route = (portal, call) =>
  byUri(portal, call, [PARAMS.parse(call.message['params'] ?? {}).uri ?? '']);

const byTaskId: Route = (portal, call) =>
  byTask(portal, call, { taskIds: [TASK.parse(call.message['params'] ?? {}).taskId], uris: [] });

const listen: Route = (portal, call) => {
  const { notifications } = SUBSCRIPTION.parse(call.message['params'] ?? {});
  const uris = notifications?.resourceSubscriptions ?? [];
  const taskIds = notifications?.taskIds ?? [];

  return taskIds.length === 0 ? byUri(portal, call, uris) : byTask(portal, call, { taskIds, uris });
};

/** Where each method goes, besides listings and notifications. */
const ROUTES = new Map<string, Route>([
  ['server/discover', discover],
  ['tools/call', byName],
  ['prompts/get', byName],
  ['resources/read', byParamUri],
  ['resources/directory/read', byParamUri],
  ['skills/get', byParamUri],
  ['tasks/get', byTaskId],
  ['tasks/update', byTaskId],
  ['tasks/cancel', byTaskId],
  ['completion/complete', completion],
  ['subscriptions/listen', listen],
]);

function route(portal: Portal, call: Call): Promise<Response> {
  const listed = LISTING_METHOD.safeParse(call.method);

  if (listed.success) {
    return listing(portal, call, LISTED[listed.data]);
  }

  const routed = ROUTES.get(call.method);

  if (routed !== undefined) {
    return routed(portal, call);
  }

  return call.method.startsWith('notifications/')
    ? broadcast(portal, call)
    : portal.first(forwarded(call, call.message));
}

export function createPortal(options: PortalOptions): Handler {
  const first = Object.values(options.servers)[0];

  if (first === undefined) {
    throw new Error('createPortal needs at least one server.');
  }

  const unknown = Object.keys(options.servers).filter((server) => !options.compiled.servers.has(server));

  if (unknown.length > 0) {
    throw new Error(
      `The policy prices nothing on ${unknown.join(', ')}: a portal serves only what the policy names.`,
    );
  }

  const resources = new Map(
    Object.keys(options.servers).map((server) => [
      server,
      [...(options.compiled.servers.get(server)?.capabilities.values() ?? [])].flatMap(
        (capability) => uriEntry(capability) ?? [],
      ),
    ]),
  );

  const portal: Portal = { ...options, first, resources };

  return async (request) => {
    // Discovery, metadata and health are the same for every server: one proxy answers them.
    if (request.method !== 'POST') {
      return first(request);
    }

    const auth = await options.authenticate(request);

    if (auth instanceof Response) {
      return auth;
    }

    const text = await request.text();

    // Re-serialized, a repeated key would vanish; the proxy behind would never see what was sent.
    if (hasDuplicateKey(text)) {
      return rpcError(null, -32_600, 'A message that repeats a key reads differently in different parsers.');
    }

    const message = MESSAGE.safeParse(parsed(text)).data;
    const named = REQUEST.safeParse(message);

    if (message === undefined || !named.success) {
      return rpcError(null, -32_700, 'The portal reads one JSON-RPC request per message.');
    }

    return route(portal, { request, auth, message, method: named.data.method, id: message['id'] ?? null });
  };
}
