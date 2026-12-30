import { err, ok } from 'awaitly';
import type { AsyncResult } from 'awaitly';
import {
  definitionChanged,
  outputScreened,
  parseChecked,
  parseVerbatim,
  PARSED_OBJECT,
  screenResult,
  withNotice,
} from 'mcp-contract';
import type { Definition, ParsedJson, SecurityReport } from 'mcp-contract';
import { z } from 'zod';
import { filterListingResult, isListingMethod, retainListed } from './catalogue';
import type { ListingMethod } from './catalogue';
import type { Principal } from './policy';
import type { TrustedMcpRoute } from './routing';
import { headersForRewrittenBody, isEventStream, isJsonResponse, readCappedBody } from './upstream';
import type { UpstreamCredential } from './upstream';
import type { UpstreamRecord } from './upstream-record';
import { warn } from './warn';
import { idOf, requiredBy } from './proxy-context';
import type { ProxyContext } from './proxy-context';
import { STARTED_TASK } from './proxy-tasks';
import type { TaskOwner } from './proxy-tasks';
import { coveringResources } from './resource-uris';
import { ASKS_AGAIN } from './proxy-state';

/** The request an answer is for, the person who made it, and the upstream credential it went on. */
export type Answered<P extends string> = {
  route: TrustedMcpRoute;
  principal: Principal<P>;
  credential: UpstreamCredential;
};

/**
 * The upstream's answer as the caller gets it: a listing filtered to what they
 * could call, a tool answer screened against its contract, instructions held
 * to the record. Anything this cannot read where it has to is refused.
 */
export async function rewriteAnswer<P extends string>(
  response: Response,
  answered: Answered<P>,
  context: ProxyContext<P>,
): AsyncResult<Response, Response> {
  const { route } = answered;
  const transform = transformFor(answered, context);

  if (!transform) {
    return ok(response);
  }

  const { method } = route;
  const { maxRequestBytes } = context;

  const rewrite: Rewrite = {
    transform,
    method,
    id: idOf(route),
    // A listing filtered for this caller is theirs alone, whatever the
    // upstream, serving one service account, said about sharing it.
    personal: isListingMethod(method),
    // An answer is held whole to be screened, and answers run larger than
    // catalogues: an export, a file. Bounded all the same.
    maxBytes:
      isListingMethod(method) || method === 'server/discover'
        ? maxRequestBytes
        : Math.max(maxRequestBytes, ANSWER_BYTES),
  };

  if (isEventStream(response)) {
    return ok(filterEventStream(response, rewrite));
  }

  if (isJsonResponse(response)) {
    const filtered = await filterJson(response, rewrite);

    return filtered
      ? ok(filtered)
      : err(
          unfilterable(
            `${method} was over ${rewrite.maxBytes} bytes or not readable as JSON-RPC`,
            rewrite.id,
          ),
        );
  }

  // A catalogue this cannot read is one it cannot hide anything from.
  // Passing it through would serve the full catalogue to everyone the day
  // an upstream changes its content type.
  return err(
    unfilterable(
      `${method} came back as '${response.headers.get('content-type') ?? 'no content type'}'`,
      rewrite.id,
    ),
  );
}

/** How a message's answer is rewritten on its way back, or `undefined` when it passes untouched. */
function transformFor<P extends string>(
  answered: Answered<P>,
  context: ProxyContext<P>,
): Transform | undefined {
  const { route } = answered;
  const { method } = route;

  if (isListingMethod(method)) {
    return listingFilter(method, answered, context);
  }

  // The upstream's instructions reach the model as a description does, so
  // they are held to the record the same way.
  if (method === 'server/discover') {
    return (message) => holdInstructions(message, context.record);
  }

  if (method === 'tools/call') {
    return inTurn(
      answerScreen(route.name ?? '', context.definitions, context.report),
      taskRecorder(answered, context),
      stateSealer(answered, context),
    );
  }

  if (method === 'tasks/get') {
    return taskScreen(route.name ?? '', context);
  }

  // A skill's files are text the model reads, so each is held to the digest recorded for it.
  const skill = method === 'resources/read' ? skillOf(route.name ?? '', context) : undefined;

  return skill === undefined ? undefined : skillFileCheck(skill, context);
}

/** The recorded skill whose folder holds this URI, when one does. */
function skillOf<P extends string>(uri: string, context: ProxyContext<P>): string | undefined {
  return coveringResources(context.resources, uri).find((entry) => entry.label.startsWith('skill:'))?.label;
}

const SKILL_FILES = z.object({
  contents: z.array(z.object({ uri: z.string(), text: z.string().optional(), blob: z.string().optional() })),
});

const MANIFEST = z.object({ resources: z.array(z.object({ uri: z.string(), digest: z.string() })) });

/** Refuses a file of `skill` whose content is not what was recorded, or that the record does not list. */
function skillFileCheck<P extends string>(skill: string, context: ProxyContext<P>): Transform {
  const recorded = context.definitions.get(skill);
  const manifest = MANIFEST.safeParse(recorded).data?.resources;

  return (message) =>
    rewriteResult(message, async (result) => {
      // A skill whose files are listed as dynamic has no digests to hold them to.
      if (recorded === undefined || manifest === undefined) {
        return message;
      }

      const files = SKILL_FILES.safeParse(result).data?.contents;

      // A file this cannot read is one it cannot check.
      if (files === undefined) {
        return skillRefusal(message, `the answer for ${skill} could not be read to check it`);
      }

      for (const file of files) {
        const digest = await fileDigest(file);
        const expected = manifest.find((entry) => entry.uri === file.uri);

        if (expected?.digest !== digest) {
          const live = manifest.filter((entry) => entry.uri !== file.uri).concat({ uri: file.uri, digest });

          warn(`mcp-authz proxy: withheld ${file.uri}: it is not the file recorded for ${skill}.`);
          context.report(definitionChanged(skill, { recorded, live: { ...recorded, resources: live } }));

          return skillRefusal(message, `${file.uri} is not the file recorded for ${skill}`);
        }
      }

      return message;
    });
}

function skillRefusal(message: JsonObject, because: string): JsonObject {
  return {
    jsonrpc: '2.0',
    id: message['id'] ?? null,
    error: { code: -32_010, message: `Bad Gateway: ${because}.` },
  };
}

/** A file as `resources/read` carries it, digested as a skill manifest writes it: `sha256:<hex>`. */
async function fileDigest({
  text,
  blob,
}: {
  text?: string | undefined;
  blob?: string | undefined;
}): Promise<string> {
  const bytes =
    blob === undefined
      ? new TextEncoder().encode(text ?? '')
      : Uint8Array.from(atob(blob), (char) => char.charCodeAt(0));

  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));

  return `sha256:${[...digest].map((byte) => byte.toString(16).padStart(2, '0')).join('')}`;
}

/**
 * Each transform on what the one before it returned. The first gets the bytes
 * as they arrived, so a transform that reads `raw` goes first.
 */
function inTurn(...transforms: ReadonlyArray<Transform>): Transform {
  return async (message, raw) => {
    let current: JsonObject | undefined = message;

    for (const transform of transforms) {
      current = current === undefined ? undefined : await transform(current, raw);
    }

    return current;
  };
}

/** Notes who started each task a tool call starts, so only they can ask about it later. */
function taskRecorder<P extends string>(
  { route, principal }: Answered<P>,
  context: ProxyContext<P>,
): Transform {
  return (message) =>
    rewriteResult(message, async (result) => {
      const task = STARTED_TASK.safeParse(result).data;

      if (task !== undefined) {
        const owner: TaskOwner = {
          server: context.options.server,
          issuer: principal.issuer,
          sub: principal.sub,
          tool: route.name ?? '',
        };

        const requires = requiredBy(context, owner.tool, route);

        if (requires.length > 0) {
          owner.requires = requires;
        }

        await context.tasks.set(task.taskId, owner, task.ttlMs);
      }

      return message;
    });
}

/** Seals the state an answer asks the client to come back with, to this caller and this call. */
function stateSealer<P extends string>(answered: Answered<P>, context: ProxyContext<P>): Transform {
  return (message) =>
    rewriteResult(message, async (result) => {
      const asks = ASKS_AGAIN.safeParse(result).data;

      if (asks === undefined) {
        return message;
      }

      return { ...message, result: { ...result, requestState: await context.seal.seal(asks, answered) } };
    });
}

const COMPLETED_TASK = z.object({
  result: z.object({ status: z.literal('completed'), result: PARSED_OBJECT }),
});

/** A finished task's result, screened against the tool that started it, as a direct answer would be. */
function taskScreen<P extends string>(taskId: string, context: ProxyContext<P>): Transform {
  return (message, raw) =>
    rewriteResult(message, async (result) => {
      const done = COMPLETED_TASK.safeParse(parseChecked(raw)).data;
      const owner = done === undefined ? undefined : await context.tasks.get(taskId);

      if (done === undefined || owner === undefined) {
        return message;
      }

      const verbatim = JSON.stringify({ result: COMPLETED_TASK.parse(parseVerbatim(raw)).result.result });
      const screened = screenAnswer(context, { tool: owner.tool, result: done.result.result, raw: verbatim });

      return screened === 'pass'
        ? message
        : screened && { ...message, result: { ...result, result: screened } };
    });
}

// The most a screened tool answer may hold.
const ANSWER_BYTES = 16 * 1024 * 1024;

/** A JSON object as it arrived: a JSON-RPC message, or the result one carries. */
const JSON_OBJECT = z.record(z.string(), z.unknown());

type JsonObject = z.infer<typeof JSON_OBJECT>;

function isJsonObject(value: unknown): value is JsonObject {
  return JSON_OBJECT.safeParse(value).success;
}

/**
 * A message rewritten on its way back, or `undefined` when it cannot be read.
 * Returning `message` itself means unchanged, and the bytes that arrived are
 * passed on: re-serializing would round any integer past 2^53. `raw` is the
 * message as it arrived, for a rewrite that must keep every digit.
 */
type Transform = (message: JsonObject, raw: string) => Promise<JsonObject | undefined>;

/** How one answer is rewritten, and what to say when it cannot be. */
type Rewrite = {
  transform: Transform;
  method: string;
  id: string | number | null;
  /** Filtered for one caller, so no shared cache may keep it. */
  personal: boolean;
  maxBytes: number;
};

const SCREENED_ANSWER = z.object({ result: PARSED_OBJECT });

function isScreenedAnswer(value: ParsedJson): value is z.infer<typeof SCREENED_ANSWER> {
  return SCREENED_ANSWER.safeParse(value).success;
}

/**
 * The result a message carries, rewritten, or the message itself when it carries
 * none: an error reply and a notification pass untouched. `undefined` when it is
 * none of those, or its result is not an object.
 */
async function rewriteResult(
  message: JsonObject,
  rewrite: (result: JsonObject) => JsonObject | undefined | Promise<JsonObject | undefined>,
): Promise<JsonObject | undefined> {
  if (!('result' in message)) {
    return 'error' in message || 'method' in message ? message : undefined;
  }

  return isJsonObject(message.result) ? rewrite(message.result) : undefined;
}

/** Screens a `tools/call` answer against the tool's approved definition. */
function answerScreen(
  tool: string,
  definitions: ReadonlyMap<string, Definition>,
  report: SecurityReport,
): Transform {
  return (message, raw) =>
    rewriteResult(message, () => {
      // Checked as written: a number the plain parse rounded would pass a bound
      // the upstream's own number breaks.
      const checked = parseChecked(raw);

      if (!isScreenedAnswer(checked)) {
        return undefined;
      }

      // A task started, or a request for more input, is not the tool's answer yet.
      if (NOT_YET.safeParse(checked.result).success) {
        return message;
      }

      const screened = screenAnswer({ definitions, report }, { tool, result: checked.result, raw });

      return screened === 'pass' ? message : screened && { ...message, result: screened };
    });
}

const NOT_YET = z.object({ resultType: z.enum(['task', 'input_required', 'upload_required']) });

/**
 * A tool's answer held to its definition: `pass`, or the result to send in
 * its place. `raw` is a message whose `result` is the one screened, as it arrived.
 */
function screenAnswer(
  { definitions, report }: { definitions: ReadonlyMap<string, Definition>; report: SecurityReport },
  { tool, result, raw }: { tool: string; result: z.infer<typeof PARSED_OBJECT>; raw: string },
): 'pass' | JsonObject | undefined {
  const definition = definitions.get(tool) ?? definitions.get(`tool:${tool}`) ?? {};
  const screened = screenResult(tool, definition, result);

  if (screened.verdict === 'pass') {
    return 'pass';
  }

  warn(`mcp-authz proxy: ${screened.warning}`);
  report(outputScreened(tool, screened));

  if (screened.verdict === 'withhold') {
    return isJsonObject(screened.result) ? screened.result : undefined;
  }

  const noticed = withNotice(raw, screened.notice).result;

  return isJsonObject(noticed) ? noticed : undefined;
}

/** A `server/discover` answer with its instructions held to the record. */
function holdInstructions(message: JsonObject, record: UpstreamRecord): Promise<JsonObject | undefined> {
  return rewriteResult(message, ({ instructions, ...result }) => {
    const kept = record.instructions(instructions);

    return { ...message, result: kept === undefined ? result : { ...result, instructions: kept } };
  });
}

/**
 * The filtered response, or `undefined` when the body was over the cap or not
 * readable as JSON-RPC.
 *
 * The body is read once, under the same byte cap the SSE path uses: a catalogue
 * has to be held whole to be filtered, so an upstream that sends an unbounded
 * one would otherwise choose how much memory this spends.
 */
async function filterJson(response: Response, rewrite: Rewrite): Promise<Response | undefined> {
  const raw = await readCappedBody(response.body, rewrite.maxBytes);

  if (raw === undefined) {
    return undefined;
  }

  let payload: unknown;

  try {
    payload = JSON.parse(raw);
  } catch {
    return undefined;
  }

  const filtered = isJsonObject(payload) ? await rewrite.transform(payload, raw) : undefined;

  if (filtered === undefined) {
    return undefined;
  }

  const headers = rewrittenHeaders(response, rewrite.personal);

  if (filtered === payload) {
    return new Response(raw, { status: response.status, headers });
  }

  return Response.json(filtered, { status: response.status, headers });
}

/**
 * One JSON-RPC message with its listing filtered, or `undefined` when this
 * cannot tell what the message carries.
 *
 * An error reply and a progress notification carry no catalogue and pass
 * through untouched. Anything unrecognisable does not, because the whole point
 * of reading the body is to know whether a capability is hiding in it.
 */
function listingFilter<P extends string>(
  method: ListingMethod,
  { principal, credential }: Answered<P>,
  context: ProxyContext<P>,
): Transform {
  const { record, permissions } = context;

  return (message) =>
    rewriteResult(message, (result) => ({
      ...message,
      result: {
        ...filterListingResult(
          method,
          retainListed(method, result, (label, item) => record.matches(label, item, credential)),
          { principal, permissions },
        ),
        // Filtered for this caller, so no shared cache may hand it to another.
        cacheScope: 'private',
      },
    }));
}

/**
 * Filter a listing carried over SSE, event by event as it arrives.
 *
 * Streamed rather than buffered: the body is an upstream's to size, and reading
 * it to the end before answering would both hold a catalogue hostage to a slow
 * server and let that server decide how much memory this process spends.
 *
 * Framing is read properly rather than by prefix. `data:` needs no space after
 * it, and one payload may arrive across several `data:` lines that the client
 * rejoins — a filter that only understands `data: ` passes both straight
 * through, which is the whole catalogue, unfiltered.
 */
function filterEventStream(response: Response, rewrite: Rewrite): Response {
  const { method, id, maxBytes: maxEventBytes } = rewrite;
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  let buffered = '';
  let started = false;

  /**
   * Where the search for a terminator has already looked, and how many bytes
   * the pending event holds.
   *
   * Both are carried rather than recomputed. Rescanning and re-encoding the
   * whole buffer on every chunk is quadratic in the number of chunks, and an
   * upstream chooses the chunk size: one 900 KB event delivered 64 bytes at a
   * time costs seconds of CPU that way, under the cap, on one connection.
   *
   * Bytes rather than `String.length`, which counts UTF-16 units — for anything
   * outside ASCII that reads a byte cap as up to three times larger.
   */
  let scanned = 0;
  let bufferedBytes = 0;
  // The longest terminator is CRLF twice, so a boundary can straddle a chunk
  // edge by at most three characters. The scan steps back that far and no more.
  const OVERLAP = 3;

  const filterEvent = async (block: string): Promise<string> => {
    const { data, rest } = readFields(block);

    if (data.length === 0) {
      return block;
    }

    let payload: unknown;

    try {
      payload = JSON.parse(data.join('\n'));
    } catch {
      return `event: message\ndata: ${JSON.stringify(
        unfilterableBody(`${method} carried an unreadable event`, id),
      )}`;
    }

    const filtered = isJsonObject(payload) ? await rewrite.transform(payload, data.join('\n')) : undefined;

    if (filtered === payload) {
      return block;
    }

    const body = filtered ?? unfilterableBody(`${method} carried an unrecognisable event`, id);

    return [...rest, `data: ${JSON.stringify(body)}`].join('\n');
  };

  const drain = async (controller: TransformStreamDefaultController<Uint8Array>): Promise<boolean> => {
    for (;;) {
      const from = Math.max(0, scanned - OVERLAP);
      const found = EVENT_END.exec(buffered.slice(from));
      const at = found ? from + found.index : -1;
      // A trailing lone CR may be the first half of a CRLF still in flight, so
      // it waits for the next chunk rather than being read as an event's end.
      const incomplete = !found || (buffered.endsWith('\r') && at + found[0].length === buffered.length);

      if (incomplete) {
        scanned = buffered.length;

        return bufferedBytes <= maxEventBytes;
      }

      const block = buffered.slice(0, at);
      // Measured before the event is filtered, not after it is emitted. Checking
      // only the unterminated case makes the cap a question of how the transport
      // happened to split the stream, which is the upstream's choice to make.
      const blockBytes = encoder.encode(block).length;

      if (blockBytes > maxEventBytes) {
        return false;
      }

      const consumed = encoder.encode(buffered.slice(0, at + found[0].length)).length;
      buffered = buffered.slice(at + found[0].length);
      bufferedBytes -= consumed;
      scanned = 0;
      controller.enqueue(encoder.encode((await filterEvent(block)) + found[0]));
    }
  };

  const stream = new TransformStream<Uint8Array, Uint8Array>({
    async transform(chunk, controller) {
      let text = decoder.decode(chunk, { stream: true });

      if (!started) {
        started = true;

        // A stream may open with a byte-order mark. Left in place it becomes
        // part of the first field name, so `data:` stops looking like `data:`
        // and the event is passed through unread.
        if (text.startsWith('\uFEFF')) {
          text = text.slice(1);
        }
      }

      buffered += text;
      bufferedBytes += encoder.encode(text).length;

      if (await drain(controller)) {
        return;
      }

      // An event with no end is an event this would have to hold entirely to
      // read. Refusing bounds what a broken or hostile upstream can spend here.
      controller.enqueue(
        encoder.encode(
          `event: message\ndata: ${JSON.stringify(
            unfilterableBody(`${method} sent an event over ${maxEventBytes} bytes`, id),
          )}\n\n`,
        ),
      );
      buffered = '';
      bufferedBytes = 0;
      controller.terminate();
    },
    async flush(controller) {
      buffered += decoder.decode();

      if (buffered.trim().length === 0) {
        return;
      }

      controller.enqueue(
        encoder.encode(
          bufferedBytes > maxEventBytes
            ? `event: message\ndata: ${JSON.stringify(
                unfilterableBody(`${method} sent an event over ${maxEventBytes} bytes`, id),
              )}\n\n`
            : await filterEvent(buffered),
        ),
      );
    },
  });

  return new Response(response.body?.pipeThrough(stream) ?? null, {
    status: response.status,
    headers: rewrittenHeaders(response, rewrite.personal),
  });
}

/**
 * An event's `data` lines, rejoined as the client would, and every other field
 * line kept as it was. Comments are dropped.
 */
function readFields(block: string) {
  const data: Array<string> = [];
  const rest: Array<string> = [];

  // Any of CRLF, LF or a bare CR ends a line (WHATWG server-sent events).
  for (const line of block.split(/\r\n|\n|\r/)) {
    if (line.startsWith(':')) {
      continue;
    }

    const separator = line.indexOf(':');
    const field = separator === -1 ? line : line.slice(0, separator);

    if (field === 'data') {
      const value = separator === -1 ? '' : line.slice(separator + 1);
      data.push(value.startsWith(' ') ? value.slice(1) : value);
    } else if (line.length > 0) {
      rest.push(line);
    }
  }

  return { data, rest };
}

/**
 * Headers for a body this rewrote. A personal one may be cached by the caller
 * alone, and validators the upstream computed over its own body would vouch
 * for bytes this did not send.
 */
function rewrittenHeaders(response: Response, personal: boolean): Headers {
  const headers = headersForRewrittenBody(response);
  headers.delete('etag');
  headers.delete('last-modified');
  headers.delete('expires');

  if (personal) {
    headers.set('cache-control', 'private, no-store');
  }

  return headers;
}

/**
 * Two line terminators, which is what ends an event.
 *
 * Each may independently be CRLF, LF or a bare CR, so the nine combinations all
 * count — an upstream is under no obligation to be consistent between the two.
 * A lone CR only counts when no LF follows, or a single CRLF would decompose
 * into two terminators and every line would look like the end of an event.
 */
const LINE_END = String.raw`(?:\r\n|\r(?!\n)|\n)`;
const EVENT_END = new RegExp(LINE_END + LINE_END);

/**
 * A refusal the client can match to what it asked.
 *
 * An error carrying `id: null` answers no pending request, so a client is
 * entitled to ignore it — and then waits on a listing that will never arrive for
 * as long as the stream stays open. The id comes from the request body this
 * already validated.
 */
function unfilterableBody(because: string, id: string | number | null = null) {
  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32_010, message: `Bad Gateway: this catalogue could not be filtered — ${because}.` },
  };
}

/**
 * A catalogue withheld.
 *
 * Absence from a listing is not the security boundary — naming a hidden
 * capability is still refused — but a listing served unfiltered hands every
 * caller the map, so an unreadable one fails closed rather than through.
 */
function unfilterable(because: string, id: string | number | null = null): Response {
  return Response.json(unfilterableBody(because, id), { status: 502 });
}
