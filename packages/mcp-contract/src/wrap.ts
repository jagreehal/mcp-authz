import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as sleep } from 'node:timers/promises';
import type { Readable, Writable } from 'node:stream';
import { pathToFileURL } from 'node:url';
import { z } from 'zod';
import type { init } from 'autotel';
import { canonical, changedFields, definitionOf, INSTRUCTIONS, isJson } from './definitions';
import type { Definition, ListedItem } from './definitions';
import { createOtelSecuritySink } from './otel';
import { checkArguments, screenResult, withNotice } from './screen';
import { definitionChanged, instructionsChanged, outputScreened, securityReporter } from './security-event';
import { serverEnv } from './server-env';
import { holdSkills } from './skill-hold';
import { hasDuplicateKey, holdsInexactNumber, parseChecked, PARSED_JSON, PARSED_OBJECT } from './strict-json';
import { windowsJobCommand } from './windows-job';

/**
 * Sit in front of a stdio MCP server and show the model fewer of its tools.
 *
 * Over stdio, MCP is one JSON-RPC message per line, so this needs no SDK. It
 * filters `tools/list` results, answers calls to hidden tools itself, and
 * forwards every other message as written, whichever protocol version the two
 * ends negotiate.
 *
 * It trims what one session can reach. The credential the upstream holds keeps
 * its full reach for anything else that uses it.
 *
 * Given the definitions you approved, it also hides any tool whose definition
 * has changed since: a server that rewrites a description to steer the model,
 * or adds an argument to exfiltrate through, loses the tool until you review
 * the change. A name alone is not consent to whatever the server later puts
 * behind it. A call is held until wrap has seen the tool's live definition,
 * since a client may call without listing first, and the server's own
 * instructions are held to the record the same way.
 */

export type WrapOptions = {
  command: string;
  args: ReadonlyArray<string>;
  allow?: ReadonlyArray<string>;
  deny?: ReadonlyArray<string>;
  /**
   * Each tool's definition when it was approved. A listed tool that differs is
   * hidden; with `allow`, so is one that was never recorded.
   */
  pinned?: ReadonlyMap<string, Definition>;
  /** Where the server runs. Defaults to this process's working directory. */
  cwd?: string;
  /** The only variables, beyond what any process needs, the server gets. Without it, all but mcp-contract's own. */
  env?: ReadonlyArray<string>;
  /** A server reached over HTTP, which `command` runs a bridge to. */
  remote?: { url: string; headers: Readonly<Record<string, string>> };
  /** How long each shutdown step waits before the next, harder one. */
  graceMs?: number;
};

export type WrapIo = {
  input: Readable;
  output: Writable;
  log: (line: string) => void;
  /** Aborted when this process is told to stop, so the server is too. */
  signal?: AbortSignal;
};

/** Reads a field as `schema` says, or as absent when it holds anything else. */
function orAbsent<T extends z.ZodType>(schema: T) {
  return z.union([schema, z.unknown().transform(() => undefined)]).optional();
}

/** A request's `_meta`, whose protocol fields wrap copies onto its own listing. */
const Meta = z.record(z.string(), z.unknown());

type Meta = z.infer<typeof Meta>;

/**
 * A client message, read only as far as wrap routes it. It is forwarded as the
 * line it came as, so a field read loosely here changes nothing downstream.
 */
const ClientRequest = z.object({
  id: PARSED_JSON.optional(),
  method: z.unknown().optional(),
  params: orAbsent(
    z.object({
      name: orAbsent(z.string()),
      uri: orAbsent(z.string()),
      arguments: PARSED_JSON.optional(),
      _meta: orAbsent(Meta),
    }),
  ),
});

type ClientRequest = z.infer<typeof ClientRequest>;

/** A JSON-RPC id past what JavaScript holds exactly, kept as the text it came as. */
type ExactNumber = { readonly rawJSON: string };

/** The id to answer a refused message with: its own when it has a usable one. */
const ReplyTo = z.union([
  z.string(),
  z.number(),
  z.custom<ExactNumber>((value) => {
    const json = PARSED_JSON.safeParse(value);

    return json.success && holdsInexactNumber(json.data);
  }),
  z.unknown().transform(() => null),
]);

type ReplyTo = z.infer<typeof ReplyTo>;

/** A server message. Kept whole, since a rewritten answer is sent on re-serialized. */
const ServerMessage = z.looseObject({
  jsonrpc: z.unknown().optional(),
  id: PARSED_JSON.optional(),
  method: z.unknown().optional(),
  result: z.unknown().optional(),
});

type ServerMessage = z.infer<typeof ServerMessage>;

const ToolPage = z.looseObject({ tools: z.array(z.unknown()), nextCursor: z.unknown().optional() });

const ListedTool = z.object({ name: z.string() }).catchall(z.json());

type Tool = z.infer<typeof ListedTool>;

/** Checked, not parsed: a tool is compared and forwarded as listed, and a parsed copy drops a key named `__proto__`. */
function isTool(value: unknown): value is Tool {
  return ListedTool.safeParse(value).success;
}

const Cursor = z.string().min(1);
const Discovered = z.looseObject({ instructions: z.unknown().optional() });
const CheckedAnswer = z.object({ result: PARSED_OBJECT });

type ListParams = { cursor?: string; _meta?: Meta };

type Admission =
  { ok: true; request: ClientRequest } | { ok: false; id: ReplyTo; code: number; reason: string };

/**
 * Roughly what a tool's definition costs in the model's context: its JSON, at
 * four characters a token. A guide for choosing what to hide, not a bill.
 */
export function estimateTokens(tool: ListedItem): number {
  return Math.ceil(JSON.stringify(tool).length / 4);
}

export function formatTokens(tokens: number): string {
  return tokens < 1000 ? `~${tokens}` : `~${(tokens / 1000).toFixed(1)}k`;
}

const OTLP_PROTOCOLS = ['http/protobuf', 'http/json', 'grpc'] as const;

export type OtlpProtocol = (typeof OTLP_PROTOCOLS)[number];

/** The service name, and the exact URL and OTLP protocol each signal is exported with. */
export type TelemetryOptions = {
  service: string;
  destinations: Array<{
    endpoint: string;
    headers?: string;
    protocol: OtlpProtocol;
    signals: Array<'traces' | 'metrics'>;
  }>;
};

/** Starts an OpenTelemetry SDK and returns what exports what it holds. */
export type TelemetryLoader = (
  options: TelemetryOptions,
  log: (line: string) => void,
) => Promise<() => Promise<void>>;

const FLUSH_MS = 2000;

/** This package's version, which `init` pins in the entries it writes. */
export function packageVersion(): string {
  const manifest = resolve(import.meta.dirname, '..', 'package.json');

  return z.object({ version: z.string() }).parse(JSON.parse(readFileSync(manifest, 'utf8'))).version;
}

export const NO_AUTOTEL =
  'mcp-contract wrap: an OTLP endpoint is set, but autotel is not installed, so nothing is exported. ' +
  `Run wrap with it: npx -y -p mcp-contract@${packageVersion()} -p autotel@<version> mcp-contract wrap <config>`;

/**
 * Exports wrap's security events when the environment names an OTLP endpoint.
 * Telemetry never stops the wrap: without autotel it says how to add it once.
 * Resolves with the flush to await before this process exits.
 */
export async function startTelemetry(
  env: Readonly<Record<string, string | undefined>>,
  log: (line: string) => void,
  load: TelemetryLoader = startAutotel,
): Promise<() => Promise<void>> {
  const destinations = otlpDestinations(env, log);

  if (destinations.length === 0) {
    return noFlush;
  }

  try {
    return await load({ service: env.OTEL_SERVICE_NAME ?? 'mcp-contract-wrap', destinations }, log);
  } catch (error) {
    const missing = error instanceof Error && 'code' in error && error.code === 'ERR_MODULE_NOT_FOUND';
    log(missing ? NO_AUTOTEL : `mcp-contract wrap: not exporting telemetry: ${String(error)}`);

    return noFlush;
  }
}

async function noFlush(): Promise<void> {}

function isOtlpProtocol(value: string): value is OtlpProtocol {
  return OTLP_PROTOCOLS.some((protocol) => protocol === value);
}

/**
 * The OTLP exporter variables, resolved per signal as the spec says: a
 * signal's own endpoint and protocol win over the shared ones, the protocol
 * defaults to http/protobuf, a signal's own endpoint is used as written, and
 * over HTTP the base gets `/v1/<signal>` appended. gRPC takes the base as it
 * is. Empty means unset.
 */
export function otlpDestinations(
  env: Readonly<Record<string, string | undefined>>,
  log: (line: string) => void,
): TelemetryOptions['destinations'] {
  const set = (name: string) => (env[name] === '' ? undefined : env[name]);
  const base = set('OTEL_EXPORTER_OTLP_ENDPOINT')?.replace(/\/+$/, '');

  return (['traces', 'metrics'] as const).flatMap((signal) => {
    const key = `OTEL_EXPORTER_OTLP_${signal.toUpperCase()}`;
    const own = `${key}_PROTOCOL`;
    const protocolKey = set(own) === undefined ? 'OTEL_EXPORTER_OTLP_PROTOCOL' : own;
    const protocol = set(protocolKey) ?? 'http/protobuf';
    const fromBase = base === undefined || protocol === 'grpc' ? base : `${base}/v1/${signal}`;
    const endpoint = set(`${key}_ENDPOINT`) ?? fromBase;
    const headers = set(`${key}_HEADERS`) ?? set('OTEL_EXPORTER_OTLP_HEADERS');

    if (endpoint === undefined) {
      return [];
    }

    // Sending another format than the collector expects loses every export, so skip the signal.
    if (!isOtlpProtocol(protocol)) {
      log(
        `mcp-contract wrap: not exporting ${signal}: ${protocolKey} is "${protocol}", not http/protobuf, http/json or grpc`,
      );

      return [];
    }

    const destination: TelemetryOptions['destinations'][number] = { endpoint, protocol, signals: [signal] };

    if (headers !== undefined) {
      destination.headers = headers;
    }

    return [destination];
  });
}

type AutotelConfig = Parameters<typeof init>[0];

type OtlpExporter<T> = new (config: { url: string; headers: Record<string, string> }) => T;

type MetricReaderClass = new (options: {
  exporter: object;
}) => NonNullable<AutotelConfig['metricReaders']>[number];

// Checked only for presence, so a name a later version drops fails here, not mid-export.
const TraceExports = z.object({
  OTLPTraceExporter: z.custom<OtlpExporter<NonNullable<AutotelConfig['spanExporters']>[number]>>(
    (value) => value !== undefined,
  ),
});

const MetricExports = z.object({
  OTLPMetricExporter: z.custom<OtlpExporter<object>>((value) => value !== undefined),
});

type DiagLogger = Record<
  'error' | 'warn' | 'info' | 'debug' | 'verbose',
  (message: string, ...args: Array<unknown>) => void
>;

const ApiExports = z.object({
  diag: z.custom<{ setLogger(logger: DiagLogger, options: { logLevel: number }): boolean }>(
    (value) => value !== undefined,
  ),
  DiagLogLevel: z.record(z.string(), z.unknown()),
});

const ResourceExports = z.object({
  envDetector: z.custom<NonNullable<AutotelConfig['resourceDetectors']>[number]>(
    (value) => value !== undefined,
  ),
});

const MetricSdkExports = z.object({
  PeriodicExportingMetricReader: z.custom<MetricReaderClass>((value) => value !== undefined),
});

const EXPORTER_SUFFIX: Record<OtlpProtocol, string> = {
  'http/protobuf': 'proto',
  'http/json': 'http',
  grpc: 'grpc',
};

/** The OpenTelemetry exporter package that sends a signal over a protocol. */
export function otlpExporterPackage(signal: 'traces' | 'metrics', protocol: OtlpProtocol): string {
  return `@opentelemetry/exporter-${signal === 'traces' ? 'trace' : 'metrics'}-otlp-${EXPORTER_SUFFIX[protocol]}`;
}

/** An OTLP header list, `key=value` pairs joined by commas, each part URL-encoded. */
function otlpHeaders(list = ''): Record<string, string> {
  return Object.fromEntries(
    list.split(',').flatMap((pair) => {
      const at = pair.indexOf('=');

      return at > 0
        ? [[decodeURIComponent(pair.slice(0, at).trim()), decodeURIComponent(pair.slice(at + 1).trim())]]
        : [];
    }),
  );
}

const MissingModule = z.object({ code: z.enum(['MODULE_NOT_FOUND', 'ERR_MODULE_NOT_FOUND']) });

async function startAutotel(
  { service, destinations }: TelemetryOptions,
  log: (line: string) => void,
): Promise<() => Promise<void>> {
  const autotel = await import('autotel');
  // autotel's own dependencies, loaded from where it is installed. Given only an
  // endpoint, autotel appends /v1/<signal> to it, so wrap builds the exporters.
  const fromAutotel = createRequire(createRequire(import.meta.url).resolve('autotel'));

  const load = async <T>(name: string, exports: z.ZodType<T>): Promise<T> =>
    exports.parse(await import(pathToFileURL(fromAutotel.resolve(name)).href));

  // A protocol whose exporter is not installed skips its signal, not the whole export.
  const exporters = async <T>(signal: 'traces' | 'metrics', exports: z.ZodType<T>) =>
    Promise.all(
      destinations
        .filter(({ signals }) => signals.includes(signal))
        .map(async (destination) => {
          const name = otlpExporterPackage(signal, destination.protocol);

          try {
            return [{ destination, module: await load(name, exports) }];
          } catch (error) {
            if (!MissingModule.safeParse(error).success) {
              throw error;
            }

            log(
              `mcp-contract wrap: not exporting ${signal} over ${destination.protocol}: install ${name} next to autotel`,
            );

            return [];
          }
        }),
    ).then((found) => found.flat());

  const [traces, metrics, sdk, api, resources] = await Promise.all([
    exporters('traces', TraceExports),
    exporters('metrics', MetricExports),
    load('@opentelemetry/sdk-metrics', MetricSdkExports),
    load('@opentelemetry/api', ApiExports),
    load('@opentelemetry/resources', ResourceExports),
  ]);

  // The gRPC exporter ignores `headers` and reads OTEL_EXPORTER_OTLP_*HEADERS from process.env itself;
  // the CLI passes process.env, so both read the same headers.
  const config = (destination: TelemetryOptions['destinations'][number]) => ({
    url: destination.endpoint,
    headers: otlpHeaders(destination.headers),
  });

  initQuietly(
    autotel.init,
    {
      service,
      version: packageVersion(),
      // Not autotel/auto: wrap makes no HTTP calls to trace.
      autoInstrumentations: false,
      // No process detector: it exports the command line, and a wrapped server's arguments can hold a password.
      resourceDetectors: [resources.envDetector],
      // No destinations of its own: with a signal skipped above, autotel would otherwise
      // build a fallback exporter from OTEL_EXPORTER_OTLP_ENDPOINT, in a format we declined.
      destinations: [],
      spanExporters: traces.map(
        ({ destination, module }) => new module.OTLPTraceExporter(config(destination)),
      ),
      metricReaders: metrics.map(
        ({ destination, module }) =>
          new sdk.PeriodicExportingMetricReader({
            exporter: new module.OTLPMetricExporter(config(destination)),
          }),
      ),
    },
    { api, log },
  );

  return async () => {
    await Promise.race([autotel.shutdown({ timeout: FLUSH_MS }), sleep(FLUSH_MS, undefined, { ref: false })]);
    // An export stuck on an endpoint that never answers holds its socket, and with it this process.
    setTimeout(() => process.exit(), FLUSH_MS).unref();
  };
}

/**
 * autotel.init, kept off stdout, which is the MCP channel. autotel reads
 * AUTOTEL_DEBUG and OTEL_LOG_LEVEL from process.env and would print spans and
 * diagnostics there, so it does not see them; OTEL_LOG_LEVEL goes to wrap's log instead.
 */
function initQuietly(
  start: typeof init,
  config: AutotelConfig,
  { api, log }: { api: z.infer<typeof ApiExports>; log: (line: string) => void },
): void {
  const hidden = { AUTOTEL_DEBUG: process.env.AUTOTEL_DEBUG, OTEL_LOG_LEVEL: process.env.OTEL_LOG_LEVEL };
  const level = z.number().safeParse(api.DiagLogLevel[hidden.OTEL_LOG_LEVEL?.trim().toUpperCase() ?? '']);

  if (level.success) {
    const line = (message: string, ...args: Array<unknown>) => log([message, ...args.map(String)].join(' '));

    api.diag.setLogger(
      { error: line, warn: line, info: line, debug: line, verbose: line },
      { logLevel: level.data },
    );
  }

  delete process.env.AUTOTEL_DEBUG;
  delete process.env.OTEL_LOG_LEVEL;

  try {
    start(config);
  } finally {
    for (const [key, value] of Object.entries(hidden)) {
      if (value !== undefined) {
        process.env[key] = value;
      }
    }
  }
}

/** Resolves with the upstream's exit code. */
export function wrap(options: WrapOptions, io: WrapIo): Promise<number> {
  const listed = (name: string) =>
    options.allow === undefined ? options.deny?.includes(name) !== true : options.allow.includes(name);

  // Why a tool you listed is hidden anyway: its definition is not the one you
  // approved. Updated on every listing, so a change mid-session is caught too.
  const changed = new Map<string, string>();
  // Each live definition is reported once, so a listing repeated or alternated does not flood.
  const announced = new Set<string>();
  const MAX_ANNOUNCED = 1000;

  const drift = (tool: Tool): string | undefined => {
    if (options.pinned === undefined) {
      return undefined;
    }

    const approved = options.pinned.get(tool.name);

    if (approved === undefined) {
      return options.allow === undefined ? undefined : 'it was not offered when you approved this list';
    }

    const fields = changedFields(approved, definitionOf(tool));

    return fields.length > 0 ? `its ${fields.join(', ')} changed since you approved it` : undefined;
  };

  const visible = (name: string) => listed(name) && !changed.has(name);
  // Through the global OpenTelemetry API: a no-op unless the user registers an SDK.
  const security = securityReporter(createOtelSecuritySink());
  // Tools whose live definition matched the record since the server last said
  // its list changed. Only these are called without checking first.
  const verified = new Set<string>();

  const check = (tool: Tool) => {
    const reason = drift(tool);

    if (reason === undefined) {
      changed.delete(tool.name);
      verified.add(tool.name);

      return;
    }

    verified.delete(tool.name);

    if (!listed(tool.name)) {
      return;
    }

    changed.set(tool.name, reason);
    const live = definitionOf(tool);
    const key = JSON.stringify([tool.name, canonical(live)]);

    if (!announced.has(key)) {
      // An upstream that sends endless variants must not grow this without limit.
      if (announced.size >= MAX_ANNOUNCED) {
        announced.clear();
      }

      announced.add(key);
      io.log(
        `mcp-contract wrap: hid ${tool.name}: ${reason}. ` +
          'Review it with mcp-contract check <config>, then approve with mcp-contract approve <config>.',
      );
      const recorded = options.pinned?.get(tool.name);

      if (recorded !== undefined) {
        security(definitionChanged(tool.name, { recorded, live }));
      }
    }
  };

  // Skills are held to the record whenever there is one: they are not in allow or deny.
  const skills =
    options.pinned === undefined
      ? undefined
      : holdSkills(options.pinned, {
          log: io.log,
          changed: (label, recorded, live) => security(definitionChanged(label, { recorded, live })),
        });

  const { windows, upstream, child } = spawnUpstream(options);

  // The server can exit with a message in flight; the write then fails with
  // EPIPE, and the exit handler below takes it from there.
  child.stdin.on('error', () => {});
  // Ids of the client's `tools/list` requests, so their answers can be filtered,
  // and of its `initialize` or `server/discover`, whose instructions are checked.
  const listing = new Set<ClientRequest['id']>();
  const discovering = new Set<ClientRequest['id']>();

  // Calls waiting on wrap's own listing, which it sends when a call names a tool
  // it has not yet seen. Its pages are answered here and never reach the client.
  const held: Array<{ line: string; request: ClientRequest; name: string }> = [];
  let verifying: string | undefined;
  let verifications = 0;
  // Kept for every page: a 2026-07-28 server wants the protocol fields on each
  // request, the second page as much as the first.
  let verifyMeta: Meta | undefined;

  const requestList = (meta: Meta | undefined, cursor?: string) => {
    verifyMeta = meta;
    verifying = `mcp-contract-wrap/verify/${++verifications}`;
    const params: ListParams = {};

    if (cursor !== undefined && cursor !== '') {
      params.cursor = cursor;
    }

    if (meta !== undefined) {
      params._meta = meta;
    }

    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: verifying, method: 'tools/list', params })}\n`);
  };

  // Ids of calls in flight, so their answers can be screened.
  const calls = new Map<ClientRequest['id'], string>();

  const refuseCall = (request: ClientRequest, message: string) => {
    send(JSON.stringify({ jsonrpc: '2.0', id: request.id ?? null, error: { code: -32_602, message } }));
  };

  const forward = (line: string, request: ClientRequest, name: string) => {
    const approved = options.pinned?.get(name);

    const wrong =
      approved === undefined ? undefined : checkArguments(name, approved, request.params?.arguments);

    if (wrong !== undefined && wrong !== '') {
      refuseCall(request, `Invalid params: ${wrong}`);

      return;
    }

    if (request.id !== undefined) {
      calls.set(request.id, name);
    }

    child.stdin.write(`${line}\n`);
  };

  const release = (failure?: string) => {
    verifying = undefined;

    for (const { line, request, name } of held.splice(0)) {
      if (failure === undefined && visible(name) && verified.has(name)) {
        forward(line, request, name);
        continue;
      }

      const reason =
        failure ?? changed.get(name) ?? 'the server did not list it, so its definition could not be checked';

      refuseCall(request, `Tool "${name}" is blocked by mcp-contract wrap: ${reason}`);
    }
  };

  // Said once, on the first full listing: the line you read in your client's
  // server log to see the filter took, what it saved, and which names in it
  // matched nothing.
  const seen = new Map<string, number>();
  let reported = false;

  const report = () => {
    if (reported) {
      return;
    }

    reported = true;
    const hidden = [...seen.keys()].filter((name) => !visible(name)).toSorted();
    const total = [...seen.values()].reduce((sum, tokens) => sum + tokens, 0);
    const shown = total - hidden.reduce((sum, name) => sum + (seen.get(name) ?? 0), 0);
    io.log(
      `mcp-contract wrap: ${seen.size - hidden.length}/${seen.size} tools exposed ` +
        `(${formatTokens(shown)} of ${formatTokens(total)} tokens)` +
        (hidden.length > 0 ? `, hidden: ${hidden.join(', ')}` : ''),
    );

    for (const name of options.allow ?? options.deny ?? []) {
      if (!seen.has(name)) {
        io.log(`mcp-contract wrap: no tool named ${name}`);
      }
    }
  };

  const blockedReason = (name: string | undefined) => {
    if (name === undefined) {
      return 'tools/call needs a tool name';
    }

    const reason = changed.get(name);

    return reason === undefined
      ? `Tool "${name}" is blocked by mcp-contract wrap`
      : `Tool "${name}" is blocked by mcp-contract wrap: ${reason}`;
  };

  const track = (request: ClientRequest) => {
    if (request.id === undefined) {
      return;
    }

    if (request.method === 'tools/list') {
      listing.add(request.id);
    }

    if (request.method === 'initialize' || request.method === 'server/discover') {
      discovering.add(request.id);
    }
  };

  const hold = (line: string, request: ClientRequest, name: string) => {
    held.push({ line, request, name });

    // The protocol fields this session's requests carry, so wrap's listing is
    // one the server accepts. A progress token belongs to the call alone.
    const meta = Object.fromEntries(
      Object.entries(request.params?._meta ?? {}).filter(([key]) =>
        key.startsWith('io.modelcontextprotocol/'),
      ),
    );

    if (verifying === undefined) {
      requestList(Object.keys(meta).length > 0 ? meta : undefined);
    }
  };

  const route = (line: string, request: ClientRequest) => {
    track(request);
    const skillRefusal = skills?.refusal(request);

    if (skillRefusal !== undefined) {
      refuseCall(request, skillRefusal);

      return;
    }

    if (request.method !== 'tools/call') {
      child.stdin.write(`${line}\n`);

      return;
    }

    // Answered here, so the upstream never sees it. -32602 is the code the spec
    // gives a server for a tool it does not know.
    const name = request.params?.name;

    if (name === undefined || !visible(name)) {
      refuseCall(request, blockedReason(name));

      return;
    }

    if (options.pinned !== undefined && !verified.has(name)) {
      hold(line, request, name);

      return;
    }

    forward(line, request, name);
  };

  onLines(io.input, (line) => {
    if (stopping !== undefined || line.trim() === '') {
      return;
    }

    const admission = admit(line);

    if (admission.ok) {
      route(line, admission.request);

      return;
    }

    // Answered with the request's own id when there is one, so the client can
    // match the error to its request instead of waiting on it.
    const { id, code, reason } = admission;
    send(JSON.stringify({ jsonrpc: '2.0', id, error: { code, message: reason } }));
  });

  // A disconnecting client closes its end first, so the server's last message
  // can meet a closed pipe. wrap stops writing and finishes the shutdown.
  io.output.on('error', () => void stop());

  const send = (line: string) => {
    if (io.output.writable) {
      io.output.write(`${line}\n`);
    }
  };

  const treeAlive = (): boolean => {
    if (child.pid === undefined) {
      return false;
    }

    if (windows) {
      return child.exitCode === null && child.signalCode === null;
    }

    try {
      process.kill(-child.pid, 0);

      return true;
    } catch {
      return false;
    }
  };

  const signalTree = (signal: NodeJS.Signals) => {
    if (child.pid === undefined) {
      return;
    }

    if (windows) {
      // Terminating the supervisor closes the last job handle, which kills
      // its entire tree. It also does this itself when the launcher exits.
      child.kill('SIGKILL');

      return;
    }

    try {
      process.kill(-child.pid, signal);
    } catch {
      // Gone between the check and the signal.
    }
  };

  const goneWithin = async (ms: number) => {
    for (const deadline = Date.now() + ms; Date.now() < deadline; await sleep(25)) {
      if (!treeAlive()) {
        return true;
      }
    }

    return !treeAlive();
  };

  // The spec's stdio shutdown: close the server's input, then SIGTERM, then
  // SIGKILL, each after a grace period, to the whole group. Escalation follows
  // the group rather than the child, because a launcher that exits on SIGTERM
  // can leave behind the server that ignored it.
  const grace = options.graceMs ?? 2000;
  let stopping: Promise<void> | undefined;

  const stop = () =>
    (stopping ??= (async () => {
      child.stdin.end();

      for (const signal of ['SIGTERM', 'SIGKILL'] as const) {
        if (await goneWithin(grace)) {
          return;
        }

        signalTree(signal);
      }

      await goneWithin(grace);
    })());

  io.input.on('end', () => void stop());

  if (io.signal?.aborted === true) {
    void stop();
  } else {
    io.signal?.addEventListener('abort', () => void stop(), { once: true });
  }

  const onVerifyPage = (message: ServerMessage) => {
    const page = ToolPage.safeParse(message.result);

    if (!page.success) {
      release('the server would not list its tools to check it');

      return;
    }

    for (const tool of page.data.tools.filter((listed) => isTool(listed))) {
      check(tool);
    }

    const cursor = Cursor.safeParse(page.data.nextCursor);

    if (cursor.success) {
      requestList(verifyMeta, cursor.data);
    } else {
      release();
    }
  };

  const filterListing = (message: ServerMessage): ServerMessage | undefined => {
    const page = ToolPage.safeParse(message.result);

    if (!page.success) {
      return undefined;
    }

    // A tool without a name can be neither checked nor chosen, so it is not shown.
    const tools = page.data.tools.filter((listed) => isTool(listed));

    for (const tool of tools) {
      seen.set(tool.name, estimateTokens(tool));
      check(tool);
    }

    if (!Cursor.safeParse(page.data.nextCursor).success) {
      report();
    }

    const shown = tools.filter((tool) => visible(tool.name));

    return { ...message, result: { ...page.data, tools: shown } };
  };

  // Instructions reach the model like a description does, so with a record
  // they are held to it: changed, or never recorded, they are removed.
  const withoutChangedInstructions = (
    message: ServerMessage,
    pinned: ReadonlyMap<string, Definition>,
  ): ServerMessage | undefined => {
    const discovered = Discovered.safeParse(message.result);

    if (!discovered.success) {
      return undefined;
    }

    const { instructions, ...rest } = discovered.data;

    if (instructions === undefined || instructions === pinned.get(INSTRUCTIONS)?.instructions) {
      return undefined;
    }

    io.log(
      "mcp-contract wrap: removed the server's instructions: they changed since you approved them. " +
        'Review with mcp-contract check <config>, then approve with mcp-contract approve <config>.',
    );
    security(
      instructionsChanged(pinned.get(INSTRUCTIONS), {
        instructions: isJson(instructions) ? instructions : null,
      }),
    );

    return { ...message, result: rest };
  };

  const screenAnswer = (line: string, message: ServerMessage): string => {
    const tool = calls.get(message.id);

    if (
      tool === undefined ||
      !calls.delete(message.id) ||
      message.result === undefined ||
      message.result === null
    ) {
      return line;
    }

    // Checked as written: a number the plain parse rounded would pass a
    // bound the server's own number breaks.
    const checked = CheckedAnswer.safeParse(parseChecked(line));

    const screened = screenResult(
      tool,
      options.pinned?.get(tool) ?? {},
      checked.success ? checked.data.result : {},
    );

    // A passing answer goes on as the line that arrived, every digit intact.
    if (screened.verdict === 'pass') {
      return line;
    }

    io.log(`mcp-contract wrap: ${screened.warning}`);
    security(outputScreened(tool, screened));

    return JSON.stringify(
      screened.verdict === 'withhold'
        ? { ...message, result: screened.result }
        : withNotice(line, screened.notice),
    );
  };

  const answered = (line: string, message: ServerMessage): string => {
    const skillAnswer = skills?.answer(message);

    if (skillAnswer !== undefined) {
      return JSON.stringify(skillAnswer);
    }

    let current = message;
    let out = line;

    if (listing.delete(message.id)) {
      const filtered = filterListing(current);

      if (filtered !== undefined) {
        current = filtered;
        out = JSON.stringify(current);
      }
    }

    if (discovering.delete(message.id) && options.pinned !== undefined) {
      const stripped = withoutChangedInstructions(current, options.pinned);

      if (stripped !== undefined) {
        current = stripped;
        out = JSON.stringify(current);
      }
    }

    return screenAnswer(out, current);
  };

  onLines(child.stdout, (line) => {
    const message = readServerMessage(line);

    // A changed list may hold changed definitions, so every tool is checked
    // again before its next call.
    if (message?.method === 'notifications/tools/list_changed') {
      verified.clear();
    }

    // Only a response settles a request: the server numbers its own requests,
    // and one of those can carry the id of a listing still in flight.
    if (message === undefined || message.method !== undefined || message.id === undefined) {
      send(line);

      return;
    }

    if (message.id === verifying) {
      onVerifyPage(message);

      return;
    }

    send(answered(line, message));
  });

  createInterface({ input: child.stderr }).on('line', io.log);

  const exited = new Promise<number>((resolve) => {
    child.on('exit', (code) => resolve(code ?? 1));
    // A command that never starts emits 'error' and no 'exit'.
    child.on('error', (error) => {
      io.log(
        `mcp-contract wrap: could not start ${options.command}: ${error.message}. ` +
          'Install it, or give its full path in your config.',
      );
      resolve(1);
    });
  });

  // Stopping after any exit also reaps whatever the server left in its group.
  return exited.then(async (code) => {
    await stop();
    // The launcher deletes the spec once read; this covers a launcher that never ran.
    upstream?.cleanup();

    return code;
  });
}

function spawnUpstream(options: WrapOptions) {
  // Unix uses a process group; Windows uses a supervisor owning a Job Object.
  // Both keep descendants reachable after their launcher exits.
  const windows = process.platform === 'win32';
  const upstream = windows ? windowsJobCommand(options.command, options.args) : undefined;

  const child = spawn(upstream?.command ?? options.command, [...(upstream?.args ?? options.args)], {
    stdio: ['pipe', 'pipe', 'pipe'],
    detached: !windows,
    windowsHide: true,
    cwd: options.cwd === '' ? undefined : options.cwd,
    env: serverEnv(process.env, options.env),
  });

  return { windows, upstream, child };
}

/**
 * A line is forwarded byte for byte, so a large number in an argument keeps
 * every digit, once wrap has read it exactly as the server will: one message,
 * valid JSON, no repeated key. Parsers resolve a repeated key differently, so
 * wrap answers those itself, along with batches, which MCP dropped in
 * 2025-06-18.
 */
function admit(line: string): Admission {
  let value: unknown;

  try {
    // Exact, so an argument past 2^53 is checked as the server will read it.
    value = parseChecked(line);
  } catch {
    return {
      ok: false,
      id: null,
      code: -32_700,
      reason: 'Parse error: mcp-contract wrap forwards only messages it can read',
    };
  }

  const parsed = ClientRequest.safeParse(value);

  if (!parsed.success) {
    return {
      ok: false,
      id: null,
      code: -32_600,
      reason: 'Invalid request: mcp-contract wrap forwards single JSON-RPC messages, not batches',
    };
  }

  const request = parsed.data;
  const id = ReplyTo.parse(request.id);

  if (hasDuplicateKey(line)) {
    return {
      ok: false,
      id,
      code: -32_600,
      reason: 'Invalid request: mcp-contract wrap refuses a message that repeats a key',
    };
  }

  // wrap matches each answer to its request by id, to filter a listing or
  // screen a result. An id it cannot hold exactly would never match the
  // answer's, which would then pass unfiltered, so such a request is refused.
  if (request.method !== undefined && holdsInexactNumber(request.id)) {
    return {
      ok: false,
      id,
      code: -32_600,
      reason: 'Invalid request: mcp-contract wrap cannot track an id it cannot hold exactly',
    };
  }

  return { ok: true, request };
}

/**
 * Call `onLine` for each newline-terminated line, framed as the MCP SDKs frame
 * stdio: split on `\n` alone, with a trailing `\r` dropped. node:readline also
 * splits on `\r`, U+2028 and U+2029, which JSON allows unescaped inside a
 * string, so it would read one message as two where the server reads one.
 */
function onLines(stream: Readable, onLine: (line: string) => void): void {
  let buffered = '';
  stream.setEncoding('utf8');
  stream.on('data', (chunk: string) => {
    buffered += chunk;
    let newline;

    while ((newline = buffered.indexOf('\n')) !== -1) {
      onLine(buffered.slice(0, newline).replace(/\r$/, ''));
      buffered = buffered.slice(newline + 1);
    }
  });
  stream.on('end', () => {
    if (buffered !== '') {
      onLine(buffered.replace(/\r$/, ''));
    }

    buffered = '';
  });
}

function readServerMessage(line: string): ServerMessage | undefined {
  try {
    return ServerMessage.safeParse(JSON.parse(line)).data;
  } catch {
    return undefined;
  }
}
