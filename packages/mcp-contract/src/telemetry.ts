import { createRequire } from 'node:module';
import { setTimeout as sleep } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import type { init } from 'autotel';
import { z } from 'zod';
import { packageVersion } from './package-version';

/** The OTLP protocols wrap exports over, and how each names its exporter package. */
const EXPORTER_SUFFIX = {
  'http/protobuf': 'proto',
  'http/json': 'http',
  grpc: 'grpc',
} as const;

type OtlpProtocol = keyof typeof EXPORTER_SUFFIX;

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
  return Object.hasOwn(EXPORTER_SUFFIX, value);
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
