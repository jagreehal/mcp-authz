import { once } from 'node:events';
import { createServer } from 'node:http';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { createOtelSecuritySink } from './otel';
import { definitionChanged } from './security-event';
import { otlpDestinations, otlpExporterPackage, startTelemetry } from './telemetry';

/** Starts the real autotel against a local server, exports one security event, and returns what arrived. */
async function exportOnce(
  envFor: (origin: string) => Record<string, string>,
  log: (line: string) => void = (line) => expect.fail(line),
  bodies: Array<string> = [],
): Promise<Array<string>> {
  const received = new Set<string>();

  const server = createServer((request, response) => {
    let body = '';

    received.add(`${request.method} ${request.url} ${request.headers['content-type']}`);
    request.setEncoding('utf8');
    request.on('data', (chunk: string) => {
      body += chunk;
    });
    request.on('end', () => {
      bodies.push(body);
      response.end();
    });
  });

  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = z.object({ port: z.number() }).parse(server.address());
  // The flush ends with an exit timer for an export stuck on a dead socket.
  const exit = vi.spyOn(process, 'exit').mockImplementation(vi.fn<typeof process.exit>());

  const flush = await startTelemetry(envFor(`http://127.0.0.1:${port}`), log);

  await createOtelSecuritySink()({
    type: 'mcp_contract.security.v1',
    at: new Date().toISOString(),
    ...(await definitionChanged('search', { recorded: { description: 'A' }, live: { description: 'B' } })),
  });
  await flush();
  await vi.waitFor(() => expect(exit).toHaveBeenCalled(), { timeout: 5000 });
  exit.mockRestore();
  server.close();

  return [...received].toSorted();
}

/** Each signal at its own endpoint on the local server, as the collector configured it. */
const custom =
  (env: Record<string, string> = {}) =>
  (origin: string) => ({
    ...env,
    OTEL_EXPORTER_OTLP_TRACES_ENDPOINT: `${origin}/custom`,
    OTEL_EXPORTER_OTLP_METRICS_ENDPOINT: `${origin}/custom-metrics`,
  });

it('exports each signal to its own endpoint as written, as protobuf by default, through the real autotel', async () => {
  expect(await exportOnce(custom())).toEqual([
    'POST /custom application/x-protobuf',
    'POST /custom-metrics application/x-protobuf',
  ]);
}, 15_000);

it('exports JSON when OTEL_EXPORTER_OTLP_PROTOCOL is http/json', async () => {
  expect(await exportOnce(custom({ OTEL_EXPORTER_OTLP_PROTOCOL: 'http/json' }))).toEqual([
    'POST /custom application/json',
    'POST /custom-metrics application/json',
  ]);
}, 15_000);

it('exports no command line: the arguments a server was started with can hold a password', async () => {
  const bodies: Array<string> = [];

  process.argv.push('postgres://app:hunter2@db/cases');

  try {
    await exportOnce(custom({ OTEL_EXPORTER_OTLP_PROTOCOL: 'http/json' }), undefined, bodies);
  } finally {
    process.argv.pop();
  }

  const Resource = z.object({ resource: z.object({ attributes: z.array(z.object({ key: z.string() })) }) });

  const Export = z.object({
    resourceSpans: z.array(Resource).optional(),
    resourceMetrics: z.array(Resource).optional(),
  });

  const keys = bodies.flatMap((body) => {
    const { resourceSpans = [], resourceMetrics = [] } = Export.parse(JSON.parse(body));

    return [...resourceSpans, ...resourceMetrics].flatMap(({ resource }) =>
      resource.attributes.map(({ key }) => key),
    );
  });

  expect(keys).toContain('service.name');
  expect(keys.filter((key) => /^process\.(command|executable)/.test(key))).toEqual([]);
  expect(bodies.join('\n')).not.toContain('hunter2');
}, 15_000);

it('writes nothing to stdout, the MCP channel, even with AUTOTEL_DEBUG and OTEL_LOG_LEVEL set', async () => {
  vi.stubEnv('AUTOTEL_DEBUG', 'true');
  vi.stubEnv('OTEL_LOG_LEVEL', 'debug');

  const written = [
    vi.spyOn(process.stdout, 'write'),
    vi.spyOn(console, 'log'),
    vi.spyOn(console, 'info'),
    vi.spyOn(console, 'debug'),
    vi.spyOn(console, 'dir'),
  ];

  const logged: Array<string> = [];

  try {
    await exportOnce(custom(), (line) => logged.push(line));
  } finally {
    vi.unstubAllEnvs();
  }

  for (const spy of written) {
    expect(spy).not.toHaveBeenCalled();
    spy.mockRestore();
  }

  // The diagnostics still arrive, in wrap's log on stderr.
  expect(logged.length).toBeGreaterThan(0);
}, 15_000);

// autotel reads its fallback endpoint from process.env, as it would under the CLI.
function fallback(origin: string) {
  vi.stubEnv('OTEL_EXPORTER_OTLP_ENDPOINT', origin);

  return { OTEL_EXPORTER_OTLP_ENDPOINT: origin, OTEL_EXPORTER_OTLP_TRACES_PROTOCOL: 'thrift' };
}

it('sends nothing for a skipped signal, even with a shared endpoint autotel could fall back to', async () => {
  const logged: Array<string> = [];

  const received = await exportOnce(fallback, (line) => logged.push(line));

  vi.unstubAllEnvs();
  expect(received).toEqual(['POST /v1/metrics application/x-protobuf']);
  expect(logged).toHaveLength(1);
}, 15_000);

describe('otlpDestinations', () => {
  const base = 'https://otel.example.com';

  it.each([
    [{}, ['http/protobuf', `${base}/v1/traces`], ['http/protobuf', `${base}/v1/metrics`]],
    [
      { OTEL_EXPORTER_OTLP_PROTOCOL: 'http/json' },
      ['http/json', `${base}/v1/traces`],
      ['http/json', `${base}/v1/metrics`],
    ],
    [{ OTEL_EXPORTER_OTLP_PROTOCOL: 'grpc' }, ['grpc', base], ['grpc', base]],
    [
      { OTEL_EXPORTER_OTLP_PROTOCOL: 'grpc', OTEL_EXPORTER_OTLP_METRICS_PROTOCOL: 'http/json' },
      ['grpc', base],
      ['http/json', `${base}/v1/metrics`],
    ],
    [
      { OTEL_EXPORTER_OTLP_TRACES_PROTOCOL: 'grpc', OTEL_EXPORTER_OTLP_PROTOCOL: '' },
      ['grpc', base],
      ['http/protobuf', `${base}/v1/metrics`],
    ],
    [
      { OTEL_EXPORTER_OTLP_PROTOCOL: 'grpc', OTEL_EXPORTER_OTLP_TRACES_ENDPOINT: 'http://collector:4317' },
      ['grpc', 'http://collector:4317'],
      ['grpc', base],
    ],
  ])('%j sends traces and metrics as %j and %j', (env, traces, metrics) => {
    const destinations = otlpDestinations({ OTEL_EXPORTER_OTLP_ENDPOINT: `${base}/`, ...env }, (line) =>
      expect.fail(line),
    );

    expect(destinations.map((d) => [d.protocol, d.endpoint])).toEqual([traces, metrics]);
  });

  it('skips a signal whose protocol it does not know, saying which variable set it', () => {
    const logged: Array<string> = [];

    const destinations = otlpDestinations(
      { OTEL_EXPORTER_OTLP_ENDPOINT: base, OTEL_EXPORTER_OTLP_TRACES_PROTOCOL: 'thrift' },
      (line) => logged.push(line),
    );

    expect(destinations.map((d) => d.signals)).toEqual([['metrics']]);
    expect(logged).toEqual([
      'mcp-contract wrap: not exporting traces: OTEL_EXPORTER_OTLP_TRACES_PROTOCOL is "thrift", not http/protobuf, http/json or grpc',
    ]);
  });

  it('picks the exporter package for each protocol', () => {
    expect(otlpExporterPackage('traces', 'grpc')).toBe('@opentelemetry/exporter-trace-otlp-grpc');
    expect(otlpExporterPackage('metrics', 'grpc')).toBe('@opentelemetry/exporter-metrics-otlp-grpc');
    expect(otlpExporterPackage('traces', 'http/protobuf')).toBe('@opentelemetry/exporter-trace-otlp-proto');
    expect(otlpExporterPackage('metrics', 'http/json')).toBe('@opentelemetry/exporter-metrics-otlp-http');
  });
});
