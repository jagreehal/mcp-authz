import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname, extname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  captureListings,
  changedFields,
  definitionOf,
  hintOf,
  INSTRUCTIONS,
  listSkills,
  reveal,
  suspicious,
} from './definitions';
import type { Definition, Hint, Json as JsonValue } from './definitions';
import type { Json, JsonObject } from './schema-change';
import { packageVersion } from './package-version';
import { estimateTokens, formatTokens } from './wrap';
import type { Client as McpClient } from '@modelcontextprotocol/client';
import { z } from 'zod';
import type { WrapOptions } from './wrap';
import { PACKAGE, pinMismatch, pinOf } from './package-pin';
import { serverEnv } from './server-env';
import type { PackagePin } from './package-pin';

/**
 * The file `mcp-contract record` writes and `mcp-contract wrap <file>` runs.
 *
 * JSONC, so each tool can carry its description and hint as a comment, and a
 * tool can be switched off by commenting it out rather than by deleting the
 * record that it exists. Next to it sits a JSON Schema listing every tool the
 * server offered, which is what gives an editor completion and typo squiggles,
 * and what `check` compares the live server against. It also records each
 * tool's definition, which is what `wrap` holds the server to.
 */

export type { Hint } from './definitions';

export type DiscoveredTool = {
  name: string;
  hint: Hint;
  description: string;
  /** Argument names, required ones marked: `id (required)`. */
  params: Array<string>;
  /** What the definition costs in the model's context, roughly. */
  tokens: number;
  /** The definition as the server sent it, the parts `wrap` holds it to. */
  pin: Definition;
  /** Why it deserves a closer read before you switch it on, if it does. */
  warnings: Array<string>;
};

/** Where the schema keeps the definitions; editors ignore an `x-` keyword. */
const RECORDED = 'x-mcp-contract-tools';

/** What a server offers: its tools, the instructions it gives the model, and the package it runs. */
export type Discovered = {
  tools: Array<DiscoveredTool>;
  /**
   * Its prompts, resources and skills, labelled `prompt:<name>`,
   * `resource:<name>` and `skill:<name>` as mcp-authz prices them. Recorded so
   * a policy can price them against what the server said. wrap passes prompts
   * and resources through, and holds skills to the record.
   */
  others?: ReadonlyMap<string, Definition>;
  instructions?: string;
  package?: PackagePin | undefined;
};

const ERROR_CODE = z.object({ code: z.string() });

/** A server that stopped before it listed its tools, with the end of what it wrote to stderr. */
export class StartError extends Error {
  readonly stderr: string;
  readonly code: string | undefined;

  constructor(cause: unknown, stderr: string) {
    super(cause instanceof Error ? cause.message : String(cause), { cause });
    this.stderr = stderr;
    this.code = ERROR_CODE.safeParse(cause).data?.code;
  }
}

/** The server as a record holds it, to compare with another. */
export function listingOf({
  tools,
  others,
  instructions,
  package: pin,
}: Discovered): Map<string, Definition> {
  const listing = new Map<string, Definition>([
    ...tools.map((tool) => [tool.name, tool.pin] as const),
    ...(others ?? []),
  ]);

  if (instructions !== undefined) {
    listing.set(INSTRUCTIONS, { instructions });
  }

  if (pin !== undefined) {
    listing.set(PACKAGE, pin);
  }

  return listing;
}

/** How `discover` starts a server, and the client name it gives. */
export type DiscoverOptions = {
  cwd?: string | undefined;
  env?: Readonly<Record<string, string>> | undefined;
  /** The name this client gives the server, to see whether it lists differently for another. */
  client?: string | undefined;
  /** The config's `server.env`: the only variables, beyond what any process needs, the server gets. */
  allow?: ReadonlyArray<string> | undefined;
};

/** Ask a stdio server for its tools, the way a client would. */
export async function discover(
  command: string,
  args: ReadonlyArray<string>,
  { cwd, env: extraEnv = {}, client: clientName = 'mcp-contract-tools', allow }: DiscoverOptions = {},
): Promise<Discovered> {
  // Imported here so check and explain do not load an MCP client to read JSON.
  const { Client } = await import('@modelcontextprotocol/client');
  const { StdioClientTransport } = await import('@modelcontextprotocol/client/stdio');

  // Either era: wrap forwards whichever version the client and server agree,
  // so discovery has to reach a modern server and a 2025 one alike.
  const client = new Client({ name: clientName, version: '1.0.0' }, { versionNegotiation: { mode: 'auto' } });

  // The SDK would pass only PATH, HOME and a few others, and a server that reads
  // its API key from the shell would start without one; this inherits what wrap
  // passes on. A client config's own env is laid over it, as the client would.
  const env = { ...serverEnv(process.env, allow), ...extraEnv };

  const transport = new StdioClientTransport({ command, args: [...args], env, cwd, stderr: 'pipe' });
  // Passed on as it arrives, and its end kept, to say why a server that stops did.
  let said = '';

  transport.stderr?.on('data', (chunk: Buffer) => {
    process.stderr.write(chunk);
    said = (said + chunk.toString('utf8')).slice(-4000);
  });
  // Pins are taken from the messages as the server wrote them, before the SDK
  // parses them into its own shape, because that is what `wrap` will compare:
  // it reads the server's lines and nothing else. Installed around connect, so
  // the answer carrying the instructions is captured too.
  const raw = captureListings(transport);

  try {
    await client.connect(transport);
  } catch (error) {
    throw new StartError(error, said);
  }

  try {
    const tools = await allTools(client, raw);
    const discovered: Discovered = { tools: tools.toSorted((a, b) => a.name.localeCompare(b.name)) };
    const others = await otherCapabilities(client, raw);

    if (others.size > 0) {
      discovered.others = others;
    }

    const instructions = client.getInstructions();

    if (instructions !== undefined) {
      discovered.instructions = instructions;
    }

    return discovered;
  } finally {
    await client.close();
  }
}

async function allTools(client: McpClient, raw: ReadonlyMap<string, Definition>) {
  const tools: Array<DiscoveredTool> = [];
  let cursor: string | undefined;

  do {
    const page = await client.listTools(cursor === undefined ? undefined : { cursor });

    tools.push(...page.tools.map((tool) => discoveredTool(tool, raw.get(tool.name))));
    // An empty cursor ends the listing too, so a server that sends one is not asked forever.
    cursor = page.nextCursor === '' ? undefined : page.nextCursor;
  } while (cursor !== undefined);

  return tools;
}

/**
 * The prompts, resources and skills the server advertises, as it wrote them.
 * Only what it says it has is asked for: the SDK answers an unadvertised list
 * with a warning on stdout. The SDK follows `nextCursor` itself.
 */
async function otherCapabilities(client: McpClient, raw: ReadonlyMap<string, Definition>) {
  const advertised = client.getServerCapabilities() ?? {};

  await Promise.all([
    advertised.prompts && client.listPrompts(),
    advertised.resources && client.listResources(),
    advertised.resources && client.listResourceTemplates(),
    listSkills(client),
  ]);

  return new Map(
    [...raw]
      .filter(([label]) => ['prompt:', 'resource:', 'skill:'].some((prefix) => label.startsWith(prefix)))
      .toSorted(([a], [b]) => a.localeCompare(b))
      .map(([label, item]) => [label, definitionOf(item)] as const),
  );
}

type ListedTool = Awaited<ReturnType<McpClient['listTools']>>['tools'][number];

/** A tool as listed, pinned to the definition the server wrote when there is one. */
function discoveredTool(tool: ListedTool, raw: Definition | undefined): DiscoveredTool {
  const listed = raw ?? tool;
  const pin = definitionOf(listed);

  return {
    name: tool.name,
    hint: hintOf(tool.annotations),
    description: reveal(tool.description?.split('\n')[0]?.trim() ?? ''),
    params: Object.keys(tool.inputSchema.properties ?? {}).map((param) =>
      tool.inputSchema.required?.includes(param) === true ? `${param} (required)` : param,
    ),
    tokens: estimateTokens(listed),
    pin,
    warnings: suspicious(pin),
  };
}

/** Where the schema for a config lives: beside it, named after it. */
export function schemaPathFor(configPath: string): string {
  return join(dirname(configPath), `${basename(configPath, extname(configPath))}.schema.json`);
}

/**
 * Write the config and its schema.
 *
 * In a fresh config, only tools the server marks read-only start switched on,
 * and not those flagged for a closer read. Over an existing config, the choices
 * in it are kept, and a tool the server added or changed since starts commented
 * out, so a refresh keeps your edits and waits for you to approve the rest.
 * With no record to compare against, every tool counts as new.
 */
export function writeWrapConfig(
  configPath: string,
  server: ServerSpec,
  {
    tools,
    others,
    instructions,
    package: pin,
    previous,
  }: Discovered & { previous?: PreviousConfig | undefined },
): WrittenConfig {
  const schemaPath = schemaPathFor(configPath);

  const isNew = (tool: DiscoveredTool) =>
    previous !== undefined && previous.recorded?.has(tool.name) !== true;

  // A changed definition needs approving again, like a new tool: what you
  // switched on was the tool as it was then.
  const isChanged = (tool: DiscoveredTool) => {
    const approved = previous?.recorded?.get(tool.name);

    return approved !== undefined && changedFields(approved, tool.pin).length > 0;
  };

  const chosen = (tool: DiscoveredTool) => {
    // A flagged definition waits for a person to read it, as a destructive one does.
    if (previous === undefined) {
      return tool.hint === 'read-only' && tool.warnings.length === 0;
    }

    if (isNew(tool) || isChanged(tool)) {
      return false;
    }

    const { allow, deny } = previous.options;

    return allow === undefined ? deny?.includes(tool.name) !== true : allow.includes(tool.name);
  };

  const on = tools.filter((tool) => chosen(tool));
  const off = tools.filter((tool) => !chosen(tool));

  const entries = [
    // A comma after every entry, switched on or not, so uncommenting any line
    // leaves the file parseable. parseJsonc accepts the trailing one.
    ...on.map((tool) => `    ${JSON.stringify(tool.name)},${lineNote(tool)}`),
    ...off.map((tool) => `    // ${JSON.stringify(tool.name)},${lineNote(tool)}`),
  ];

  const text = [
    '{',
    `  "$schema": ${JSON.stringify(`./${basename(schemaPath)}`)},`,
    ...serverLines(configPath, server),
    '  // The tools this session may see. Anything not listed is hidden, including',
    '  // tools the server adds later. Uncomment a line to switch a tool on.',
    '  "allow": [',
    ...entries,
    '  ]',
    '}',
    '',
  ].join('\n');

  mkdirSync(dirname(configPath), { recursive: true });
  writeFileSync(configPath, text);
  writeFileSync(
    schemaPath,
    `${JSON.stringify(schemaFor({ tools, others, instructions, package: pin }), null, 2)}\n`,
  );

  return {
    allowed: on.length,
    commented: off.length,
    added: tools.filter((tool) => isNew(tool)).length,
    changed: tools.filter((tool) => isChanged(tool)).length,
    tokens: { allowed: sum(on), total: sum(tools) },
  };
}

/** The "server" block: how to start it or where to reach it, and the env it may read. */
function serverLines(configPath: string, server: ServerSpec): Array<string> {
  const env =
    server.env === undefined
      ? []
      : [
          '    // The only variables it gets, beside what any process needs to run.',
          `    "env": [${server.env.map((name) => JSON.stringify(name)).join(', ')}],`,
        ];

  if ('url' in server) {
    return [
      '  // The server `mcp-contract wrap` reaches over HTTP.',
      '  "server": {',
      ...env,
      `    // Values name environment variables as \${NAME}, so a token stays out of this file.`,
      `    "headers": ${JSON.stringify(server.headers)},`,
      `    "url": ${JSON.stringify(server.url)}`,
      '  },',
    ];
  }

  return [
    '  // The server `mcp-contract wrap` runs. Its env comes from your client config.',
    '  "server": {',
    `    "command": ${JSON.stringify(server.command)},`,
    `    "args": [${server.args.map((arg) => JSON.stringify(arg)).join(', ')}],`,
    ...env,
    '    // Where the server runs, relative to this file, so relative paths in',
    '    // "args" mean the same wherever the client starts it.',
    `    "cwd": ${JSON.stringify(storedCwd(configPath, server.cwd))}`,
    '  },',
  ];
}

/** The config a refresh replaces: its choices, and the definitions they approved. */
export type PreviousConfig = { options: WrapOptions; recorded?: ReadonlyMap<string, Definition> | undefined };

/** What writeWrapConfig wrote, counted for the summary a person reads. */
export type WrittenConfig = {
  allowed: number;
  commented: number;
  added: number;
  changed: number;
  tokens: { allowed: number; total: number };
};

/** The comment after a tool's line in the config. */
function lineNote(tool: DiscoveredTool): string {
  const warnings = tool.warnings.map((warning) => ` ⚠ ${warning} ·`).join('');
  const description = tool.description ? ` · ${clip(tool.description)}` : '';

  return ` //${warnings} ${tool.hint} · ${formatTokens(tool.tokens)} tokens${description}`;
}

function sum(tools: ReadonlyArray<DiscoveredTool>): number {
  return tools.reduce((total, tool) => total + tool.tokens, 0);
}

function schemaFor({ tools, others, instructions, package: pin }: Discovered) {
  const names = { type: 'array', items: { $ref: '#/definitions/tool' }, uniqueItems: true };

  return {
    $schema: 'http://json-schema.org/draft-07/schema#',
    title: 'mcp-contract wrap config',
    type: 'object',
    required: ['server'],
    additionalProperties: false,
    not: { required: ['allow', 'deny'] },
    properties: {
      $schema: { type: 'string' },
      server: {
        type: 'object',
        oneOf: [{ required: ['command'] }, { required: ['url'] }],
        additionalProperties: false,
        properties: {
          command: { type: 'string' },
          args: { type: 'array', items: { type: 'string' } },
          cwd: { type: 'string', description: 'Where the server runs, relative to this file or absolute.' },
          url: { type: 'string', description: 'A remote server, reached over HTTP.' },
          headers: {
            type: 'object',
            additionalProperties: { type: 'string' },
            description: `Sent with each request. Write a secret as \${NAME} to read it from the environment.`,
          },
          env: {
            type: 'array',
            items: { type: 'string' },
            description: 'The only environment variables the server gets, beside what any process needs.',
          },
        },
      },
      allow: { ...names, description: 'Only these tools are shown.' },
      deny: { ...names, description: 'Every tool but these is shown.' },
    },
    definitions: {
      // `const` with a description, rather than a bare enum, so an editor shows
      // what each tool does while you pick it.
      // A server with no tools still gets a valid schema: `anyOf` may not be
      // empty, and `not: {}` is the schema that accepts nothing.
      tool:
        tools.length > 0
          ? { anyOf: tools.map((tool) => ({ const: tool.name, description: note(tool) })) }
          : { not: {} },
    },
    // Pretty-printed with sorted keys, so a refresh's diff shows the exact
    // words a server changed in a description or schema.
    [RECORDED]: Object.fromEntries([
      ...tools.map((tool) => [tool.name, tool.pin] as const),
      ...(others ?? []),
      ...(instructions === undefined ? [] : [[INSTRUCTIONS, { instructions }] as const]),
      ...(pin === undefined ? [] : [[PACKAGE, pin] as const]),
    ]),
  };
}

// Only the editor shows this, so it can carry what the file has no room for:
// the arguments, which say more about what a tool can do than its name.
function note(tool: DiscoveredTool) {
  const head = `${tool.hint} · ${formatTokens(tool.tokens)} tokens`;
  const said = tool.description ? `${head} · ${tool.description}` : head;

  return tool.params.length > 0 ? `${said}\n\nTakes: ${tool.params.join(', ')}` : said;
}

/**
 * What the schema beside a config recorded: each tool's definition, and the
 * server's instructions under `server:instructions`. Throws when the record is
 * missing or damaged, because wrap without it would filter by name alone while
 * looking exactly as protected as before.
 */
export function recordedTools(configPath: string): Map<string, Definition> {
  return readRecord(
    schemaPathFor(configPath),
    `It records what you approved, and wrap will not run without it. ` +
      `Run mcp-contract approve ${configPath} to record the server again; every tool starts switched off.`,
  );
}

/** A record given by its config or by the `.schema.json` itself, as `diff` takes either. */
export function recordAt(path: string): Map<string, Definition> {
  return path.endsWith('.schema.json')
    ? readRecord(path, 'Give a record mcp-contract wrote.')
    : recordedTools(path);
}

function readRecord(schemaPath: string, advice: string): Map<string, Definition> {
  const fail = (problem: string): never => {
    throw new Error(`${schemaPath}: ${problem}. ${advice}`);
  };

  let schema: Json;

  try {
    schema = PARSED_JSON.parse(JSON.parse(readFileSync(schemaPath, 'utf8')));
  } catch (error) {
    const missing = error instanceof Error && 'code' in error && error.code === 'ENOENT';

    return fail(missing ? 'missing' : 'not valid JSON');
  }

  return parseRecord(schema, fail);
}

/**
 * The record in a `.schema.json` already parsed, for a runtime that has no
 * filesystem, such as a Worker that imports the file as JSON.
 */
export function recordFrom(schema: JsonValue): Map<string, Definition> {
  return parseRecord(schema, (problem) => {
    throw new Error(`${problem}. Give a record mcp-contract wrote.`);
  });
}

/**
 * A server's definitions by label, given as its `.schema.json` or as the
 * definitions themselves. Each definition is checked either way.
 */
export function definitionsFrom(contract: JsonValue): Map<string, Definition> {
  return recordFrom(SCHEMA_RECORD.safeParse(contract).success ? contract : { [RECORDED]: contract });
}

function parseRecord(schema: JsonValue, fail: (problem: string) => never): Map<string, Definition> {
  const parsed = SCHEMA_RECORD.safeParse(schema);

  if (!parsed.success) {
    return fail(`no "${RECORDED}" record in it`);
  }

  // A Map, so a tool named __proto__ is a tool like any other.
  const recorded = new Map<string, Definition>();

  for (const [name, definition] of Object.entries(parsed.data[RECORDED])) {
    const checked = JSON_OBJECT.safeParse(definition);

    if (!checked.success) {
      return fail(`the record for "${name}" is not a definition`);
    }

    recorded.set(name, checked.data);
  }

  return recorded;
}

/**
 * A JSON object, checked rather than rebuilt: z.record would copy it and drop
 * a key named __proto__. Its values are JSON because JSON.parse made them.
 */
const JSON_OBJECT = z.custom<JsonObject>((value) => value instanceof Object && !Array.isArray(value));

const SCHEMA_RECORD = z.object({ [RECORDED]: JSON_OBJECT });

/** The record, or nothing when there is none to read: for a refresh, which writes a new one. */
export function recordedToolsIfAny(configPath: string): Map<string, Definition> | undefined {
  try {
    return recordedTools(configPath);
  } catch {
    return undefined;
  }
}

/**
 * Read a config into what `wrap` takes, saying which file is wrong and how.
 * Without `record: false`, the record beside it must be there and must cover
 * every tool the config names.
 */
export function readWrapConfig(configPath: string, { record = true } = {}): WrapOptions {
  const { server, allow, deny } = parseWrapConfig(configPath, readConfigFile(configPath));
  const options = launchOf(configPath, server);

  if (record) {
    options.pinned = coveringRecord(configPath, allow ?? deny ?? []);
    holdToPin(configPath, options, options.pinned);
  }

  if (allow !== undefined) {
    options.allow = allow;
  }

  if (deny !== undefined) {
    options.deny = deny;
  }

  return options;
}

function launchOf(configPath: string, server: z.infer<typeof STDIO> | z.infer<typeof REMOTE>): WrapOptions {
  const here = dirname(resolve(configPath));

  const options: WrapOptions =
    'url' in server
      ? {
          ...remoteLaunch(server.url, server.headers ?? {}),
          cwd: here,
          remote: { url: server.url, headers: server.headers ?? {} },
        }
      : { command: server.command, args: server.args ?? [], cwd: resolve(here, server.cwd ?? '.') };

  if (server.env !== undefined) {
    options.env = server.env;
  }

  return options;
}

/** Refuses a config whose package is not the release the record approved. */
function holdToPin(configPath: string, launch: WrapOptions, record: ReadonlyMap<string, Definition>): void {
  const pin = pinOf(record);
  const mismatch = pin === undefined ? undefined : pinMismatch(launch, pin);

  if (mismatch !== undefined) {
    throw configError(
      configPath,
      `${mismatch}. Run mcp-contract approve ${configPath} to approve what it runs now.`,
    );
  }
}

/**
 * The record beside a config, refused when it lacks a name the config lists.
 * Such a name was never approved as anything: a typo, or added by hand.
 * Refusing it here says so, where hiding it at runtime would not.
 */
function coveringRecord(configPath: string, names: ReadonlyArray<string>): Map<string, Definition> {
  const pinned = recordedTools(configPath);
  const unrecorded = names.filter((name) => !pinned.has(name));

  if (unrecorded.length > 0) {
    throw configError(
      configPath,
      `${unrecorded.map((name) => `"${name}"`).join(', ')} not in the record beside it. ` +
        `Fix the name, or run mcp-contract approve ${configPath} to record the server again.`,
    );
  }

  return pinned;
}

function configError(configPath: string, problem: string): Error {
  return new Error(`${configPath}: ${problem}`);
}

function readConfigFile(configPath: string): Json {
  let text: string;

  try {
    text = readFileSync(configPath, 'utf8');
  } catch {
    throw configError(
      configPath,
      `cannot read it. Create it with: mcp-contract record ${configPath} -- <server command>`,
    );
  }

  try {
    return parseJsonc(text);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);

    throw configError(
      configPath,
      `not valid JSONC (${reason}). Look for a missing comma or quote, or start again: ` +
        `move it aside (mv ${configPath} ${configPath}.bak), then run ` +
        `mcp-contract record ${configPath} -- <server command>`,
    );
  }
}

const COMMAND_PROBLEM = '"server.command" must be a string.';
const ARGS_PROBLEM = '"server.args" must be a list of strings.';

const ENV_PROBLEM = '"server.env" must be a list of environment variable names.';

// Checked in the order a person would fix them: the command, then where it runs, then its arguments.
const STDIO = z.object(
  {
    command: z.string({ error: COMMAND_PROBLEM }),
    cwd: z.string({ error: '"server.cwd" must be a path.' }).nullish(),
    args: z.array(z.string({ error: ARGS_PROBLEM }), { error: ARGS_PROBLEM }).nullish(),
    env: z.array(z.string({ error: ENV_PROBLEM }), { error: ENV_PROBLEM }).optional(),
  },
  { error: COMMAND_PROBLEM },
);

const HEADERS_PROBLEM = '"server.headers" must map header names to strings.';

const REMOTE = z.object({
  url: z.url({
    protocol: /^https?$/u,
    error: '"server.url" must be an http or https URL.',
  }),
  headers: z.record(z.string(), z.string({ error: HEADERS_PROBLEM }), { error: HEADERS_PROBLEM }).optional(),
  env: z.array(z.string({ error: ENV_PROBLEM }), { error: ENV_PROBLEM }).optional(),
});

/** A server the config runs, or one it reaches over HTTP. */
export type ServerSpec =
  | { command: string; args: ReadonlyArray<string>; cwd: string; env?: ReadonlyArray<string> | undefined }
  | { url: string; headers: Readonly<Record<string, string>>; env?: ReadonlyArray<string> | undefined };

/**
 * How the CLI reaches a remote server: through `bridge`, a stdio process that
 * speaks HTTP to it, so wrap and every listing treat it as any other server.
 */
/** A command and its arguments, as a server is started. */
export type Launch = { command: string; args: Array<string> };

export function remoteLaunch(url: string, headers: Readonly<Record<string, string>>): Launch {
  const built = fileURLToPath(new URL('bridge.js', import.meta.url));
  // Run from source in tests, where Node strips the types.
  const bridge = existsSync(built) ? built : fileURLToPath(new URL('bridge.ts', import.meta.url));

  return { command: process.execPath, args: [bridge, url, JSON.stringify(headers)] };
}

function toolNames(key: string) {
  const error = `"${key}" must be a list of tool names.`;

  return z.array(z.string({ error }), { error }).optional();
}

const LISTS = z.object({ allow: toolNames('allow'), deny: toolNames('deny') });

/**
 * Unknown keys are refused, matching the schema, so a misspelled "allow"
 * stops wrap with a message instead of running with no list.
 */
function parseWrapConfig(configPath: string, value: Json) {
  const config = JSON_OBJECT.safeParse(value).data;

  const problem =
    unknownKey(value, ['$schema', 'server', 'allow', 'deny'], '') ??
    unknownKey(config?.server, ['command', 'args', 'cwd', 'url', 'headers', 'env'], 'server.');

  if (problem !== undefined) {
    throw configError(configPath, problem);
  }

  const server = serverOf(configPath, config?.server);

  if (config?.allow !== undefined && config.deny !== undefined) {
    throw configError(configPath, 'use "allow" or "deny", not both.');
  }

  const lists = LISTS.safeParse(config);

  if (!lists.success) {
    throw configError(configPath, firstProblem(lists.error));
  }

  return { server, ...lists.data };
}

/** The "server" block, read as a command to run or a URL to reach by which of the two it names. */
function serverOf(configPath: string, value: Json | undefined) {
  const remote = JSON_OBJECT.safeParse(value).data?.url !== undefined;
  const server = (remote ? REMOTE : STDIO).safeParse(value);

  if (!server.success) {
    throw configError(configPath, firstProblem(server.error));
  }

  return server.data;
}

function unknownKey(
  value: Json | undefined,
  known: ReadonlyArray<string>,
  prefix: string,
): string | undefined {
  const keys = value instanceof Object ? Object.keys(value) : [];
  const key = keys.find((candidate) => !known.includes(candidate));

  return key === undefined
    ? undefined
    : `unknown key "${prefix}${key}"; expected one of: ${known.join(', ')}.`;
}

function firstProblem(error: z.ZodError): string {
  return error.issues[0]?.message ?? error.message;
}

function entryFor(configPath: string) {
  return {
    name: basename(configPath, extname(configPath)),
    // Pinned, so a project config that runs it passes the unpinned-package check.
    entry: { command: 'npx', args: ['-y', `mcp-contract@${packageVersion()}`, 'wrap', resolve(configPath)] },
  };
}

/**
 * Add the entry to a client's MCP config file, creating it if need be. Only how
 * the server starts changes. Other servers, and every other setting on this one
 * (`env`, `disabled`, `timeout`, whatever the client supports), stay as they
 * were, so a rerun keeps your API key and your on/off choice.
 */
export function writeClientConfig(clientPath: string, configPath: string): void {
  const { name, entry } = entryFor(configPath);
  const existing = existsSync(clientPath) ? readClientConfig(clientPath) : {};

  // A remote entry's `url`, and a `type` other than stdio, describe a different
  // transport from the command written here, so those two are dropped.
  const container = containerFor(existing, name);
  const kept = { ...existing[container]?.[name] };
  delete kept.url;

  if (kept.type !== undefined && kept.type !== 'stdio') {
    delete kept.type;
  }

  const merged = {
    ...existing,
    [container]: { ...existing[container], [name]: { ...kept, ...entry } },
  };

  writeFileSync(clientPath, `${JSON.stringify(merged, null, 2)}\n`);
}

/** Claude and Cursor keep servers under `mcpServers`; VS Code under `servers`. */
type Container = 'mcpServers' | 'servers';

/** A client config as JSON, with each server's settings kept whole. */
const CLIENT_CONFIG = z.looseObject({
  mcpServers: z.record(z.string(), JSON_OBJECT).optional(),
  servers: z.record(z.string(), JSON_OBJECT).optional(),
});

function readClientConfig(clientPath: string) {
  let value: Json;

  try {
    value = parseJsonc(readFileSync(clientPath, 'utf8'));
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new Error(`${clientPath}: not valid JSON (${reason}). Fix it, or pass --client-out a new file.`, {
      cause: error,
    });
  }

  const parsed = CLIENT_CONFIG.safeParse(value);

  if (!parsed.success) {
    throw new Error(`${clientPath}: not an MCP client config (${z.prettifyError(parsed.error)}).`);
  }

  return parsed.data;
}

/**
 * Where the entry goes: the container that already holds this server, else the
 * one the file uses, else `mcpServers`. Writing the other one would leave the
 * client running the server bare, beside an entry it never reads.
 */
function containerFor(
  existing: Partial<Record<Container, Record<string, JsonObject>>>,
  name: string,
): Container {
  if (
    existing.servers !== undefined &&
    (Object.hasOwn(existing.servers, name) || existing.mcpServers === undefined)
  ) {
    return 'servers';
  }

  return 'mcpServers';
}

/** The `mcpServers` entry that runs a config, ready to paste. */
export function clientEntry(configPath: string): string {
  const { name, entry } = entryFor(configPath);
  const args = entry.args.map((arg) => JSON.stringify(arg));

  return [`${JSON.stringify(name)}: {`, '  "command": "npx",', `  "args": [${args.join(', ')}]`, '}'].join(
    '\n',
  );
}

/**
 * JSON with comments and trailing commas, which is what a person editing the
 * file will produce. Strings are copied whole, so `//` inside one is safe.
 */
export function parseJsonc(text: string): Json {
  let out = '';

  for (let i = 0; i < text.length;) {
    const token = jsoncToken(text, i);

    // Comments and strings are already out of the way, so a comma at the end
    // of `out` is a trailing comma.
    if (token.text === ']' || token.text === '}') {
      out = out.replace(/,\s*$/, '');
    }

    out += token.text;
    i = token.end;
  }

  return PARSED_JSON.parse(JSON.parse(out));
}

/** JSON.parse returns only JSON values; z.json() would rebuild them and drop a key named __proto__. */
const PARSED_JSON = z.custom<Json>();

type JsoncToken = { text: string; end: number };

/**
 * The token at `start` as it goes into the JSON: a string copied whole, a
 * comment dropped (a line comment keeps its newline), or a single character.
 */
function jsoncToken(text: string, start: number): JsoncToken {
  if (text.startsWith('"', start)) {
    let end = start + 1;

    while (end < text.length && text[end] !== '"') {
      end += text[end] === '\\' ? 2 : 1;
    }

    return { text: text.slice(start, end + 1), end: end + 1 };
  }

  if (text.startsWith('//', start)) {
    const end = text.indexOf('\n', start);

    return { text: '\n', end: end === -1 ? text.length : end + 1 };
  }

  if (text.startsWith('/*', start)) {
    const end = text.indexOf('*/', start + 2);

    return { text: '', end: end === -1 ? text.length : end + 2 };
  }

  return { text: text.charAt(start), end: start + 1 };
}

/**
 * Relative to the config when that is the shorter way to say it, as it is for
 * a config kept beside its server in a repo; otherwise absolute, so a copied
 * file still finds the server.
 */
function storedCwd(configPath: string, cwd: string): string {
  const relativeTo = relative(dirname(resolve(configPath)), cwd) || '.';

  return relativeTo.length <= cwd.length ? relativeTo : cwd;
}

/** The first sentence, and no more than a line's worth of it. */
function clip(text: string, max = 80): string {
  const sentence = /^.*?[.!?](?=\s|$)/.exec(text)?.[0] ?? text;

  return sentence.length > max ? `${sentence.slice(0, max - 1)}…` : sentence;
}
