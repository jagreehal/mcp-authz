import { z } from 'zod';
import type { CompiledPolicy, Diagnostic } from './compile';
import { discoverOAuth } from './discovery';
import { providerLogin } from './login';
import { clerk, github, google, microsoft, okta } from './providers';
import type { Provider } from './providers';
import { withCodeMode } from './code-mode';
import { tokenExchange } from './exchange';
import type { TokenExchangeOptions } from './exchange';
import type { CodeModeOptions } from './code-mode';
import { createPortal } from './portal';
import { authenticatorFor, createMcpProxy } from './proxy';
import type { McpProxyOptions } from './proxy';
import type { ApprovalSink, AuditSink } from './tools';
import { memoryTaskStore } from './proxy-tasks';
import type { TaskStore } from './proxy-tasks';
import { verifierFor } from './verifier';

/**
 * Where a deployment runs, who signs in and which servers it fronts: the half
 * of the setup a platform team owns, beside the policy security owns.
 *
 * It is data. A secret appears only as a reference (`env('NAME')`), so the
 * file can be reviewed, diffed and committed, and `diffDeployment` can say
 * which change moves a trust boundary without reading a single secret.
 */

/** A value read from the environment when the deployment starts. */
export type EnvRef = { readonly $env: string };

/** A literal, or a reference to the environment. */
export type Setting = string | EnvRef;

export function env(name: string): EnvRef {
  if (!/^[A-Z_][A-Z0-9_]*$/u.test(name)) {
    throw new Error(`env('${name}'): an environment variable name is upper case letters, digits and _.`);
  }

  return { $env: name };
}

export type LoginConfig =
  /** Any OpenID provider issuing JWT access tokens for this server; its metadata is discovered at start. */
  | {
      provider: 'oidc';
      issuer: Setting;
      requireEmail?: boolean;
      /** Trust this issuer to vouch for the client acting for the caller, so boundaries can key on it. */
      trustClientId?: boolean;
      /** Require DPoP-bound tokens and a proof with every request (RFC 9449). */
      dpop?: 'required';
    }
  | { provider: 'google'; clientId: Setting }
  | { provider: 'github'; clientId: Setting; clientSecret: EnvRef }
  | {
      provider: 'okta';
      url: Setting;
      clientId: Setting;
      clientSecret: EnvRef;
      authServerId?: Setting;
      clientAuth?: 'client_secret_basic' | 'client_secret_post';
    }
  /** No check that a token was issued for this server: `allowUnboundTokens` must say so. */
  | { provider: 'microsoft'; tenant?: Setting; allowUnboundTokens: true }
  | { provider: 'clerk'; url: Setting; allowUnboundTokens: true };

/** An authorization server the proxy authenticates to, pinned by issuer. */
export type ExchangeClient = { issuer: Setting; clientId: Setting; clientSecret: EnvRef };

/**
 * Per-user upstream tokens: each caller's token exchanged at the upstream's
 * authorization server (RFC 8693), or, with `identityAssertion`, through the
 * caller's IdP first (ID-JAG).
 */
export type ExchangeConfig = ExchangeClient & {
  /** The resource the token is for. Defaults to the server's `url`. */
  resource?: Setting;
  scope?: string;
  identityAssertion?: ExchangeClient;
};

export type ServerConfig =
  | {
      /** The upstream MCP endpoint. */
      url: Setting;
      /** The service credential the proxy forwards with. A reference only: never the secret itself. */
      bearer: EnvRef;
    }
  | { url: Setting; exchange: ExchangeConfig };

/** Each of a server's settings by path, credentials included. */
function serverFields(name: string, server: ServerConfig): Array<[string, Setting | undefined]> {
  const at = `servers.${name}`;

  if ('bearer' in server) {
    return [
      [`${at}.url`, server.url],
      [`${at}.bearer`, server.bearer],
    ];
  }

  const { exchange } = server;
  const assertion = exchange.identityAssertion;

  return [
    [`${at}.url`, server.url],
    [`${at}.exchange.issuer`, exchange.issuer],
    [`${at}.exchange.clientId`, exchange.clientId],
    [`${at}.exchange.clientSecret`, exchange.clientSecret],
    [`${at}.exchange.resource`, exchange.resource],
    [`${at}.exchange.scope`, exchange.scope],
    [`${at}.exchange.identityAssertion.issuer`, assertion?.issuer],
    [`${at}.exchange.identityAssertion.clientId`, assertion?.clientId],
    [`${at}.exchange.identityAssertion.clientSecret`, assertion?.clientSecret],
  ];
}

/** The settings that hold a credential, by path. */
const CREDENTIAL_PATH = /(?:bearer|clientSecret)$/u;

/** The server's credentials: each must be a reference, never the secret. */
function credentialsOf(name: string, server: ServerConfig): Array<[string, Setting | undefined]> {
  return serverFields(name, server).filter(([path]) => CREDENTIAL_PATH.test(path));
}

export type DeploymentConfig = {
  /** This deployment's public MCP URL: the resource tokens are minted for. */
  url: Setting;
  /** Defaults to 8000. */
  port?: number;
  /** The policy document, relative to this file. Defaults to `mcp-authz.policy.ts`, or `mcp-authz.policy.json` when there is no `.ts`. */
  policy?: string;
  /** The contracts directory, relative to this file. Defaults to `contracts`. */
  contracts?: string;
  login: LoginConfig;
  /** Each upstream the policy prices, by the name the policy gives it. */
  servers: Readonly<Record<string, ServerConfig>>;
  /** Where audit events go. Defaults to `console`: one JSON line per event on stdout. */
  audit?: 'console' | 'off';
  /** Names this deployment in every audit event. */
  emitter?: string;
  /**
   * Adds an `execute` tool whose scripts call the caller's tools as the caller,
   * each call priced and audited. Implies the portal's `server__name` names.
   */
  codeMode?: CodeModeOptions;
  /**
   * Signs the `requestState` a client holds while a call waits for input, at
   * least 32 characters. Set it when more than one instance serves the
   * deployment, so any of them can resume a call another started.
   */
  requestStateKey?: EnvRef;
};

const ENV_REF = z.strictObject({ $env: z.string() });
const SETTING = z.union([z.string(), ENV_REF]);

// A literal passes here so validateDeployment can say which field must be env('NAME').
const CREDENTIAL = z.custom<EnvRef>((value) => SETTING.safeParse(value).success);

const EXCHANGE_CLIENT = z.strictObject({ issuer: SETTING, clientId: SETTING, clientSecret: CREDENTIAL });

const SERVER = z.union([
  z.strictObject({ url: SETTING, bearer: CREDENTIAL }),
  z.strictObject({
    url: SETTING,
    exchange: EXCHANGE_CLIENT.extend({
      resource: SETTING.optional(),
      scope: z.string().optional(),
      identityAssertion: EXCHANGE_CLIENT.optional(),
    }),
  }),
]);

const LOGIN = z.discriminatedUnion('provider', [
  z.strictObject({
    provider: z.literal('oidc'),
    issuer: SETTING,
    requireEmail: z.boolean().optional(),
    trustClientId: z.boolean().optional(),
    dpop: z.literal('required').optional(),
  }),
  z.strictObject({ provider: z.literal('google'), clientId: SETTING }),
  z.strictObject({ provider: z.literal('github'), clientId: SETTING, clientSecret: CREDENTIAL }),
  z.strictObject({
    provider: z.literal('okta'),
    url: SETTING,
    clientId: SETTING,
    clientSecret: CREDENTIAL,
    authServerId: SETTING.optional(),
    clientAuth: z.enum(['client_secret_basic', 'client_secret_post']).optional(),
  }),
  z.strictObject({
    provider: z.literal('microsoft'),
    tenant: SETTING.optional(),
    allowUnboundTokens: z.literal(true),
  }),
  z.strictObject({ provider: z.literal('clerk'), url: SETTING, allowUnboundTokens: z.literal(true) }),
]);

/** A config as a file or a module holds it: every field checked, a literal credential left to validateDeployment. */
export const DEPLOYMENT_CONFIG: z.ZodType<DeploymentConfig> = z.strictObject({
  url: SETTING,
  port: z.number().int().optional(),
  policy: z.string().optional(),
  contracts: z.string().optional(),
  login: LOGIN,
  servers: z.record(z.string(), SERVER),
  audit: z.enum(['console', 'off']).optional(),
  emitter: z.string().optional(),
  codeMode: z.strictObject({ timeoutMs: z.number().optional(), maxCalls: z.number().optional() }).optional(),
  requestStateKey: ENV_REF.optional(),
});

/** Identity, for the types: a config file default-exports `defineConfig({...})`. */
export function defineConfig<const T extends DeploymentConfig>(config: T): T {
  return config;
}

export type Env = Readonly<Record<string, string | undefined>>;

function isRef(value: Setting | boolean | number | undefined): value is EnvRef {
  return typeof value === 'object';
}

/** Every reference a config makes, so a missing one is reported with all the others. */
function envNames(config: DeploymentConfig): Array<string> {
  const settings: Array<Field> = [
    config.url,
    config.requestStateKey,
    ...Object.values(config.login),
    ...Object.entries(config.servers).flatMap(([name, server]) =>
      serverFields(name, server).map(([, value]) => value),
    ),
  ];

  return [...new Set(settings.flatMap((value) => (isRef(value) ? [value.$env] : [])))];
}

/** A setting's value: validateDeployment has already refused a reference the environment does not set. */
function resolver(values: Env): (setting: Setting) => string {
  return (setting) => (isRef(setting) ? (values[setting.$env] ?? '') : setting);
}

type Login = Pick<
  McpProxyOptions,
  'oauthMetadata' | 'tokenVerifier' | 'verifier' | 'requiredScopes' | 'dpop'
>;

type OidcLogin = Extract<LoginConfig, { provider: 'oidc' }>;

/** OIDC: JWT access tokens, verified against the issuer's published keys. */
async function oidcLoginOf(oidc: OidcLogin, read: (setting: Setting) => string): Promise<Login> {
  const login: Login = {
    oauthMetadata: await discoverOAuth(read(oidc.issuer)),
    verifier: { requireEmail: oidc.requireEmail !== false, trustClientId: oidc.trustClientId === true },
  };

  if (oidc.dpop === 'required') {
    login.dpop = 'required';
  }

  return login;
}

function providerOf(
  login: LoginConfig,
  read: (setting: Setting) => string,
  resource: URL,
): Provider | undefined {
  switch (login.provider) {
    case 'google': {
      return google({ clientId: read(login.clientId) });
    }

    case 'github': {
      return github({ clientId: read(login.clientId), clientSecret: read(login.clientSecret) });
    }

    case 'okta': {
      return okta({
        url: read(login.url),
        authServerId: login.authServerId === undefined ? undefined : read(login.authServerId),
        clientId: read(login.clientId),
        clientSecret: read(login.clientSecret),
        clientAuth: login.clientAuth,
        resourceServerUrl: resource,
      });
    }

    case 'microsoft': {
      return microsoft({ tenant: login.tenant === undefined ? undefined : read(login.tenant) });
    }

    case 'clerk': {
      return clerk({ url: read(login.url) });
    }

    case 'oidc': {
      return undefined;
    }
  }
}

async function loginOf(
  login: LoginConfig,
  read: (setting: Setting) => string,
  resource: URL,
): Promise<Login> {
  const provider = providerOf(login, read, resource);

  if (provider === undefined) {
    if (login.provider !== 'oidc') {
      throw new Error(`No login provider '${login.provider}'.`);
    }

    return oidcLoginOf(login, read);
  }

  const allowUnboundTokens = 'allowUnboundTokens' in login && login.allowUnboundTokens;

  return {
    ...providerLogin(provider, { resourceServerUrl: resource, allowUnboundTokens }),
    requiredScopes: provider.scopes,
  };
}

const consoleAudit: AuditSink = (event) => {
  process.stdout.write(`${JSON.stringify(event)}\n`);
};

export type FromConfigOptions<P extends string = string> = {
  config: DeploymentConfig;
  /** The policy compiled against its contracts: `compileOrThrow`, or what `serve` compiles from the files. */
  compiled: CompiledPolicy<P>;
  env: Env;
  /** Asked before a capability priced with approval. Required when the policy prices one. */
  onApproval?: ApprovalSink;
  /** How the proxy reaches the upstream: to trace it, or to test without a network. */
  upstreamFetch?: typeof globalThis.fetch;
  /** Told the deployment's warnings, such as a priced server it does not front. Errors throw instead. */
  onWarnings?: (warnings: ReadonlyArray<Diagnostic>) => void;
  /** Who started each task. Defaults to memory: share one store when more than one instance serves the deployment. */
  tasks?: TaskStore;
};

/**
 * The deployment as a fetch handler: Node (`serve`, `listenMcp`), Workers or
 * Vercel. Reads no files, so a bundle can pass the policy and contracts it
 * imported.
 */
export async function fromConfig<P extends string>(
  options: FromConfigOptions<P>,
): Promise<(request: Request) => Promise<Response>> {
  return deploymentFrom<P>(options)(options.compiled);
}

/**
 * `fromConfig` for one policy after another, as a reload serves them. The
 * login is resolved once: discovery is not asked again, and the verifier keeps
 * the signing keys it has fetched.
 */
export function deploymentFrom<P extends string>(
  options: Omit<FromConfigOptions<P>, 'compiled'>,
): (compiled: CompiledPolicy<P>) => Promise<(request: Request) => Promise<Response>> {
  const { config } = options;
  // Shared by every build, so a running task still answers to the person who started it.
  const tasks = options.tasks ?? memoryTaskStore();
  let signedIn: Promise<SignIn> | undefined;

  return async (compiled) => {
    checkDeployment(options, compiled);

    const read = resolver(options.env);
    const resourceServerUrl = new URL(read(config.url));
    signedIn ??= signIn(config.login, read, resourceServerUrl).catch((error: unknown) => {
      signedIn = undefined;
      throw error;
    });

    return handlerFor({ ...options, tasks, compiled }, { resourceServerUrl, ...(await signedIn) }, read);
  };
}

/** Refuses a deployment with errors, after telling `onWarnings` the rest. */
function checkDeployment<P extends string>(
  options: Omit<FromConfigOptions<P>, 'compiled'>,
  compiled: CompiledPolicy<P>,
): void {
  const diagnostics = validateDeployment({ config: options.config, compiled, env: options.env });
  const problems = diagnostics.filter((diagnostic) => diagnostic.severity === 'error');

  options.onWarnings?.(diagnostics.filter((diagnostic) => diagnostic.severity !== 'error'));

  if (problems.length > 0) {
    throw new Error(`The deployment is not valid:\n  ${problems.map((p) => p.message).join('\n  ')}`);
  }
}

type SignIn = Omit<Login, 'verifier'> & Pick<McpProxyOptions, 'tokenVerifier' | 'identityFromAuth'>;

/** The login, with its verifier built: built once, it keeps the keys it fetched. */
async function signIn(
  login: LoginConfig,
  read: (setting: Setting) => string,
  resourceServerUrl: URL,
): Promise<SignIn> {
  const resolvedLogin = await loginOf(login, read, resourceServerUrl);
  const resolved = verifierFor({ ...resolvedLogin, resourceServerUrl });
  const { oauthMetadata, requiredScopes, dpop } = resolvedLogin;

  const signedIn: SignIn = {
    oauthMetadata,
    tokenVerifier: resolved.tokenVerifier,
    identityFromAuth: resolved.mapIdentity,
  };

  if (requiredScopes !== undefined) {
    signedIn.requiredScopes = requiredScopes;
  }

  if (dpop !== undefined) {
    signedIn.dpop = dpop;
  }

  return signedIn;
}

function handlerFor<P extends string>(
  options: FromConfigOptions<P>,
  login: SignIn & { resourceServerUrl: URL },
  read: (setting: Setting) => string,
): (request: Request) => Promise<Response> {
  const { config, compiled } = options;

  const shared = sharedOptions(options, { ...login, compiled }, read);

  // Each server behind its own proxy, with its own credential: one upstream's key never reaches another.
  const proxies = Object.fromEntries(
    Object.entries(config.servers).map(([name, server]) => {
      const upstream: McpProxyOptions<P>['upstream'] = {
        url: read(server.url),
        bearer: credentialFor(server, read),
      };

      if (options.upstreamFetch !== undefined) {
        upstream.fetch = options.upstreamFetch;
      }

      return [name, createMcpProxy<P>({ ...shared, server: name, upstream })];
    }),
  );

  const [only, ...more] = Object.values(proxies);

  if (only !== undefined && more.length === 0 && config.codeMode === undefined) {
    // One server keeps its bare names, and its proxy checks each caller itself.
    return only;
  }

  // Several are a portal, each name prefixed with its server's. It checks each caller once, at its edge.
  const authenticate = authenticatorFor(shared);
  const portal = createPortal({ servers: proxies, compiled, authenticate });

  return config.codeMode === undefined ? portal : withCodeMode(portal, authenticate, config.codeMode);
}

/** What every server's proxy shares: the login, the policy, and the deployment-wide settings. */
function sharedOptions<P extends string>(
  { config, onApproval, tasks }: FromConfigOptions<P>,
  base: Omit<McpProxyOptions<P>, 'server' | 'upstream'>,
  read: (setting: Setting) => string,
): Omit<McpProxyOptions<P>, 'server' | 'upstream'> {
  const shared = { ...base };

  if (onApproval !== undefined) {
    shared.onApproval = onApproval;
  }

  if (config.audit !== 'off') {
    shared.onAudit = consoleAudit;
  }

  if (config.emitter !== undefined) {
    shared.emitter = config.emitter;
  }

  if (config.requestStateKey !== undefined) {
    shared.requestStateKey = read(config.requestStateKey);
  }

  if (tasks !== undefined) {
    shared.tasks = tasks;
  }

  return shared;
}

/** What the proxy forwards with: the service credential, or each caller's exchanged token. */
function credentialFor<P extends string>(
  server: ServerConfig,
  read: (setting: Setting) => string,
): McpProxyOptions<P>['upstream']['bearer'] {
  if ('bearer' in server) {
    return read(server.bearer);
  }

  const { exchange } = server;

  const client = (as: ExchangeClient) => ({
    issuer: read(as.issuer),
    clientId: read(as.clientId),
    clientSecret: read(as.clientSecret),
  });

  const options: TokenExchangeOptions = {
    ...client(exchange),
    resource: read(exchange.resource ?? server.url),
  };

  if (exchange.scope !== undefined) {
    options.scope = exchange.scope;
  }

  if (exchange.identityAssertion !== undefined) {
    options.identityAssertion = client(exchange.identityAssertion);
  }

  return tokenExchange(options);
}

/** Loopback, where plain HTTP is fine for development. */
function isLoopback(url: URL): boolean {
  return ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
}

/**
 * Every URL the deployment sends a credential to, or trusts the answers of:
 * its own, each upstream's, and each issuer whose metadata it reads.
 */
function urlSettings(config: DeploymentConfig): Array<[string, Setting]> {
  const settings: Array<[string, Setting]> = [['url', config.url]];

  // By field, not by provider, so a provider added later cannot be missed.
  if ('issuer' in config.login) {
    settings.push(['login.issuer', config.login.issuer]);
  }

  if ('url' in config.login) {
    settings.push(['login.url', config.login.url]);
  }

  for (const [name, server] of Object.entries(config.servers)) {
    settings.push([`servers.${name}.url`, server.url]);

    if ('exchange' in server) {
      settings.push([`servers.${name}.exchange.issuer`, server.exchange.issuer]);

      if (server.exchange.identityAssertion !== undefined) {
        settings.push([
          `servers.${name}.exchange.identityAssertion.issuer`,
          server.exchange.identityAssertion.issuer,
        ]);
      }
    }
  }

  return settings;
}

/** A URL setting checked as it will be used: an environment reference by the value it resolves to. */
function urlProblem(label: string, setting: Setting, values: Env | undefined): Diagnostic | undefined {
  const value = isRef(setting) ? values?.[setting.$env] : setting;
  const named = isRef(setting) ? `${label} (${setting.$env})` : label;

  // An unset reference is reported once, with every other missing one.
  if (value === undefined || value === '') {
    return undefined;
  }

  const url = URL.parse(value);

  if (url === null) {
    return { severity: 'error', code: 'bad-url', message: `${named} '${value}' is not a URL.` };
  }

  return url.protocol === 'https:' || isLoopback(url)
    ? undefined
    : {
        severity: 'error',
        code: 'insecure-url',
        message: `${named} '${value}' must be https (plain http only on loopback).`,
      };
}

export type ValidateDeploymentOptions<P extends string = string> = {
  config: DeploymentConfig;
  compiled: CompiledPolicy<P>;
  /** When given, every reference the config makes must be set in it. */
  env?: Env;
};

/** What would make this deployment unsafe or broken, before it starts. */
export function validateDeployment<P extends string>({
  config,
  compiled,
  env: values,
}: ValidateDeploymentOptions<P>): Array<Diagnostic> {
  return [
    ...urlSettings(config).map(([label, setting]) => urlProblem(label, setting, values)),
    ...Object.entries(config.servers).flatMap(([name, server]) => serverProblems(name, server, compiled)),
    ...undeployed(config, compiled),
    ...(values === undefined ? [] : missingEnv(config, values)),
  ].filter((diagnostic) => diagnostic !== undefined);
}

/** A literal credential, or a server the policy never priced. */
function serverProblems<P extends string>(
  name: string,
  server: ServerConfig,
  compiled: CompiledPolicy<P>,
): Array<Diagnostic> {
  const problems: Array<Diagnostic> = credentialsOf(name, server)
    .filter(([, credential]) => credential !== undefined && !isRef(credential))
    .map(([path]) => ({
      severity: 'error',
      code: 'literal-credential',
      server: name,
      message: `${path} must be env('NAME'): a credential in the config is a credential in git.`,
    }));

  if (!compiled.servers.has(name)) {
    problems.push({
      severity: 'error',
      code: 'server-not-in-policy',
      server: name,
      message: `'${name}' is deployed, but the policy prices nothing on it: every call would be refused.`,
    });
  }

  return problems;
}

/** Each server the policy prices that this deployment does not front. */
function undeployed<P extends string>(
  config: DeploymentConfig,
  compiled: CompiledPolicy<P>,
): Array<Diagnostic> {
  return [...compiled.servers.keys()].flatMap((name): Array<Diagnostic> =>
    config.servers[name] === undefined
      ? [
          {
            severity: 'warning',
            code: 'server-not-deployed',
            server: name,
            message: `The policy prices '${name}', but this deployment does not front it.`,
          },
        ]
      : [],
  );
}

/** Each reference the config makes that the environment does not set. */
function missingEnv(config: DeploymentConfig, values: Env): Array<Diagnostic> {
  return envNames(config)
    .filter((name) => (values[name] ?? '') === '')
    .map((name) => ({ severity: 'error', code: 'missing-env', message: `${name} is not set.` }));
}

/** One setting that differs between two configs. */
export type DeploymentChange = {
  path: string;
  before?: string;
  after?: string;
  /** Moves who can sign in, where calls go, with what credential, or what is recorded. */
  trustBoundary: boolean;
  /** Said for a credential reference: its value is never read, so a person has to look. */
  needsReview: boolean;
};

// Code mode is one: it gives every caller a tool that runs code.
const TRUST_BOUNDARY = [/^url$/u, /^login\./u, /^servers\./u, /^audit$/u, /^codeMode/u];

type Field = Setting | boolean | number | undefined;

function text(value: Field): string | undefined {
  if (value === undefined) {
    return undefined;
  }

  return isRef(value) ? `env(${value.$env})` : String(value);
}

/** Every setting by path, a reference written as `env(NAME)` so two configs compare without reading a secret. */
function settingsOf(config: DeploymentConfig): Map<string, string> {
  const fields: Array<[string, Field]> = [
    ['url', config.url],
    ['port', config.port],
    ['policy', config.policy],
    ['contracts', config.contracts],
    ['audit', config.audit],
    ['emitter', config.emitter],
    ['codeMode', config.codeMode !== undefined],
    ['codeMode.timeoutMs', config.codeMode?.timeoutMs],
    ['codeMode.maxCalls', config.codeMode?.maxCalls],
    ['requestStateKey', config.requestStateKey],
    ...Object.entries(config.login).map(([key, value]): [string, Field] => [`login.${key}`, value]),
    ...Object.entries(config.servers).flatMap(([name, server]) => serverFields(name, server)),
  ];

  return new Map(
    fields.flatMap(([path, value]) => {
      const written = text(value);

      return written === undefined ? [] : [[path, written]];
    }),
  );
}

/**
 * Which settings changed, and which of those move a trust boundary. It knows
 * the fields above; an infrastructure change outside the config is not here.
 */
export function diffDeployment(before: DeploymentConfig, after: DeploymentConfig): Array<DeploymentChange> {
  const [was, now] = [settingsOf(before), settingsOf(after)];

  return [...new Set([...was.keys(), ...now.keys()])].toSorted().flatMap((path) => {
    if (was.get(path) === now.get(path)) {
      return [];
    }

    const change: DeploymentChange = {
      path,
      trustBoundary: TRUST_BOUNDARY.some((pattern) => pattern.test(path)),
      needsReview: CREDENTIAL_PATH.test(path),
    };

    const [old, current] = [was.get(path), now.get(path)];

    if (old !== undefined) {
      change.before = old;
    }

    if (current !== undefined) {
      change.after = current;
    }

    return [change];
  });
}
