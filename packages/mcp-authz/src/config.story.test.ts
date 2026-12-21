import { createMcpHandler } from '@modelcontextprotocol/server';
import { story } from 'executable-stories-vitest';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { defineConfig, deploymentFrom, diffDeployment, env, fromConfig, validateDeployment } from './config';
import type { DeploymentConfig } from './config';
import { compileOrThrow } from './compile';
import { definePolicy } from './policy';
import { compileFlat } from './testing';
import {
  caseTrackerServer,
  connect,
  ISSUER,
  names,
  PERMISSIONS,
  POLICY,
  PROXY,
  recorded,
  stubIssuer,
  token,
  UPSTREAM,
  rpc,
  useProxyFixture,
} from './__tests__/proxy-fixture';

useProxyFixture();

const AS_CONFIG = z.custom<DeploymentConfig>();

const CONFIG = defineConfig({
  url: PROXY.href,
  login: { provider: 'oidc', issuer: ISSUER },
  servers: { upstream: { url: UPSTREAM.href, bearer: env('UPSTREAM_TOKEN') } },
  audit: 'off',
});

const compiled = async () =>
  compileFlat({ policy: POLICY, permissions: PERMISSIONS, definitions: recorded() });

describe('a deployment config', () => {
  it('serves the policy from a config that names its secrets but holds none', async ({ task }) => {
    story.init(task, { tags: ['config'], covers: ['src/config.ts'] });
    stubIssuer();
    const credentials: Array<string | null> = [];
    const upstream = createMcpHandler(() => caseTrackerServer({ extraTool: true }), { legacy: 'stateless' });

    story.given('a config whose upstream credential is env(UPSTREAM_TOKEN)');
    story.code({ label: 'mcp-authz.config.ts', content: JSON.stringify(CONFIG, null, 2), lang: 'json' });

    const handler = await fromConfig({
      config: CONFIG,
      compiled: await compiled(),
      env: { UPSTREAM_TOKEN: 'service-token' },
      upstreamFetch: async (input, init) => {
        const request = new Request(input, init);

        credentials.push(request.headers.get('authorization'));

        return upstream.fetch(request);
      },
    });

    story.when('a reader lists the tools');
    const client = await connect(handler, await token('dana@acme.com'));
    const tools = names((await client.listTools()).tools);

    story.then('they get the reader tools, and the upstream sees only the service credential');
    expect(tools).toEqual(['get_case', 'search_cases']);
    expect(credentials.every((credential) => credential === 'Bearer service-token')).toBe(true);
    await client.close();
  });

  it('requires DPoP when the login says so', async () => {
    stubIssuer();

    const handler = await fromConfig({
      config: { ...CONFIG, login: { provider: 'oidc', issuer: ISSUER, dpop: 'required' } },
      compiled: await compiled(),
      env: { UPSTREAM_TOKEN: 'service-token' },
    });

    const response = await handler(await rpc('tools/list', {}));

    expect(response.status).toBe(401);
    expect(response.headers.get('www-authenticate')).toContain('DPoP');
  });

  it('refuses an exchange client secret written into the config', async () => {
    const config = AS_CONFIG.parse({
      ...CONFIG,
      servers: {
        upstream: {
          url: UPSTREAM.href,
          exchange: { issuer: 'https://login.vendor.com', clientId: 'proxy', clientSecret: 'plain-secret' },
        },
      },
    });

    const problems = validateDeployment({ config, compiled: await compiled(), env: {} });

    expect(problems.map((problem) => problem.message)).toContain(
      "servers.upstream.exchange.clientSecret must be env('NAME'): a credential in the config is a credential in git.",
    );
  });

  it('refuses to start without the environment it references, naming all of it', async () => {
    await expect(fromConfig({ config: CONFIG, compiled: await compiled(), env: {} })).rejects.toThrow(
      'UPSTREAM_TOKEN is not set',
    );
  });

  it('refuses a credential written into the config, plain http to a remote host, and a server the policy never priced', async () => {
    // As a JSON config would arrive: the types rule a literal secret out, so the check has to.
    const config = AS_CONFIG.parse({
      url: 'http://mcp.acme.com/mcp',
      login: { provider: 'google', clientId: 'client' },
      servers: {
        upstream: { url: UPSTREAM.href, bearer: 'sk-live' },
        billing: { url: 'https://billing.acme.com/mcp', bearer: env('BILLING') },
      },
    });

    expect(validateDeployment({ config, compiled: await compiled() }).map((d) => d.code)).toEqual([
      'insecure-url',
      'literal-credential',
      'server-not-in-policy',
    ]);
  });

  it('refuses a plain http upstream URL given through the environment, before any credential is sent', async ({
    task,
  }) => {
    story.init(task, { tags: ['config', 'security'], covers: ['src/config.ts'] });
    story.given('the upstream URL is env(UPSTREAM_URL), set to plain http on a remote host');

    const config: DeploymentConfig = {
      ...CONFIG,
      servers: { upstream: { url: env('UPSTREAM_URL'), bearer: env('UPSTREAM_TOKEN') } },
    };

    const values = { UPSTREAM_URL: 'http://upstream.vendor.com/mcp', UPSTREAM_TOKEN: 'secret' };

    story.then('validation names the variable and its value, and the deployment will not start');
    expect(validateDeployment({ config, compiled: await compiled(), env: values })).toContainEqual(
      expect.objectContaining({
        code: 'insecure-url',
        message:
          "servers.upstream.url (UPSTREAM_URL) 'http://upstream.vendor.com/mcp' must be https (plain http only on loopback).",
      }),
    );
    await expect(fromConfig({ config, compiled: await compiled(), env: values })).rejects.toThrow(
      'must be https',
    );
  });

  it('refuses an exchange issuer over plain http, whose metadata could be rewritten in transit', async () => {
    const config: DeploymentConfig = {
      ...CONFIG,
      servers: {
        upstream: {
          url: UPSTREAM.href,
          exchange: {
            issuer: 'http://login.vendor.com',
            clientId: 'proxy',
            clientSecret: env('EXCHANGE_SECRET'),
          },
        },
      },
    };

    expect(validateDeployment({ config, compiled: await compiled() })).toContainEqual(
      expect.objectContaining({
        code: 'insecure-url',
        message:
          "servers.upstream.exchange.issuer 'http://login.vendor.com' must be https (plain http only on loopback).",
      }),
    );
  });

  it('refuses a Clerk login URL over plain http, where callers tokens would be sent', async () => {
    const config: DeploymentConfig = {
      ...CONFIG,
      login: { provider: 'clerk', url: 'http://clerk.example', allowUnboundTokens: true },
    };

    expect(validateDeployment({ config, compiled: await compiled() })).toContainEqual(
      expect.objectContaining({
        code: 'insecure-url',
        message: "login.url 'http://clerk.example' must be https (plain http only on loopback).",
      }),
    );
  });

  it('accepts a policy typed by its own permissions', async () => {
    const typed = await compileOrThrow({
      policy: definePolicy({
        roles: { reader: ['read'] },
        rules: [{ match: { sub: 'alice' }, role: 'reader' }],
        servers: { upstream: { tools: { get_case: 'read' } } },
      }),
      contracts: { upstream: { get_case: { name: 'get_case', inputSchema: { type: 'object' } } } },
    });

    expect(validateDeployment({ config: CONFIG, compiled: typed })).toEqual([]);
  });

  it('warns about a priced server this deployment does not front', async () => {
    const config: DeploymentConfig = { ...CONFIG, servers: {} };

    expect(validateDeployment({ config, compiled: await compiled() })).toMatchObject([
      { severity: 'warning', code: 'server-not-deployed', server: 'upstream' },
    ]);
  });

  it('refuses to start when the config is not valid', async () => {
    await expect(
      fromConfig({
        config: { ...CONFIG, url: 'not a url' },
        compiled: await compiled(),
        env: { UPSTREAM_TOKEN: 'x' },
      }),
    ).rejects.toThrow("url 'not a url' is not a URL.");
  });

  it('refuses a deployed server the policy never priced, before anything starts', async () => {
    const config: DeploymentConfig = {
      ...CONFIG,
      servers: { ...CONFIG.servers, other: { url: 'https://other.acme.com/mcp', bearer: env('OTHER') } },
    };

    await expect(
      fromConfig({ config, compiled: await compiled(), env: { UPSTREAM_TOKEN: 'x', OTHER: 'y' } }),
    ).rejects.toThrow("'other' is deployed, but the policy prices nothing on it");
  });

  it('names env() variables the way a shell does', () => {
    expect(env('GOOGLE_CLIENT_ID')).toEqual({ $env: 'GOOGLE_CLIENT_ID' });
    expect(() => env('google-client')).toThrow('upper case letters');
  });
});

describe('diffDeployment', () => {
  it('finds nothing between a config and itself', () => {
    expect(diffDeployment(CONFIG, CONFIG)).toEqual([]);
  });

  it('marks who can sign in, where calls go and with what credential as trust-boundary changes', () => {
    const after: DeploymentConfig = {
      ...CONFIG,
      port: 9000,
      login: { provider: 'google', clientId: env('GOOGLE_CLIENT_ID') },
      servers: { upstream: { url: 'https://upstream.elsewhere.com/mcp', bearer: env('NEW_TOKEN') } },
    };

    expect(diffDeployment(CONFIG, after)).toEqual([
      { path: 'login.clientId', after: 'env(GOOGLE_CLIENT_ID)', trustBoundary: true, needsReview: false },
      { path: 'login.issuer', before: ISSUER, trustBoundary: true, needsReview: false },
      { path: 'login.provider', before: 'oidc', after: 'google', trustBoundary: true, needsReview: false },
      { path: 'port', after: '9000', trustBoundary: false, needsReview: false },
      {
        path: 'servers.upstream.bearer',
        before: 'env(UPSTREAM_TOKEN)',
        after: 'env(NEW_TOKEN)',
        trustBoundary: true,
        needsReview: true,
      },
      {
        path: 'servers.upstream.url',
        before: UPSTREAM.href,
        after: 'https://upstream.elsewhere.com/mcp',
        trustBoundary: true,
        needsReview: false,
      },
    ]);
  });
});

const RPC = z.object({ id: z.union([z.string(), z.number()]), method: z.string() });

describe('a deployment reloaded in your own entry point', () => {
  it('keeps a running task with the person who started it, from one build to the next', async ({ task }) => {
    story.init(task, { tags: ['config', 'tasks'], covers: ['src/config.ts'] });
    stubIssuer();
    const upstream = createMcpHandler(() => caseTrackerServer(), { legacy: 'stateless' });

    // The upstream runs get_case as a task, and answers a poll for it.
    const upstreamFetch = async (input: string | URL | Request, init?: RequestInit) => {
      const request = new Request(input, init);
      const { id, method } = RPC.parse(await request.clone().json());

      if (method === 'tools/call') {
        const result = { resultType: 'task', taskId: 'task-1', status: 'working', ttlMs: 60_000 };

        return Response.json({ jsonrpc: '2.0', id, result });
      }

      if (method === 'tasks/get') {
        return Response.json({
          jsonrpc: '2.0',
          id,
          result: { resultType: 'complete', taskId: 'task-1', status: 'working' },
        });
      }

      return upstream.fetch(request);
    };

    story.given('deploymentFrom with no tasks store of its own');

    const deploy = deploymentFrom({
      config: CONFIG,
      env: { UPSTREAM_TOKEN: 'service-token' },
      upstreamFetch,
    });

    const before = await deploy(await compiled());

    const started = await before(
      await rpc('tools/call', { name: 'get_case', arguments: { id: 'C-1' } }, { name: 'get_case' }),
    );

    expect(started.status).toBe(200);

    story.when('the policy is built again and the person polls their task');
    const after = await deploy(await compiled());
    const polled = await after(await rpc('tasks/get', { taskId: 'task-1' }, { name: 'task-1' }));

    story.then('the new build still knows whose task it is');
    expect(polled.status).toBe(200);
  });
});
