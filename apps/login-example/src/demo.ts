#!/usr/bin/env node
// A demo to show Claude signing in with Google and two people getting different tools.
// It runs the fake test-server in-process as the upstream, so there is nothing else to start.
import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { promisify } from 'node:util';
import { definePolicy } from 'mcp-authz';
import type { Policy } from 'mcp-authz';
import { listenMcp } from 'mcp-authz/node';
import { listen } from 'mcp-authz-test-server/src/server';
import { google } from './providers';
import { proxyFor } from './proxy';

function required(name: string): string {
  const value = process.env[name];

  if (value === undefined || value === '') {
    throw new Error(`${name} is required. See "Demo: Claude with Google sign-in" in the README.`);
  }

  return value;
}

/** User A reads. User B reads and also writes (update_case, transfer_credit). Anyone else gets a 403. */
export function demoPolicy(
  userA: string,
  userB: string,
): Policy<'cases:read' | 'cases:write' | 'cases:admin' | 'payroll:read'> {
  return definePolicy({
    roles: {
      reader: ['cases:read'],
      editor: ['cases:read', 'cases:write'],
      admin: ['cases:read', 'cases:write', 'cases:admin', 'payroll:read'],
    },
    rules: [
      { match: { email: userA }, role: 'reader' },
      { match: { email: userB }, role: 'editor' },
    ],
  });
}

const run = promisify(execFile);

/** The https origin of OpenTunnel's `name` route, if there is one. */
export async function tunnelOrigin(name: string): Promise<string | undefined> {
  const { stdout } = await run('opentunnel', ['route', 'list']);

  // Each line reads "<name>.<id>.opentunnel.xyz  →  127.0.0.1:<port>".
  const host = stdout
    .split('\n')
    .map((line) => line.trim().split(/\s+/)[0] ?? '')
    .find((candidate) => candidate.startsWith(`${name}.`));

  return host === undefined ? undefined : `https://${host}`;
}

/** Routes `name.<your tunnel>` to the port with OpenTunnel (idempotent) and returns its https origin. */
async function openTunnel(port: number, name: string): Promise<string> {
  await run('opentunnel', ['route', 'add', String(port), '--name', name]);

  const origin = await tunnelOrigin(name);

  if (origin === undefined) {
    throw new Error(`opentunnel has no "${name}" route after adding it.`);
  }

  return origin;
}

function setupGuide(publicUrl: string): string {
  return `
Google Cloud Console → Google Auth Platform
  Audience       Internal (Google Workspace), or External in Testing with USER_A and USER_B as test users
  Data access    openid, .../auth/userinfo.email
  Clients        Create client → Web application
    Authorised JavaScript origins   (leave empty)
    Authorised redirect URIs        https://claude.ai/api/mcp/auth_callback
                                    https://claude.com/api/mcp/auth_callback
                                    http://localhost:8765/oauth/callback   (pnpm demo:client)

Claude → Settings → Connectors → Add custom connector
  Remote MCP server URL   ${publicUrl}
  Advanced settings       OAuth Client ID and Client Secret from the Google client

Then put these in apps/login-example/.env (or export them) and run pnpm demo again:
  GOOGLE_CLIENT_ID=….apps.googleusercontent.com
  USER_A=you@company.com
  USER_B=colleague@company.com
  GOOGLE_CLIENT_SECRET=…   (only pnpm demo:client reads it; the server never needs it)
`;
}

if (import.meta.main) {
  const port = Number(process.env.PORT ?? 8500);
  const publicUrl = process.env.MCP_PUBLIC_URL ?? `${await openTunnel(port, 'mcp')}/mcp`;

  process.stdout.write(setupGuide(publicUrl));

  const missing = ['GOOGLE_CLIENT_ID', 'USER_A', 'USER_B'].filter((name) => (process.env[name] ?? '') === '');

  if (missing.length > 0) {
    process.stdout.write(`\nMissing: ${missing.join(', ')}\n`);
    process.exit(1);
  }

  const resourceServerUrl = new URL(publicUrl);
  const userA = required('USER_A');
  const userB = required('USER_B');

  // test-server reads TOKEN when it starts, and only the proxy knows it.
  const upstreamToken = randomUUID();
  process.env.TOKEN = upstreamToken;
  const upstream = await listen();

  await listenMcp(
    proxyFor(google({ clientId: required('GOOGLE_CLIENT_ID') }), {
      resourceServerUrl,
      upstream: { url: upstream.url, bearer: upstreamToken },
      policy: demoPolicy(userA, userB),
    }),
    {
      port,
      name: 'mcp-authz-google-demo',
      info: { resource: resourceServerUrl.href, 'user A (reader)': userA, 'user B (editor)': userB },
    },
  );
}
