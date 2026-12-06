#!/usr/bin/env node
// Signs in to the demo with Google through the AI SDK's MCP client, as Claude
// would, and lists the tools that person gets. Run it once as each user.
import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { auth, createMCPClient } from '@ai-sdk/mcp';
import type { OAuthAuthorizationServerInformation, OAuthClientProvider, OAuthTokens } from '@ai-sdk/mcp';
import { createGuardedFetch } from 'guarded-fetch';
import { tunnelOrigin } from './demo';

const GOOGLE = 'https://accounts.google.com';
const CALLBACK_PORT = 8765;
const REDIRECT_URL = `http://localhost:${CALLBACK_PORT}/oauth/callback`;

function required(name: string): string {
  const value = process.env[name];

  if (value === undefined || value === '') {
    throw new Error(`${name} is required. See "Demo: Claude with Google sign-in" in the README.`);
  }

  return value;
}

/**
 * Google as a pre-registered confidential client, for one person.
 * Tokens live in memory for one run; a web app keeps one provider and store per signed-in user.
 */
function googleClient(clientId: string, clientSecret: string): OAuthClientProvider {
  let tokens: OAuthTokens | undefined;
  let verifier = '';
  let state: string | undefined;
  let server: OAuthAuthorizationServerInformation | undefined;

  return {
    get redirectUrl() {
      return REDIRECT_URL;
    },
    get clientMetadata() {
      return { redirect_uris: [REDIRECT_URL], client_name: 'mcp-authz demo client' };
    },
    // The issuer binds the secret to Google, so the SDK will not send it anywhere else.
    clientInformation: () => ({ client_id: clientId, client_secret: clientSecret, issuer: GOOGLE }),
    tokens: () => tokens,
    saveTokens: (next) => {
      tokens = next;
    },
    saveCodeVerifier: (next) => {
      verifier = next;
    },
    codeVerifier: () => verifier,
    // A fresh state per sign-in, so a callback this run did not start is refused.
    state: () => randomUUID(),
    saveState: (next) => {
      state = next;
    },
    storedState: () => state,
    // The SDK pins the authorization server it discovered, so the code exchange goes to the same one.
    saveAuthorizationServerInformation: (next) => {
      server = next;
    },
    authorizationServerInformation: () => server,
    redirectToAuthorization: (url) => {
      process.stdout.write(`Opening Google sign-in. If no browser opens, visit:\n${url.href}\n`);
      execFile('open', [url.href], () => undefined);
    },
    validateAuthorizationServerURL: (_server, authorizationServer) => {
      if (new URL(authorizationServer).origin !== GOOGLE) {
        throw new Error(`Refusing an authorization server other than Google: ${String(authorizationServer)}`);
      }
    },
  };
}

/** Resolves with the URL Google sends the browser back to, then stops listening. */
function waitForCallback(): Promise<URL> {
  return new Promise((resolve) => {
    const server = createServer((request, response) => {
      const url = new URL(request.url ?? '/', REDIRECT_URL);

      if (url.pathname !== '/oauth/callback') {
        response.writeHead(404).end();

        return;
      }

      response.end('Back to the terminal: it finishes the sign-in there.');
      server.close();
      resolve(url);
    });

    server.listen(CALLBACK_PORT, 'localhost');
  });
}

if (import.meta.main) {
  const origin = process.env.MCP_PUBLIC_URL ?? `${(await tunnelOrigin('mcp')) ?? ''}/mcp`;
  const serverUrl = new URL(origin);
  const provider = googleClient(required('GOOGLE_CLIENT_ID'), required('GOOGLE_CLIENT_SECRET'));
  // Google is on another origin than the MCP server, which the SDK only reaches through a guarded fetch.
  // The MCP origin is our own config, so it may be local (a tunnel's loopback end, or localhost when testing).
  const fetch = createGuardedFetch({ trustedOrigins: [serverUrl.origin] });

  try {
    const callback = waitForCallback();

    if ((await auth(provider, { serverUrl, fetchFn: fetch })) === 'REDIRECT') {
      const url = await callback;

      await auth(provider, {
        serverUrl,
        fetchFn: fetch,
        authorizationCode: url.searchParams.get('code') ?? '',
        callbackState: url.searchParams.get('state') ?? undefined,
        callbackIssuer: url.searchParams.get('iss') ?? undefined,
      });
    }

    const client = await createMCPClient({
      transport: { type: 'http', url: serverUrl.href, authProvider: provider, fetch, redirect: 'error' },
    });

    try {
      const { tools } = await client.listTools();
      const names = tools.map((tool) => tool.name).toSorted();

      process.stdout.write(`\nSigned in. This person gets ${names.length} tools:\n  ${names.join('\n  ')}\n`);

      if (!names.includes('transfer_credit')) {
        process.stdout.write('\nNo transfer_credit: this person cannot move money.\n');
      } else if (process.argv.includes('--transfer')) {
        const result = await client.callTool({ name: 'transfer_credit', arguments: { amount: 50 } });

        process.stdout.write(`\ntransfer_credit(50): ${JSON.stringify(result.content)}\n`);
      } else {
        process.stdout.write('\nThis person can transfer credit. Run again with --transfer to call it.\n');
      }
    } finally {
      await client.close();
    }
  } finally {
    await fetch.close();
  }

  process.exit(0);
}
