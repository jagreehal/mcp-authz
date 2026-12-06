#!/usr/bin/env node
import { init } from 'autotel';
import { listenMcp } from 'mcp-authz/node';
import { devAuthEnv, withDevAuth } from './dev-auth';
import { mcpFromEnv } from './mcp';

init({
  service: 'mcp-authz-node-example',
  sampling: 'development',
  endpoint: process.env.OTEL_EXPORTER_OTLP_ENDPOINT,
});

const port = Number(process.env.PORT ?? 8200);
const devAuth = process.env.MCP_DEV_AUTH === '1';

// Dev defaults fill in only what nobody set, so a real .env still wins.
const env = devAuth ? { ...devAuthEnv(port), ...process.env } : process.env;

const fetch = devAuth ? withDevAuth(mcpFromEnv(env), port) : mcpFromEnv(env);

const urls = { resource: env.MCP_PUBLIC_URL, issuer: env.OAUTH_ISSUER };
const info = devAuth ? { ...urls, auth: 'DEV — tokens minted locally, not a real login' } : urls;

await listenMcp(fetch, { port, name: 'mcp-authz-node-example', info });
