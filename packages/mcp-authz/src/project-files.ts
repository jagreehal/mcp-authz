import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseJsonc, recordAt } from 'mcp-contract';
import type { Json } from 'mcp-contract';
import { z } from 'zod';
import { compile } from './compile';
import type { CompileResult, Contract, Contracts } from './compile';
import { DEPLOYMENT_CONFIG } from './config';
import type { DeploymentConfig } from './config';
import { parsePolicy } from './policy';
import type { Policy } from './policy';
import { anObject } from './shapes';

/** The files a project keeps its policy, contracts and deployment config in, as the commands read them. */

/** A definePolicy() result: a function carrying the document it was made from. */
function isPolicy(value: unknown): value is Policy {
  return typeof value === 'function' && 'document' in value && 'analysis' in value;
}

/** A policy kept as a document, which is read again each time; any other is a module. */
export const POLICY_FILE = /\.jsonc?$/u;

const POLICY_MODULE = z.object({ default: z.unknown() });

/** An object, which parsePolicy checks field by field: a module's document may leave a field undefined. */
const DOCUMENT_EXPORT = z.custom<Json>(
  (value) => anObject.safeParse(value).success,
  'The default export must be a policy document.',
);

/** A JSON or JSONC document, or a module whose default export is one, or a definePolicy() result. */
export async function loadPolicy(path: string): Promise<Policy> {
  if (POLICY_FILE.test(path)) {
    return parsePolicy(parseJsonc(readFileSync(path, 'utf8')));
  }

  const loaded = POLICY_MODULE.safeParse(await import(pathToFileURL(resolve(path)).href));

  if (!loaded.success) {
    throw new Error(`${path} must default-export a policy document or a definePolicy() result.`);
  }

  const exported = loaded.data.default;

  return isPolicy(exported) ? exported : parsePolicy(DOCUMENT_EXPORT.parse(exported));
}

/** Each priced server's record, from `<dir>/<server>.schema.json`. A missing one is the compiler's to report. */
function loadContracts(policy: Policy, policyPath: string, dir: string | undefined): Contracts {
  const base = dir ?? join(dirname(policyPath), 'contracts');

  return Object.fromEntries(
    [...policy.servers.keys()].flatMap((server): Array<[string, Contract]> => {
      const file = join(base, `${server}.schema.json`);

      return existsSync(file) ? [[server, recordAt(file)]] : [];
    }),
  );
}

export async function compileAt(path: string, contracts: string | undefined): Promise<CompileResult> {
  const policy = await loadPolicy(path);

  return compile({ policy, contracts: loadContracts(policy, path, contracts) });
}

const CONFIG_NAMES = ['ts', 'mts', 'js', 'mjs', 'json'].map((extension) => `mcp-authz.config.${extension}`);

/** The config at `path`, or the first mcp-authz.config.* in the current directory. */
export function findConfig(path: string | undefined): string {
  const found = path ?? CONFIG_NAMES.find((name) => existsSync(name));

  if (found === undefined) {
    throw new Error(`No deployment config: name one, or add ${CONFIG_NAMES.join(', ')} here.`);
  }

  return found;
}

/** A JSON config, or a module whose default export is `defineConfig({...})`. A module runs: load only one you trust. */
export async function loadConfig(path: string): Promise<DeploymentConfig> {
  const parsed = DEPLOYMENT_CONFIG.safeParse(
    path.endsWith('.json') ? JSON.parse(readFileSync(path, 'utf8')) : await configModule(path),
  );

  if (!parsed.success) {
    throw new Error(`${path} is not a deployment config:\n${z.prettifyError(parsed.error)}`);
  }

  return parsed.data;
}

async function configModule(path: string) {
  const loaded = POLICY_MODULE.safeParse(await import(pathToFileURL(resolve(path)).href));

  if (!loaded.success) {
    throw new Error(`${path} must default-export defineConfig({...}).`);
  }

  return loaded.data.default;
}

/** `mcp-authz.policy.ts` when there is one, else the JSON document. */
export function defaultPolicy(dir: string): string {
  return existsSync(join(dir, 'mcp-authz.policy.ts')) ? 'mcp-authz.policy.ts' : 'mcp-authz.policy.json';
}
