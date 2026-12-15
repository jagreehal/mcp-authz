import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const root = process.cwd();
const directory = mkdtempSync(join(tmpdir(), 'mcp-authz-package-'));

try {
  for (const name of ['mcp-contract', 'mcp-authz']) {
    execFileSync('pnpm', ['--filter', name, 'pack', '--pack-destination', directory], {
      cwd: root,
      stdio: 'inherit',
    });
  }

  const archives = readdirSync(directory).filter((file) => file.endsWith('.tgz'));

  if (archives.length !== 2) {
    throw new Error(`pnpm pack produced ${archives.length} archives, not 2.`);
  }

  const consumer = join(directory, 'consumer');
  mkdirSync(consumer);
  writeFileSync(join(consumer, 'package.json'), JSON.stringify({ private: true, type: 'module' }));
  // Together, so mcp-authz's dependency on mcp-contract resolves to the archive beside it.
  execFileSync(
    'npm',
    [
      'install',
      '--ignore-scripts',
      '--no-audit',
      '--no-fund',
      ...archives.map((archive) => join(directory, archive)),
    ],
    {
      cwd: consumer,
      stdio: 'inherit',
    },
  );
  execFileSync(
    process.execPath,
    [
      '--input-type=module',
      '--eval',
      "import { createMcpFetch, definePolicy } from 'mcp-authz'; import { reconcile } from 'mcp-authz/policy'; if (![createMcpFetch, definePolicy, reconcile].every(value => typeof value === 'function')) process.exit(1);",
    ],
    { cwd: consumer, stdio: 'inherit' },
  );
  execFileSync(
    process.execPath,
    [
      '--input-type=module',
      '--eval',
      "import { classify, definitionOf } from 'mcp-contract'; import { createOtelSecuritySink } from 'mcp-contract/otel'; if (![classify, definitionOf, createOtelSecuritySink].every(value => typeof value === 'function')) process.exit(1);",
    ],
    { cwd: consumer, stdio: 'inherit' },
  );

  // Through the bin links npm made, as a user runs them: a CLI that only runs
  // when called by its real path would print nothing here and exit 0.
  const bin = (cli, args) =>
    spawnSync(join(consumer, 'node_modules', '.bin', cli), args, { cwd: consumer, encoding: 'utf8' });

  for (const cli of ['mcp-authz', 'mcp-contract']) {
    const help = bin(cli, ['--help']);

    if (help.status !== 0 || !`${help.stdout}${help.stderr}`.includes(`${cli} `)) {
      throw new Error(`${cli} --help through its bin link printed no usage.`);
    }
  }

  // A remote config starts this file beside the CLI, so it has to ship.
  if (!existsSync(join(consumer, 'node_modules', 'mcp-contract', 'dist', 'bridge.js'))) {
    throw new Error('mcp-contract ships without dist/bridge.js, which remote configs run.');
  }

  if (bin('mcp-contract', ['check', 'missing.jsonc']).status === 0) {
    throw new Error('mcp-contract check passed a config that does not exist.');
  }

  // `mcp-authz/testing` is the one subpath a production install cannot reach on
  // its own: the client it needs is an optional peer, so npm skips it. Install
  // it the way a consumer would and prove the export map still resolves.
  execFileSync(
    'npm',
    ['install', '--ignore-scripts', '--no-audit', '--no-fund', '@modelcontextprotocol/client'],
    { cwd: consumer, stdio: 'inherit' },
  );
  execFileSync(
    process.execPath,
    [
      '--input-type=module',
      '--eval',
      "import { compileFlat, recordCapabilities } from 'mcp-authz/testing'; import { compile, compileOrThrow } from 'mcp-authz'; if (![compileFlat, recordCapabilities, compile, compileOrThrow].every(value => typeof value === 'function')) process.exit(1);",
    ],
    { cwd: consumer, stdio: 'inherit' },
  );
  execFileSync(
    process.execPath,
    [
      '--input-type=module',
      '--eval',
      "import { createMcpProxy } from 'mcp-authz/proxy'; if (typeof createMcpProxy !== 'function') process.exit(1);",
    ],
    { cwd: consumer, stdio: 'inherit' },
  );
  execFileSync(
    process.execPath,
    [
      '--input-type=module',
      '--eval',
      "import { defineConfig, env, fromConfig, diffDeployment } from 'mcp-authz/config'; import { google, providerLogin } from 'mcp-authz/login'; import { diffPolicy, runPolicyTests } from 'mcp-authz'; if (![defineConfig, env, fromConfig, diffDeployment, google, providerLogin, diffPolicy, runPolicyTests].every(value => typeof value === 'function')) process.exit(1);",
    ],
    { cwd: consumer, stdio: 'inherit' },
  );
} finally {
  rmSync(directory, { recursive: true, force: true });
}
