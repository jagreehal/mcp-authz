import type { spawn as Spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { basename } from 'node:path';
import { z } from 'zod';
import type { Definition } from './definitions';

/**
 * The npm package a recorded server runs, pinned to the exact version and the
 * tarball hash the registry served when it was approved.
 *
 * `npx -y some-mcp` runs whatever the registry serves at launch, so a new
 * release reaches the model before anyone reads it. `record` resolves the
 * spec to an exact version and writes that into the config; `wrap` refuses a
 * config whose package no longer matches the record; `check` asks the
 * registry whether it still serves the same tarball for that version, and
 * whether a newer one is out.
 */

/** Where the pin sits in a record, beside the tools and the instructions. */
export const PACKAGE = 'server:package';

export type PackagePin = { name: string; version: string; integrity: string };

const PIN = z.object({ name: z.string(), version: z.string(), integrity: z.string() });

// An npm package name, so nothing else reaches the npm command line.
const NAME = /^(?:@[a-z0-9][\w.~-]*\/)?[a-z0-9][\w.~-]*$/u;

export type NpxPackage = { index: number; name: string; range: string | undefined };

/**
 * The package npx runs in a launch command, and where its spec sits in the
 * arguments, or nothing when the command is not `npx <package>`.
 * npx -p/--package and other runners (pnpm dlx, bunx, uvx) run unpinned.
 */
export function npxPackage(command: string, args: ReadonlyArray<string>): NpxPackage | undefined {
  const program = basename(command)
    .replace(/\.(?:cmd|exe)$/iu, '')
    .toLowerCase();

  const at = program === 'npx' ? specIndex(args) : undefined;

  return at === undefined ? undefined : specAt(args, at);
}

/** Where the package spec sits after npx's own options, or nothing when that cannot be told. */
function specIndex(args: ReadonlyArray<string>): number | undefined {
  for (let index = 0; index < args.length; index += 1) {
    const word = args[index] ?? '';

    if (word === '--') {
      return index + 1;
    }

    if (!word.startsWith('-')) {
      return index;
    }

    if (TAKES_VALUE.has(word)) {
      index += 1;
    } else if (!SWITCHES.has(word) && !isSetting(word)) {
      // With -p, or an option this does not know, the next word may be a value
      // rather than the package; a wrong guess pins some other package, so the
      // server is left unpinned instead.
      return undefined;
    }
  }

  return undefined;
}

/**
 * The npm settings a launch command gives npx before the package, such as
 * `--registry`, so a lookup of that package asks the registry npx will fetch from.
 */
export function npmSettings(command: string, args: ReadonlyArray<string>): Array<string> {
  const at = npxPackage(command, args)?.index ?? 0;
  const settings: Array<string> = [];

  for (let index = 0; index < at; index += 1) {
    const word = args[index] ?? '';

    if (TAKES_VALUE.has(word)) {
      settings.push(`${word}=${args[index + 1] ?? ''}`);
      index += 1;
    } else if (isSetting(word)) {
      settings.push(word);
    }
  }

  return settings;
}

/** `--name=value`, which carries its own value; --package= names the package apart from the command. */
function isSetting(word: string): boolean {
  return word.startsWith('--') && word.includes('=') && !word.startsWith('--package=');
}

// npx and npm options that stand alone.
const SWITCHES = new Set([
  '-y',
  '--yes',
  '--no',
  '--no-yes',
  '-q',
  '--quiet',
  '-s',
  '--silent',
  '-d',
  '-dd',
  '-ddd',
  '--verbose',
  '--offline',
  '--prefer-offline',
  '--prefer-online',
  '--ignore-scripts',
  '--no-audit',
  '--no-fund',
  '--no-update-notifier',
]);

// npm options whose value is the next word.
const TAKES_VALUE = new Set([
  '--loglevel',
  '--registry',
  '--cache',
  '--userconfig',
  '--prefix',
  '--node-options',
]);

function specAt(args: ReadonlyArray<string>, index: number): NpxPackage | undefined {
  const spec = args[index];

  if (spec === undefined) {
    return undefined;
  }

  // The @ of a scope is the first character; a version follows a later one.
  const at = spec.lastIndexOf('@');
  const name = at > 0 ? spec.slice(0, at) : spec;

  return NAME.test(name) ? { index, name, range: at > 0 ? spec.slice(at + 1) : undefined } : undefined;
}

/** Runs `npm view <args> --json` and resolves its output. */
export type NpmView = (args: ReadonlyArray<string>) => Promise<string>;

// cross-spawn, because npm is npm.cmd on Windows, which Node will not start without a shell.
// It ships no types, so its one export is checked here.
const CROSS_SPAWN = z.object({
  spawn: z.custom<typeof Spawn>((value) => z.function().safeParse(value).success),
});

const crossSpawn = CROSS_SPAWN.parse(createRequire(import.meta.url)('cross-spawn')).spawn;

/**
 * `npm view` as the server's own launch would resolve it: from the directory it
 * runs in, so a project `.npmrc` applies, and with the env the client gives it,
 * so a registry set there applies too.
 */
export function npmViewFor({
  cwd = process.cwd(),
  env = {},
  settings = [],
}: {
  cwd?: string | undefined;
  env?: Readonly<Record<string, string>> | undefined;
  /** npm options from the launch command, from `npmSettings`. */
  settings?: ReadonlyArray<string>;
} = {}): NpmView {
  return (args) => npmView([...args, ...settings], { cwd, env });
}

export const npmView = (
  args: ReadonlyArray<string>,
  { cwd, env = {} }: { cwd?: string; env?: Readonly<Record<string, string>> } = {},
): Promise<string> =>
  new Promise((resolve, reject) => {
    const child = crossSpawn('npm', ['view', ...args, '--json'], {
      stdio: ['ignore', 'pipe', 'pipe'],
      cwd,
      // Corepack's npm refuses to run in a project whose package.json names another
      // package manager; npx, which the server runs through, does not ask.
      env: { ...process.env, ...env, COREPACK_ENABLE_STRICT: '0' },
    });

    const out: Array<Buffer> = [];
    const err: Array<Buffer> = [];
    const timer = setTimeout(() => child.kill(), 30_000);

    child.stdout.on('data', (chunk: Buffer) => out.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => err.push(chunk));
    child.on('error', reject);
    child.on('close', (code) => {
      clearTimeout(timer);

      if (code === 0) {
        resolve(Buffer.concat(out).toString('utf8'));
      } else {
        const message = Buffer.concat(err).toString('utf8').trim().split('\n')[0] ?? '';

        reject(new Error(`npm view ${args[0] ?? ''} failed${message ? `: ${message}` : ''}`));
      }
    });
  });

const VIEWED = z.object({ name: z.string(), version: z.string(), 'dist.integrity': z.string() });

/** The exact version and tarball hash the registry serves for a spec now. */
export async function resolvePackage(
  name: string,
  range: string | undefined,
  view: NpmView = npmView,
): Promise<PackagePin> {
  const output: unknown = JSON.parse(
    await view([`${name}@${range ?? 'latest'}`, 'name', 'version', 'dist.integrity']),
  );

  // A range that matches several versions lists each, oldest first; npx takes the newest.
  const viewed = VIEWED.parse(Array.isArray(output) ? output.at(-1) : output);

  return { name: viewed.name, version: viewed.version, integrity: viewed['dist.integrity'] };
}

/** Every published version, oldest first, without prereleases. */
export async function stableVersions(name: string, view: NpmView = npmView): Promise<Array<string>> {
  const output: unknown = JSON.parse(await view([name, 'versions']));
  const versions = z.array(z.string()).parse(Array.isArray(output) ? output : [output]);

  return versions.filter((version) => !version.includes('-'));
}

/** The version the `latest` tag points at. */
export async function latestVersion(name: string, view: NpmView = npmView): Promise<string> {
  return z.string().parse(JSON.parse(await view([name, 'version'])));
}

export function pinOf(listing: ReadonlyMap<string, Definition>): PackagePin | undefined {
  return PIN.safeParse(listing.get(PACKAGE)).data;
}

/** Why a launch command does not run the package the record approved, if it does not. */
export function pinMismatch(
  { command, args }: { command: string; args: ReadonlyArray<string> },
  pin: PackagePin,
): string | undefined {
  const approved = `${pin.name}@${pin.version}`;
  const runs = npxPackage(command, args);

  if (runs === undefined) {
    return `it runs ${command}, not the package ${approved} the record approved`;
  }

  return runs.name === pin.name && runs.range === pin.version
    ? undefined
    : `it runs ${runs.name}@${runs.range ?? 'latest'}, but the record approved ${approved}`;
}
