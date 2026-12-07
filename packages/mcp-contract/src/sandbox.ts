import { existsSync, statSync } from 'node:fs';
import { isAbsolute, join, relative } from 'node:path';
import type { WrapOptions } from './wrap';

/**
 * A server started in a throwaway container rather than on the machine that
 * checks it. `check` and `history` run code from somewhere else; in CI that
 * machine holds the repository and the job's credentials.
 *
 * The container gets the server's working directory read-only, without its
 * `.git`, a writable /tmp and nothing else of the host's: no capabilities, no
 * new privileges, and of the environment only the names in the config's
 * `server.env`. It keeps the network, which a server needs to install itself
 * and reach its own API.
 */

export const SANDBOX_IMAGE = 'node:24-slim';

/** What the docker CLI itself reads to find its daemon. The container never sees them. */
const DOCKER_CLIENT = [
  'DOCKER_HOST',
  'DOCKER_CONTEXT',
  'DOCKER_CONFIG',
  'DOCKER_CERT_PATH',
  'DOCKER_TLS_VERIFY',
  'XDG_RUNTIME_DIR',
];

/**
 * A launch run in the sandbox, with its working directory mounted. That
 * directory has to sit inside `project`, the directory mcp-contract runs in, so
 * a config cannot mount the rest of the machine.
 */
export function sandboxed(
  options: WrapOptions,
  image: string = SANDBOX_IMAGE,
  project = process.cwd(),
): WrapOptions {
  // A remote server already runs somewhere else; only the bridge runs here.
  if (options.remote !== undefined) {
    return options;
  }

  const cwd = options.cwd ?? project;
  const outside = relative(project, cwd);

  if (outside.startsWith('..') || isAbsolute(outside)) {
    throw new Error(`--sandbox mounts the server's working directory, and ${cwd} is outside ${project}.`);
  }

  // The directory keeps its own path inside, so a launch naming /repo/server.js still finds it. A Windows path has no place in a Linux container.
  const inside = cwd.startsWith('/') ? cwd : '/work';

  return dockerRun(options, image, [
    '--volume',
    `${cwd}:${inside}:ro`,
    ...hideGit(cwd, inside),
    '--workdir',
    inside,
  ]);
}

/** A launch run in the sandbox with nothing of the host's mounted, for a release nobody has approved. */
export function isolated(options: WrapOptions, image: string = SANDBOX_IMAGE): WrapOptions {
  return dockerRun(options, image, ['--workdir', '/tmp']);
}

/** The repository's .git holds a checkout's credentials; an empty one takes its place. */
function hideGit(cwd: string, inside: string): Array<string> {
  const git = join(cwd, '.git');

  if (!existsSync(git)) {
    return [];
  }

  return statSync(git).isDirectory()
    ? ['--tmpfs', `${inside}/.git:ro`]
    : ['--volume', `/dev/null:${inside}/.git:ro`];
}

function dockerRun(options: WrapOptions, image: string, mounts: ReadonlyArray<string>): WrapOptions {
  return {
    ...options,
    command: 'docker',
    args: [
      'run',
      '--rm',
      '--interactive',
      '--read-only',
      '--tmpfs',
      '/tmp:exec',
      '--cap-drop',
      'ALL',
      '--security-opt',
      'no-new-privileges',
      '--pids-limit',
      '256',
      '--memory',
      '1g',
      '--env',
      'HOME=/tmp',
      '--env',
      'npm_config_cache=/tmp/.npm',
      // Each name alone, so docker copies its value from the environment rather than the command line.
      ...(options.env ?? []).flatMap((name) => ['--env', name]),
      ...mounts,
      image,
      options.command,
      ...options.args,
    ],
    // The docker CLI gets the names it needs to reach its daemon as well.
    env: options.env === undefined ? undefined : [...options.env, ...DOCKER_CLIENT],
    cwd: options.cwd,
  };
}
