import { discover, StartError } from './wrap-config';
import type { Discovered, DiscoverOptions } from './wrap-config';

/**
 * Why a server stopped before listing its tools, read from what it wrote to
 * stderr, so `list`, `record`, `check` and `doctor` can say what to fix.
 */

const HINTS: ReadonlyArray<{ pattern: RegExp; hint: string }> = [
  {
    pattern: /npm err|\be404\b|404 not found|\betarget\b|no matching version/iu,
    hint: 'npm could not fetch the package: check its name and version.',
  },
  {
    pattern:
      /api[_ -]?key|access[_ -]?token|\btoken\b|credential|unauthori[sz]ed|\b40[13]\b|forbidden|environment variable|must be set|is not set|is required/iu,
    hint: 'It looks like it needs a credential or a setting. Export it in this shell first: the env in your client config is not seen here.',
  },
  {
    pattern:
      /\busage:|unknown (?:option|argument|command|flag)|(?:invalid|unrecognized) (?:option|argument)/iu,
    hint: 'It printed a usage message, so the arguments in the command may be wrong.',
  },
  {
    pattern: /cannot find module|module not found|err_module_not_found|no such file/iu,
    hint: 'It could not find a file it needs: a path in the arguments may be wrong, or the package did not install.',
  },
  {
    pattern: /eaddrinuse|address already in use/iu,
    hint: 'A port it needs is taken, perhaps by another copy of the server.',
  },
];

/** What to tell a person whose server did not list its tools. */
export function startHint(command: string, error: StartError): string {
  if (error.code === 'ENOENT') {
    return `Could not start ${command}: command not found. Install it, or give its full path.`;
  }

  const lines = error.stderr.split('\n').map((line) => line.trim());

  for (const { pattern, hint } of HINTS) {
    const line = lines.find((row) => pattern.test(row));

    if (line !== undefined) {
      return `The server stopped before listing its tools. ${hint}\nIt said: ${line.slice(0, 200)}`;
    }
  }

  return (
    'The server exited before listing its tools. Its own error, if it printed one, is above.\n' +
    'If it needs credentials, export them in this shell first: the env in your client\n' +
    'config is not seen here.'
  );
}

/** Discovery that explains a server that stops, and resolves nothing for it. */
export async function discoverOrExplain(
  command: string,
  args: ReadonlyArray<string>,
  where: DiscoverOptions = {},
): Promise<Discovered | undefined> {
  try {
    return await discover(command, args, where);
  } catch (error) {
    process.stderr.write(
      `${startHint(command, error instanceof StartError ? error : new StartError(error, ''))}\n`,
    );

    return undefined;
  }
}
