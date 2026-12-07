/**
 * The environment a server starts with. A server is code from somewhere else,
 * so it never gets mcp-contract's own settings (a GitHub token, a webhook URL)
 * or the runner's tokens, and with an allow list in its config it gets only
 * the variables named there and what a process needs to run at all.
 */

type Env = Readonly<Record<string, string | undefined>>;

/** mcp-contract's own settings, and the tokens GitHub Actions gives a job. */
const WITHHELD = /^(?:MCP_CONTRACT_|ACTIONS_)/u;

/**
 * GitHub's token names. In GitHub Actions they are the job's own token, kept
 * back unless a config's `server.env` names one. On a developer's machine they
 * are the token the client config gave its server, and pass.
 */
const GITHUB_TOKENS = new Set(['GITHUB_TOKEN', 'GH_TOKEN', 'GITHUB_ENTERPRISE_TOKEN', 'GH_ENTERPRISE_TOKEN']);

/** What any process needs to start, find its tools and reach the network. Windows names are case-insensitive, so all compare in lower case. */
const SYSTEM = new Set(
  [
    'PATH',
    'PATHEXT',
    'HOME',
    'USER',
    'LOGNAME',
    'SHELL',
    'TMPDIR',
    'TEMP',
    'TMP',
    'LANG',
    'LC_ALL',
    'TZ',
    'TERM',
    'SystemRoot',
    'windir',
    'ComSpec',
    'USERPROFILE',
    'APPDATA',
    'LOCALAPPDATA',
    'ProgramData',
    'ProgramFiles',
    'ProgramFiles(x86)',
    'HOMEDRIVE',
    'HOMEPATH',
    'HTTP_PROXY',
    'HTTPS_PROXY',
    'NO_PROXY',
    'NODE_EXTRA_CA_CERTS',
    'SSL_CERT_FILE',
  ].map((name) => name.toLowerCase()),
);

/**
 * The npm settings a server may need to install itself: where the registry is,
 * how to reach it, and where to cache. The rest stay behind, since npm reads
 * tokens and passwords (npm_config__authToken, npm_config_//host/:_password)
 * from the same prefix.
 */
const NPM_SETTINGS =
  /^npm_config_(?:(?:@[^:]+:)?registry|cache|ignore_scripts|strict_ssl|cafile|proxy|https_proxy|noproxy|offline|prefer_offline|prefer_online|update_notifier|fund|audit|yes|loglevel)$/iu;

export function serverEnv(from: Env, allow?: ReadonlyArray<string>): Record<string, string> {
  const inActions = from.GITHUB_ACTIONS === 'true';

  return Object.fromEntries(
    Object.entries(from).filter(
      (entry): entry is [string, string] =>
        entry[1] !== undefined &&
        !WITHHELD.test(entry[0]) &&
        (allow === undefined ? !(inActions && GITHUB_TOKENS.has(entry[0])) : passes(entry[0], allow)),
    ),
  );
}

function passes(name: string, allow: ReadonlyArray<string>): boolean {
  return SYSTEM.has(name.toLowerCase()) || NPM_SETTINGS.test(name) || allow.includes(name);
}
