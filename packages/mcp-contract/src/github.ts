import { appendFileSync, readFileSync } from 'node:fs';
import { z } from 'zod';
import { MARKER } from './formats';

/**
 * `check --github`: the report where a team already looks. The job summary
 * always; on a pull request, one comment kept up to date; on any other run,
 * such as a schedule, one open issue while a server differs, closed when it
 * matches again.
 */

export type Env = Readonly<Record<string, string | undefined>>;

/** What publishing changed, so a webhook speaks only when there is news. */
export type Published = { news: 'opened' | 'updated' | 'recovered' | 'none'; url?: string | undefined };

type Outcome = { differs: boolean; failed: boolean };

const RUN = '<!-- mcp-contract run -->';

const COMMENT = z.object({ id: z.number(), body: z.string().nullish() });

const ISSUE = z.object({
  number: z.number(),
  body: z.string().nullish(),
  html_url: z.string(),
  pull_request: z.unknown().optional(),
});

const EVENT = z.object({ pull_request: z.object({ number: z.number() }).optional() });

const ANY = z.unknown();

/** A call to the repository's REST API, its answer read with `schema`. */
type Call = <T>(
  request: { method: string; path: string; body?: Record<string, string> },
  schema: z.ZodType<T>,
) => Promise<T>;

export async function publishToGitHub(
  markdown: string,
  outcome: Outcome,
  {
    env = process.env,
    fetchFn = fetch,
    scope = '',
  }: {
    env?: Env;
    fetchFn?: typeof fetch;
    /** What this check covers, such as its configs, so two checks in one job keep apart. */
    scope?: string;
  } = {},
): Promise<Published> {
  const summary = env.GITHUB_STEP_SUMMARY ?? '';

  if (summary !== '') {
    appendFileSync(summary, `${markdown}\n`);
  }

  const call = api(env, fetchFn);
  const owner = ownerOf(env, scope);
  const body = `${owner}\n${markdown}\n${RUN}\n${runLink(env)}`;
  const pr = pullRequest(env);

  return pr === undefined
    ? toIssue(call, { owner, body, outcome, env })
    : toPullRequest(call, { owner, pr, body, outcome });
}

/** One comment per pull request, edited on each run; none until something differs. */
async function toPullRequest(
  call: Call,
  { owner, pr, body, outcome }: { owner: string; pr: number; body: string; outcome: Outcome },
): Promise<Published> {
  const mine = await findOwned(call, {
    path: `/issues/${pr}/comments`,
    schema: COMMENT,
    owned: (comment) => comment.body?.includes(owner) === true,
  });

  if (mine !== undefined) {
    await call({ method: 'PATCH', path: `/issues/comments/${mine.id}`, body: { body } }, ANY);
  } else if (outcome.differs) {
    await call({ method: 'POST', path: `/issues/${pr}/comments`, body: { body } }, ANY);
  }

  return { news: 'none' };
}

/** One open issue while a check fails: opened, edited when the report changes, closed when it passes. */
async function toIssue(
  call: Call,
  { owner, body, outcome, env }: { owner: string; body: string; outcome: Outcome; env: Env },
): Promise<Published> {
  const issue = await findOwned(call, {
    path: '/issues?state=open',
    schema: ISSUE,
    owned: (item) => item.pull_request === undefined && item.body?.includes(owner) === true,
  });

  if (!outcome.failed) {
    if (issue === undefined) {
      return { news: 'none' };
    }

    const said = `Every server matches its record again. ${runLink(env)}`;

    await call({ method: 'POST', path: `/issues/${issue.number}/comments`, body: { body: said } }, ANY);
    await call({ method: 'PATCH', path: `/issues/${issue.number}`, body: { state: 'closed' } }, ANY);

    return { news: 'recovered', url: issue.html_url };
  }

  if (issue === undefined) {
    const title = 'mcp-contract: an MCP server differs from its record';
    const created = await call({ method: 'POST', path: '/issues', body: { title, body } }, ISSUE);

    return { news: 'opened', url: created.html_url };
  }

  if (withoutRun(issue.body ?? '') === withoutRun(body)) {
    return { news: 'none', url: issue.html_url };
  }

  await call({ method: 'PATCH', path: `/issues/${issue.number}`, body: { body } }, ANY);

  return { news: 'updated', url: issue.html_url };
}

const PAGE = 100;

/**
 * The first item of a listing that `owned` accepts, read page by page until
 * one does or the pages run out: on a long thread, or in a repository with
 * many open issues, this check's own can be far back.
 */
async function findOwned<T>(
  call: Call,
  { path, schema, owned }: { path: string; schema: z.ZodType<T>; owned: (item: T) => boolean },
): Promise<T | undefined> {
  const joiner = path.includes('?') ? '&' : '?';
  let page = 1;
  let items: Array<T>;

  do {
    items = await call(
      { method: 'GET', path: `${path}${joiner}per_page=${PAGE}&page=${page}` },
      z.array(schema),
    );
    const found = items.find((item) => owned(item));

    if (found !== undefined) {
      return found;
    }

    page += 1;
  } while (items.length === PAGE);

  return undefined;
}

function api(env: Env, fetchFn: typeof fetch): Call {
  // Its own name, so the token stays out of the environment a server starts with.
  const token = env.MCP_CONTRACT_GITHUB_TOKEN ?? env.GITHUB_TOKEN ?? '';
  const { GITHUB_REPOSITORY: repo = '', GITHUB_API_URL: host = 'https://api.github.com' } = env;

  if (token === '' || repo === '') {
    throw new Error(
      '--github needs MCP_CONTRACT_GITHUB_TOKEN (or GITHUB_TOKEN) and GITHUB_REPOSITORY to comment or open an issue.',
    );
  }

  const base = `${host}/repos/${repo}`;

  return async ({ method, path, body }, schema) => {
    const init: RequestInit = {
      method,
      headers: {
        authorization: `Bearer ${token}`,
        accept: 'application/vnd.github+json',
        'content-type': 'application/json',
        'user-agent': 'mcp-contract',
        'x-github-api-version': '2022-11-28',
      },
      signal: AbortSignal.timeout(15_000),
    };

    if (body !== undefined) {
      init.body = JSON.stringify(body);
    }

    const response = await fetchFn(`${base}${path}`, init);

    if (!response.ok) {
      const detail = (await response.text()).slice(0, 200);

      throw new Error(`GitHub answered ${method} ${path} with ${response.status}: ${detail}`);
    }

    return schema.parse(await response.json());
  };
}

function pullRequest(env: Env): number | undefined {
  const { GITHUB_EVENT_NAME: event, GITHUB_EVENT_PATH: path = '' } = env;

  if ((event !== 'pull_request' && event !== 'pull_request_target') || path === '') {
    return undefined;
  }

  return EVENT.parse(JSON.parse(readFileSync(path, 'utf8'))).pull_request?.number;
}

/** The run that wrote it, when the environment says, so a reader can open the log. */
export function runLink(env: Env): string {
  const { GITHUB_SERVER_URL: server = '', GITHUB_REPOSITORY: repo = '', GITHUB_RUN_ID: run = '' } = env;

  return server === '' || repo === '' || run === '' ? '' : `${server}/${repo}/actions/runs/${run}`;
}

/**
 * The line that says which check wrote a comment or issue: its workflow, job and
 * scope. Each check edits, and closes, only its own, so one that passes cannot
 * close another's failure.
 */
function ownerOf(env: Env, scope: string): string {
  const key = [env.GITHUB_WORKFLOW, env.GITHUB_JOB, scope].filter(
    (part) => part !== undefined && part !== '',
  );

  // Kept out of the comment's own syntax, whatever a workflow is named.
  return `${MARKER.replace(' -->', '')} for: ${JSON.stringify(key).replaceAll('--', '- -')} -->`;
}

function withoutRun(body: string): string {
  return body.split(RUN)[0]?.trim() ?? '';
}
