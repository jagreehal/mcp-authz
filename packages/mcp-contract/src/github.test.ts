import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { MARKER } from './formats';
import { publishToGitHub } from './github';

type Call = { method: string; url: string; body?: unknown };

/** A GitHub API that answers each call with the next canned reply, and records what was asked. */
function github(replies: Array<unknown>) {
  const calls: Array<Call> = [];

  const fetchFn: typeof fetch = async (input, init) => {
    const call: Call = {
      method: init?.method ?? 'GET',
      url: input instanceof Request ? input.url : input.toString(),
    };

    const sent = z.string().optional().parse(init?.body);

    if (sent !== undefined) {
      call.body = JSON.parse(sent);
    }

    calls.push(call);

    return Response.json(replies.shift() ?? {});
  };

  return { calls, fetchFn };
}

const forbidden: typeof fetch = async () => new Response('no', { status: 403 });

const dir = mkdtempSync(join(tmpdir(), 'mcp-contract-github-'));

const base = {
  MCP_CONTRACT_GITHUB_TOKEN: 't',
  GITHUB_REPOSITORY: 'acme/app',
  GITHUB_API_URL: 'https://api.test',
  GITHUB_SERVER_URL: 'https://github.test',
  GITHUB_RUN_ID: '7',
};

const report = `${MARKER}\n### mcp-contract: 1 of 1 differ`;

/** A full page of comments and issues another hand wrote. */
const strangers = (from: number) =>
  Array.from({ length: 100 }, (_, index) => ({
    id: from + index,
    number: from + index,
    html_url: 'x',
    body: 'not ours',
  }));

describe('publishing to GitHub', () => {
  it('does not close another workflow’s unresolved failure', async () => {
    const failing = github([[], { number: 12, html_url: 'https://github.test/acme/app/issues/12' }]);
    await publishToGitHub(
      `${report}\n#### failing.jsonc`,
      { differs: true, failed: true },
      { env: { ...base, GITHUB_WORKFLOW: 'Check A', GITHUB_JOB: 'check-a' }, fetchFn: failing.fetchFn },
    );
    const { body } = z.object({ body: z.string() }).parse(failing.calls[1]?.body);
    const passing = github([[{ number: 12, html_url: 'u', body }]]);

    const published = await publishToGitHub(
      `${MARKER}\n#### passing.jsonc`,
      { differs: false, failed: false },
      { env: { ...base, GITHUB_WORKFLOW: 'Check B', GITHUB_JOB: 'check-b' }, fetchFn: passing.fetchFn },
    );

    expect(published.news).toBe('none');
    expect(passing.calls.some((call) => call.method === 'PATCH')).toBe(false);
  });

  it('writes the job summary, and on a pull request adds one comment, then edits it', async () => {
    const summary = join(dir, 'summary.md');
    const event = join(dir, 'event.json');
    writeFileSync(summary, '');
    writeFileSync(event, JSON.stringify({ pull_request: { number: 4 } }));

    const env = {
      ...base,
      GITHUB_STEP_SUMMARY: summary,
      GITHUB_EVENT_NAME: 'pull_request',
      GITHUB_EVENT_PATH: event,
    };

    const first = github([[]]);
    await publishToGitHub(report, { differs: true, failed: true }, { env, fetchFn: first.fetchFn });

    expect(readFileSync(summary, 'utf8')).toContain(report);
    expect(first.calls.map((call) => `${call.method} ${call.url}`)).toEqual([
      'GET https://api.test/repos/acme/app/issues/4/comments?per_page=100&page=1',
      'POST https://api.test/repos/acme/app/issues/4/comments',
    ]);

    const { body: posted } = z.object({ body: z.string() }).parse(first.calls[1]?.body);
    const again = github([[{ id: 9, body: posted }]]);
    await publishToGitHub(report, { differs: false, failed: false }, { env, fetchFn: again.fetchFn });

    expect(again.calls.at(-1)).toMatchObject({
      method: 'PATCH',
      url: 'https://api.test/repos/acme/app/issues/comments/9',
    });
  });

  it('leaves a pull request alone when nothing differs and it never commented', async () => {
    const event = join(dir, 'event.json');
    const env = { ...base, GITHUB_EVENT_NAME: 'pull_request', GITHUB_EVENT_PATH: event };
    const quiet = github([[{ id: 1, body: 'a person' }]]);

    await publishToGitHub(report, { differs: false, failed: false }, { env, fetchFn: quiet.fetchFn });

    expect(quiet.calls).toHaveLength(1);
  });

  it('on a schedule, opens one issue, edits it only when the report changes, and closes it on recovery', async () => {
    const env = { ...base, GITHUB_EVENT_NAME: 'schedule' };

    const open = github([[], { number: 3, html_url: 'https://github.test/acme/app/issues/3' }]);
    await expect(
      publishToGitHub(report, { differs: true, failed: true }, { env, fetchFn: open.fetchFn }),
    ).resolves.toEqual({
      news: 'opened',
      url: 'https://github.test/acme/app/issues/3',
    });
    const { body } = z.object({ body: z.string() }).parse(open.calls[1]?.body);

    expect(body).toContain('https://github.test/acme/app/actions/runs/7');

    const issue = { number: 3, html_url: 'u', body: body.replace('runs/7', 'runs/8') };
    const same = github([[issue]]);
    await expect(
      publishToGitHub(report, { differs: true, failed: true }, { env, fetchFn: same.fetchFn }),
    ).resolves.toEqual({
      news: 'none',
      url: 'u',
    });

    const changed = github([[issue]]);
    const worse = `${report}\nmore`;
    await expect(
      publishToGitHub(worse, { differs: true, failed: true }, { env, fetchFn: changed.fetchFn }),
    ).resolves.toMatchObject({
      news: 'updated',
    });

    const fixed = github([[issue]]);
    await expect(
      publishToGitHub(report, { differs: false, failed: false }, { env, fetchFn: fixed.fetchFn }),
    ).resolves.toMatchObject({
      news: 'recovered',
    });
    expect(fixed.calls.at(-1)).toMatchObject({ method: 'PATCH', body: { state: 'closed' } });
  });

  it('ignores pull requests and issues it did not write', async () => {
    const env = { ...base, GITHUB_EVENT_NAME: 'schedule' };

    const others = github([
      [
        { number: 1, html_url: 'p', body: MARKER, pull_request: {} },
        { number: 2, html_url: 'i', body: 'x' },
      ],
    ]);

    await expect(
      publishToGitHub(report, { differs: false, failed: false }, { env, fetchFn: others.fetchFn }),
    ).resolves.toEqual({
      news: 'none',
    });
  });

  it('keeps two checks in one job apart by what each covers', async () => {
    const env = { ...base, GITHUB_EVENT_NAME: 'schedule', GITHUB_WORKFLOW: 'mcp', GITHUB_JOB: 'check' };
    const first = github([[], { number: 5, html_url: 'u' }]);

    await publishToGitHub(
      report,
      { differs: true, failed: true },
      { env, scope: 'a.jsonc', fetchFn: first.fetchFn },
    );

    const { body } = z.object({ body: z.string() }).parse(first.calls[1]?.body);
    const other = github([[{ number: 5, html_url: 'u', body }]]);

    await expect(
      publishToGitHub(
        report,
        { differs: false, failed: false },
        { env, scope: 'b.jsonc', fetchFn: other.fetchFn },
      ),
    ).resolves.toEqual({ news: 'none' });
  });

  it('reads past the first page, so a comment or issue far back is edited and closed, not duplicated', async () => {
    const event = join(dir, 'busy-event.json');
    writeFileSync(event, JSON.stringify({ pull_request: { number: 4 } }));
    const pr = { ...base, GITHUB_EVENT_NAME: 'pull_request', GITHUB_EVENT_PATH: event };
    const first = github([[]]);
    await publishToGitHub(report, { differs: true, failed: true }, { env: pr, fetchFn: first.fetchFn });
    const { body: ours } = z.object({ body: z.string() }).parse(first.calls[1]?.body);

    const thread = github([strangers(1), [{ id: 900, body: ours }]]);
    await publishToGitHub(report, { differs: true, failed: true }, { env: pr, fetchFn: thread.fetchFn });

    expect(thread.calls.map((call) => `${call.method} ${call.url}`)).toEqual([
      'GET https://api.test/repos/acme/app/issues/4/comments?per_page=100&page=1',
      'GET https://api.test/repos/acme/app/issues/4/comments?per_page=100&page=2',
      'PATCH https://api.test/repos/acme/app/issues/comments/900',
    ]);

    const schedule = { ...base, GITHUB_EVENT_NAME: 'schedule' };
    const opened = github([[], { number: 7, html_url: 'u' }]);
    await publishToGitHub(
      report,
      { differs: true, failed: true },
      { env: schedule, fetchFn: opened.fetchFn },
    );
    const { body: issueBody } = z.object({ body: z.string() }).parse(opened.calls[1]?.body);

    const busy = github([strangers(1000), [{ number: 7, html_url: 'u', body: issueBody }]]);

    await expect(
      publishToGitHub(report, { differs: false, failed: false }, { env: schedule, fetchFn: busy.fetchFn }),
    ).resolves.toMatchObject({ news: 'recovered' });
  });

  it('says what it needs when the token is missing', async () => {
    await expect(publishToGitHub(report, { differs: true, failed: true }, { env: {} })).rejects.toThrow(
      '--github needs MCP_CONTRACT_GITHUB_TOKEN',
    );
  });

  it('reports what GitHub refused', async () => {
    await expect(
      publishToGitHub(
        report,
        { differs: true, failed: true },
        { env: { ...base, GITHUB_EVENT_NAME: 'schedule' }, fetchFn: forbidden },
      ),
    ).rejects.toThrow('GitHub answered GET /issues?state=open&per_page=100&page=1 with 403: no');
  });
});
