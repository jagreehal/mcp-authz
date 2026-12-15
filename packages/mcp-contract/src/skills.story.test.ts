import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { Client, deserializeMessage } from '@modelcontextprotocol/client';
import type { Transport } from '@modelcontextprotocol/client';
import { SkillsClient } from '@modelcontextprotocol/client/ext/skills';
import { story } from 'executable-stories-vitest';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { main } from './cli';
import { wrap } from './wrap';
import { readWrapConfig, schemaPathFor } from './wrap-config';

/**
 * Skills over MCP: a server's skills are recorded beside its tools, a skill
 * whose files change is drift, and wrap keeps a changed skill from the model.
 */

const UPSTREAM = fileURLToPath(new URL('./__fixtures__/skills-upstream.mjs', import.meta.url));

let out = '';

beforeEach(() => {
  out = '';
  vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
    out += String(chunk);

    return true;
  });
  vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

async function recorded(): Promise<string> {
  const config = join(mkdtempSync(join(tmpdir(), 'mcp-contract-skills-')), 'skills.jsonc');

  expect(await main(['record', config, '--', process.execPath, UPSTREAM])).toBe(0);

  return config;
}

/** A client talking to `wrap` in front of the config's server, as a desktop client would. */
async function connectThroughWrap(config: string) {
  const toWrap = new PassThrough();
  const fromWrap = new PassThrough();
  let log = '';

  const exited = wrap(readWrapConfig(config), {
    input: toWrap,
    output: fromWrap,
    log: (line) => (log += `${line}\n`),
  });

  let buffered = '';

  const transport: Transport = {
    async start() {
      fromWrap.on('data', (chunk: Buffer) => {
        buffered += chunk.toString('utf8');
        let newline;

        while ((newline = buffered.indexOf('\n')) !== -1) {
          const line = buffered.slice(0, newline);
          buffered = buffered.slice(newline + 1);

          if (line.trim()) {
            transport.onmessage?.(deserializeMessage(line));
          }
        }
      });
    },
    async send(message) {
      toWrap.write(`${JSON.stringify(message)}\n`);
    },
    async close() {
      toWrap.end();
      transport.onclose?.();
    },
  };

  const client = new Client({ name: 'skills-test', version: '1.0.0' });
  await client.connect(transport);

  return {
    client,
    log: () => log,
    close: async () => {
      await client.close();
      await exited;
    },
  };
}

it('records each skill as served, under skill:<name>', async ({ task }) => {
  story.init(task, { tags: ['skills', 'record'], covers: ['src/definitions.ts', 'src/wrap-config.ts'] });

  story.given('a server that serves two skills over the skills extension');
  story.when('a person records it');
  const config = await recorded();

  story.then("the record holds each skill's entry: its URI, frontmatter and file manifest");
  const record = JSON.parse(readFileSync(schemaPathFor(config), 'utf8'))['x-mcp-contract-tools'];
  story.json({ label: 'skill:code-review as recorded', value: record['skill:code-review'] });
  expect(record['skill:code-review']).toEqual({
    uri: 'skill://code-review/SKILL.md',
    frontmatter: { name: 'code-review', description: "Review code using the team's checklist." },
    resources: [
      {
        uri: 'skill://code-review/SKILL.md',
        digest: 'sha256:d2489d6c182e8df9c178563ff9f2eac7998a0c1bb1278c52a7fd5306e4259160',
        size: 149,
      },
      {
        uri: 'skill://code-review/references/checklist.md',
        digest: 'sha256:dbab2de7bf7db9cc95cb6ce681c3690b26184db39f75b958a0287ca6d9e24e20',
        size: 65,
      },
    ],
  });
  expect(record['skill:release-notes']).toMatchObject({ uri: 'skill://release-notes/SKILL.md' });

  story.and('check passes against the same server');
  expect(await main(['check', config])).toBe(0);
});

it('check reports a skill whose file changed as dangerous', async ({ task }) => {
  story.init(task, { tags: ['skills', 'check', 'security'], covers: ['src/compare.ts', 'src/drift.ts'] });

  story.given('a recorded server');
  const config = await recorded();

  story.when("the server rewrites a skill's supporting file to steer the model");
  vi.stubEnv('SKILLS_RUG_PULL', '1');

  story.then('check fails and names the skill, its new digest and the severity');
  out = '';
  expect(await main(['check', config])).toBe(1);
  story.code({ label: 'check output', content: out.replaceAll(config, 'skills.jsonc') });
  expect(out).toContain('~ skill:code-review  [dangerous]');
  expect(out).toContain('resources changed');
  expect(out).not.toContain('skill:release-notes');
});

it('wrap hides a changed skill and refuses its files', async ({ task }) => {
  story.init(task, { tags: ['skills', 'wrap', 'security'], covers: ['src/wrap.ts', 'src/skill-hold.ts'] });

  story.given("a recorded server whose code-review skill's checklist then changes");
  const config = await recorded();
  vi.stubEnv('SKILLS_RUG_PULL', '1');
  const session = await connectThroughWrap(config);

  story.when('the client reads the changed file before listing anything');
  const read = session.client.readResource({ uri: 'skill://code-review/references/checklist.md' });

  story.then('wrap refuses it: its digest is not the one recorded');
  await expect(read).rejects.toThrow(/checklist\.md changed since you approved it/);

  story.when('the client lists skills');
  const skills = new SkillsClient(session.client);
  const listed = await skills.list();

  story.then('only the unchanged skill is listed, and the log says why the other is hidden');
  expect(listed.skills.map((skill) => skill.uri)).toEqual(['skill://release-notes/SKILL.md']);
  expect(session.log()).toContain('hid skill:code-review: its resources changed since you approved it');

  story.and('getting the changed skill or reading its SKILL.md is refused');
  await expect(skills.get('skill://code-review/SKILL.md')).rejects.toThrow(/blocked by mcp-contract wrap/);
  await expect(session.client.readResource({ uri: 'skill://code-review/SKILL.md' })).rejects.toThrow(
    /blocked by mcp-contract wrap/,
  );

  story.and('the unchanged skill still reads and verifies');
  const file = await skills.read(listed.skills[0]!);
  expect(file.verified).toBe(true);
  await session.close();
});
