import { mkdirSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { isolated, sandboxed } from './sandbox';

describe('the sandbox', () => {
  it('runs the launch command in a read-only container that gets only the named variables', () => {
    const { command, args } = sandboxed(
      {
        command: 'npx',
        args: ['-y', 'cases-mcp@1.2.3'],
        cwd: '/repo',
        env: ['CASES_API_KEY'],
      },
      undefined,
      '/repo',
    );

    expect(command).toBe('docker');
    expect(args).toEqual(expect.arrayContaining(['--read-only', '--cap-drop', 'ALL', '/repo:/repo:ro']));
    expect(args.join(' ')).toContain('--env CASES_API_KEY --volume');
    expect(args.slice(-4)).toEqual(['node:24-slim', 'npx', '-y', 'cases-mcp@1.2.3']);
  });

  it('mounts the project at its own path, so a launch naming a file in it by absolute path still finds it', () => {
    const { args } = sandboxed(
      { command: 'node', args: ['/repo/server.js'], cwd: '/repo' },
      undefined,
      '/repo',
    );

    expect(args.join(' ')).toContain(
      '--volume /repo:/repo:ro --workdir /repo node:24-slim node /repo/server.js',
    );
  });

  it('refuses a working directory outside the project, so a config cannot mount the rest of the machine', () => {
    expect(() =>
      sandboxed({ command: 'node', args: [], cwd: '/home/runner/work/_temp' }, undefined, '/repo'),
    ).toThrow('/home/runner/work/_temp is outside /repo');
  });

  it("hides the repository's .git, where a checkout keeps its credentials", () => {
    const project = mkdtempSync(join(tmpdir(), 'mcp-contract-sandbox-'));

    mkdirSync(join(project, '.git'));

    expect(
      sandboxed({ command: 'node', args: [], cwd: project }, undefined, project).args.join(' '),
    ).toContain(`--tmpfs ${project}/.git:ro`);
  });

  it('mounts nothing for a release nobody has approved', () => {
    const { args } = isolated({ command: 'npx', args: ['-y', 'cases-mcp@2.0.0'] });

    expect(args.join(' ')).not.toContain('--volume');
    expect(args.join(' ')).toContain('--workdir /tmp');
  });

  it("lets the docker CLI keep what it needs to reach its daemon, beside the server's names", () => {
    expect(
      sandboxed({ command: 'node', args: [], cwd: '/repo', env: ['CASES_API_KEY'] }, undefined, '/repo').env,
    ).toEqual(expect.arrayContaining(['CASES_API_KEY', 'DOCKER_HOST', 'DOCKER_CONTEXT']));
  });

  it('takes another image, for a server that needs Python or more', () => {
    expect(
      sandboxed({ command: 'uvx', args: ['cases-mcp'] }, 'ghcr.io/astral-sh/uv:python3.12-bookworm-slim')
        .args,
    ).toContain('ghcr.io/astral-sh/uv:python3.12-bookworm-slim');
  });

  it('leaves a remote server as it is, since only the bridge runs here', () => {
    const remote = { command: 'node', args: ['bridge.js'], remote: { url: 'https://x', headers: {} } };

    expect(sandboxed(remote)).toBe(remote);
  });
});
