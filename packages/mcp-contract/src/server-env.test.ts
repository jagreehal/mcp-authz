import { describe, expect, it } from 'vitest';
import { serverEnv } from './server-env';

const runner = {
  PATH: '/usr/bin',
  HOME: '/home/runner',
  CASES_API_KEY: 'k',
  OTHER_SECRET: 's',
  MCP_CONTRACT_GITHUB_TOKEN: 'ghs',
  MCP_CONTRACT_WEBHOOK_URL: 'https://hooks.example',
  ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'oidc',
  npm_config_registry: 'https://npm.acme.test',
};

describe("a server's environment", () => {
  it("never carries mcp-contract's own settings or the runner's tokens", () => {
    expect(Object.keys(serverEnv(runner))).toEqual([
      'PATH',
      'HOME',
      'CASES_API_KEY',
      'OTHER_SECRET',
      'npm_config_registry',
    ]);
  });

  it('with an allow list, carries only the names listed and what a process needs to run', () => {
    expect(serverEnv(runner, ['CASES_API_KEY'])).toEqual({
      PATH: '/usr/bin',
      HOME: '/home/runner',
      CASES_API_KEY: 'k',
      npm_config_registry: 'https://npm.acme.test',
    });
  });

  it('with an allow list, keeps npm credentials back unless the config names them', () => {
    const npm = {
      ...runner,
      npm_config__authToken: 'npm_secret',
      npm_config_password: 'hunter2',
      'npm_config_//npm.acme.test/:_authToken': 'npm_scoped',
      'npm_config_@acme:registry': 'https://npm.acme.test',
    };

    expect(Object.keys(serverEnv(npm, []))).toEqual([
      'PATH',
      'HOME',
      'npm_config_registry',
      'npm_config_@acme:registry',
    ]);
    expect(serverEnv(npm, ['npm_config__authToken'])).toHaveProperty('npm_config__authToken', 'npm_secret');
  });

  it("in GitHub Actions, withholds the job's GitHub tokens unless the config names one", () => {
    const job = { ...runner, GITHUB_ACTIONS: 'true', GITHUB_TOKEN: 'ghs', GH_TOKEN: 'gho' };

    expect(serverEnv(job)).not.toHaveProperty('GITHUB_TOKEN');
    expect(serverEnv(job)).not.toHaveProperty('GH_TOKEN');
    expect(serverEnv(job, ['GITHUB_TOKEN'])).toHaveProperty('GITHUB_TOKEN', 'ghs');
  });

  it('on a developer machine, passes the GitHub token a client config gave its server', () => {
    expect(serverEnv({ ...runner, GITHUB_TOKEN: 'ghp' })).toHaveProperty('GITHUB_TOKEN', 'ghp');
  });

  it('keeps Windows variables whatever their case, such as Path', () => {
    expect(serverEnv({ Path: String.raw`C:\Windows`, ComSpec: 'cmd.exe' }, [])).toEqual({
      Path: String.raw`C:\Windows`,
      ComSpec: 'cmd.exe',
    });
  });

  it('cannot be talked into passing a withheld name by listing it', () => {
    expect(serverEnv(runner, ['MCP_CONTRACT_GITHUB_TOKEN'])).not.toHaveProperty('MCP_CONTRACT_GITHUB_TOKEN');
  });
});
