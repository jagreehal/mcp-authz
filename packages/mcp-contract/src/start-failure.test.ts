import { describe, expect, it } from 'vitest';
import { startHint } from './start-failure';
import { StartError } from './wrap-config';

const stopped = (stderr: string) => new StartError(new Error('Connection closed'), stderr);

describe('why a server stopped', () => {
  it('names a command that is not installed', () => {
    const missing = Object.assign(new Error('spawn cases ENOENT'), { code: 'ENOENT' });

    expect(startHint('cases', new StartError(missing, ''))).toContain(
      'Could not start cases: command not found',
    );
  });

  it.each([
    ['Error: CASES_API_KEY is not set', 'needs a credential'],
    ['Usage: cases-mcp [--port n]', 'usage message'],
    ["Error: Cannot find module '/x/server.js'", 'could not find a file'],
    ['npm error 404 Not Found - GET https://registry.npmjs.org/casez', 'npm could not fetch'],
    ['Error: listen EADDRINUSE: address already in use :::3000', 'port it needs is taken'],
  ])('reads %s', (stderr, hint) => {
    const said = startHint('cases', stopped(`starting\n${stderr}\n`));

    expect(said).toContain(hint);
    expect(said).toContain(`It said: ${stderr}`);
  });

  it('falls back to where to look when the server said nothing it knows', () => {
    expect(startHint('cases', stopped('boom'))).toContain('Its own error, if it printed one, is above');
  });
});
