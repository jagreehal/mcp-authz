import { describe, expect, it } from 'vitest';
import { demoPolicy } from './demo';

const who = (email: string) => ({
  issuer: 'https://accounts.google.com',
  sub: email,
  email,
  emailVerified: true,
  claims: {},
});

describe('demoPolicy', () => {
  const policy = demoPolicy('a@example.com', 'b@example.com');

  it('lets user A read but not write', () => {
    const a = policy(who('a@example.com'));
    expect(a.can('cases:read')).toBe(true);
    expect(a.can('cases:write')).toBe(false);
  });

  it('lets user B read and write', () => {
    const b = policy(who('b@example.com'));
    expect(b.can('cases:read')).toBe(true);
    expect(b.can('cases:write')).toBe(true);
  });

  it('gives anyone else nothing, which the proxy answers with a 403', () => {
    expect(policy(who('c@example.com')).permissions).toEqual([]);
  });
});
