import { describe, expect, it } from 'vitest';
import { composePolicies } from './compose';
import { canonicalJson } from './canonical-json';
import { definePolicy } from './policy';

const identity = {
  roles: { reader: ['payments:read'], admin: ['payments:read', 'payee:confirm'] },
  rules: [{ id: 'jim', match: { email: 'jim@acme.com' }, role: 'admin' }],
};

const payments = { servers: { payments: { tools: { list_payments: 'payments:read' } } } };
const payees = { servers: { payees: { tools: { confirm_payee: 'payee:confirm' } } } };

describe('composePolicies', () => {
  it('joins an identity module and a module per server into one policy', () => {
    const policy = definePolicy(composePolicies([identity, payments, payees]));

    expect([...policy.servers.keys()].toSorted()).toEqual(['payees', 'payments']);
  });

  it('gives the same document whatever order the modules come in', () => {
    const a = definePolicy(composePolicies([identity, payments, payees]));
    const b = definePolicy(composePolicies([payees, identity, payments]));

    expect(canonicalJson(a.document)).toBe(canonicalJson(b.document));
  });

  it('refuses a server two modules price, naming both', () => {
    expect(() => composePolicies([identity, payments, payments])).toThrow(
      "'servers.payments' is defined in policy modules 1 and 2",
    );
  });

  it('refuses rules from two modules: one module owns who gets which role', () => {
    expect(() => composePolicies([identity, { rules: [] }])).toThrow(
      "'rules' is defined in policy modules 0 and 1",
    );
  });

  it('keeps every module boundary, in an order that does not depend on the modules', () => {
    const bots = { boundaries: [{ id: 'bots', match: { client: 'bot' }, allow: ['payments:read'] }] };

    const night = {
      boundaries: [{ id: 'night', match: { claim: { shift: 'night' } }, allow: ['payments:read'] }],
    };

    const a = definePolicy(composePolicies([identity, payments, payees, bots, night]));
    const b = definePolicy(composePolicies([night, payees, identity, bots, payments]));

    expect(a.document.boundaries?.map((boundary) => boundary.id)).toEqual(['bots', 'night']);
    expect(canonicalJson(a.document)).toBe(canonicalJson(b.document));
  });

  it('refuses a module of another version', () => {
    expect(() => composePolicies([{ ...identity, version: 2 }])).toThrow('every module must be version 1');
  });
});
