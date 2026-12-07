import { describe, expect, it } from 'vitest';
import { compareListings, crossServerSignals } from './compare';
import type { Definition } from './definitions';
import type { CheckResult } from './formats';
import { PACKAGE } from './package-pin';

const listing = (entries: Record<string, Definition>) => new Map(Object.entries(entries));
const search = { name: 'search', description: 'Find cases' };
const pin = (version: string, integrity: string) => listing({ [PACKAGE]: { name: 'x', version, integrity } });

/** A check of one server that shows `tools`, `added` among them as new. */
const result = (target: string, tools: Array<string>, added: Array<string>): CheckResult => ({
  target,
  title: '',
  same: '',
  notes: [],
  next: [],
  tools,
  findings: compareListings(listing({}), listing(Object.fromEntries(added.map((name) => [name, {}])))),
});

describe('comparing a listing with its record', () => {
  it('flags removal of the package pin from an otherwise unchanged record', () => {
    const before = new Map([...pin('1.0.0', 'a'), ['search', search] as const]);
    const after = listing({ search });

    expect(compareListings(before, after)).toContainEqual(expect.objectContaining({ severity: 'dangerous' }));
  });

  it('notes a pin that a record newly carries', () => {
    expect(
      compareListings(listing({ search }), new Map([...pin('1.0.0', 'a'), ['search', search] as const])),
    ).toEqual([
      expect.objectContaining({ severity: 'additive', change: 'added', meaning: 'now pinned to x@1.0.0' }),
    ]);
  });

  it('reads a new tool by the config: hidden under allow, shown under deny', () => {
    const recorded = listing({ search });
    const live = listing({ search, export: { name: 'export' } });

    expect(compareListings(recorded, live, { allow: ['search'] })[0]).toMatchObject({
      severity: 'additive',
      change: 'added',
      subject: 'export',
    });
    expect(compareListings(recorded, live, { deny: [] })[0]?.severity).toBe('dangerous');
  });

  it('flags a new tool that looks like one already there', () => {
    const findings = compareListings(listing({ get_case: {} }), listing({ get_case: {}, getCase: {} }));

    expect(findings[0]?.signals).toEqual(['looks like get_case']);
  });

  it('grades a new release as additive, and new contents under the same version as dangerous', () => {
    expect(compareListings(pin('1.0.0', 'a'), pin('1.1.0', 'b'))[0]).toMatchObject({
      severity: 'additive',
      meaning: 'runs x@1.1.0, was x@1.0.0',
    });
    expect(compareListings(pin('1.0.0', 'a'), pin('1.0.0', 'b'))[0]?.severity).toBe('dangerous');
    expect(compareListings(pin('1.0.0', 'a'), pin('1.0.0', 'a'))).toEqual([]);
  });
});

describe('tools that share a name across servers', () => {
  it('marks a new tool that another server already shows, or one like it', () => {
    const results = [result('a.jsonc', ['search'], ['search']), result('b.jsonc', ['Search', 'send'], [])];

    crossServerSignals(results);

    expect(results[0]?.findings[0]?.signals).toEqual(['looks like Search of b.jsonc']);
  });
});
