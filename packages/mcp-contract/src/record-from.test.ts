import { describe, expect, it } from 'vitest';
import { definitionsFrom, recordFrom } from './index';

describe('recordFrom', () => {
  it('reads the record from a parsed schema file', () => {
    const tool = { name: 'get_case', inputSchema: { type: 'object' } };

    expect(recordFrom({ 'x-mcp-contract-tools': { get_case: tool } })).toEqual(new Map([['get_case', tool]]));
  });

  it('keeps a tool named __proto__', () => {
    const schema = JSON.parse('{"x-mcp-contract-tools":{"__proto__":{"name":"__proto__"}}}');

    expect([...recordFrom(schema).keys()]).toEqual(['__proto__']);
  });

  it('refuses a document with no record', () => {
    expect(() => recordFrom({ tools: {} })).toThrow('no "x-mcp-contract-tools" record in it');
  });

  it('refuses a record entry that is not a definition', () => {
    expect(() => recordFrom({ 'x-mcp-contract-tools': { get_case: 'yes' } })).toThrow(
      'the record for "get_case" is not a definition',
    );
  });
});

describe('definitionsFrom', () => {
  const tool = { name: 'get_case', inputSchema: { type: 'object' } };

  it('reads a schema file or the definitions themselves', () => {
    expect(definitionsFrom({ 'x-mcp-contract-tools': { get_case: tool } })).toEqual(
      new Map([['get_case', tool]]),
    );
    expect(definitionsFrom({ get_case: tool })).toEqual(new Map([['get_case', tool]]));
  });

  it('checks every definition in either form', () => {
    expect(() => definitionsFrom({ version: 1 })).toThrow('the record for "version" is not a definition');
    expect(() => definitionsFrom('cases')).toThrow('no "x-mcp-contract-tools" record in it');
  });
});
