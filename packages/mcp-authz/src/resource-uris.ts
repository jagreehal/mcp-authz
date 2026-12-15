import { UriTemplate } from '@modelcontextprotocol/server';
import type { CompiledCapability } from './compile';

/** A resource's URI or template, and the URIs it covers. */
export type UriEntry = {
  label: string;
  pattern: string;
  template: boolean;
  matches: (uri: string) => boolean;
};

/** The entry for a capability recorded at a URI or URI template, or `undefined` for one recorded at neither. */
export function uriEntry(
  capability: Pick<CompiledCapability, 'kind' | 'label' | 'uri'>,
): UriEntry | undefined {
  const { kind, label, uri } = capability;

  if (uri === undefined) {
    return undefined;
  }

  if (kind !== 'resource-template') {
    return { label, pattern: uri, template: false, matches: (target) => target === uri };
  }

  const template = new UriTemplate(uri);

  return { label, pattern: uri, template: true, matches: (target) => template.match(target) !== null };
}

/**
 * Every entry covering a URI, since which one the upstream serves it from is
 * its business. A URI still holding a template's braces names that template,
 * as a completion does, and is never read as literal characters some other
 * pattern happens to match.
 */
export function coveringResources<E extends UriEntry>(entries: ReadonlyArray<E>, uri: string): Array<E> {
  return entries.filter((entry) => (uri.includes('{') ? entry.pattern === uri : entry.matches(uri)));
}
