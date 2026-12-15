import { UriTemplate } from '@modelcontextprotocol/server';
import type { CompiledCapability } from './compile';

/** A resource's URI or template, and the URIs it covers. */
export type UriEntry = {
  label: string;
  pattern: string;
  template: boolean;
  matches: (uri: string) => boolean;
};

// A `..` segment, written out or percent-encoded, would climb out of a skill's folder.
const PARENT = /(?:^|\/)(?:\.|%2e){2}(?:\/|$)/iu;

/**
 * The entry for a capability recorded at a URI or URI template, or `undefined`
 * for one recorded at neither. A skill covers its `SKILL.md` and every file
 * beside or below it, which is how its files are read.
 */
export function uriEntry(
  capability: Pick<CompiledCapability, 'kind' | 'label' | 'uri'>,
): UriEntry | undefined {
  const { kind, label, uri } = capability;

  if (uri === undefined) {
    return undefined;
  }

  // A skill URI with no folder covers only itself.
  if (kind === 'skill' && uri.includes('/')) {
    const folder = uri.slice(0, uri.lastIndexOf('/') + 1);

    return {
      label,
      pattern: uri,
      template: false,
      matches: (target) =>
        target === folder.slice(0, -1) || (target.startsWith(folder) && !PARENT.test(target)),
    };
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
