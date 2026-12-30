import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { z } from 'zod';

/** This package's version, which `init` pins in the entries it writes. */
export function packageVersion(): string {
  const manifest = resolve(import.meta.dirname, '..', 'package.json');

  return z.object({ version: z.string() }).parse(JSON.parse(readFileSync(manifest, 'utf8'))).version;
}
