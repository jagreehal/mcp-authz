import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { format } from 'prettier';
import { describe, expect, it } from 'vitest';
import { CONTROLS, renderControls } from './__tests__/controls';

const PAGE = join(import.meta.dirname, '../../../apps/docs/src/content/docs/reference/controls.mdx');

describe('the verified controls registry', () => {
  it('publishes the page it renders', async () => {
    const page = await format(renderControls(), { parser: 'mdx', proseWrap: 'preserve', printWidth: 100 });

    if (process.env['UPDATE_CONTROLS'] === '1') {
      writeFileSync(PAGE, page);
    }

    expect(readFileSync(PAGE, 'utf8'), 'run UPDATE_CONTROLS=1 vitest run src/controls.test.ts').toBe(page);
  });

  it('names each control once, with a story and a way to remove it', () => {
    const ids = CONTROLS.map((control) => control.id);

    expect(new Set(ids).size).toBe(ids.length);
    expect(
      CONTROLS.filter((control) => control.stories.length === 0 || control.mutations.length === 0),
    ).toEqual([]);
  });
});
