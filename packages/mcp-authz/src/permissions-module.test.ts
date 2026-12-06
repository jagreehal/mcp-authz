import { expect, it } from 'vitest';
import { toPermissionsModule } from './permissions-module';

it("notes each tool's own claim beside its TODO, destructive winning, and prices nothing", () => {
  const source = toPermissionsModule({
    names: ['delete_case', 'get_case', 'mystery', 'wipe'],
    definitions: {
      delete_case: { annotations: { destructiveHint: true } },
      get_case: { annotations: { readOnlyHint: true } },
      mystery: {},
      wipe: { annotations: { readOnlyHint: true, destructiveHint: true } },
    },
  });

  expect(source).toContain('  delete_case: "TODO:unassigned", // the server claims: destructive\n');
  expect(source).toContain('  get_case: "TODO:unassigned", // the server claims: read-only\n');
  expect(source).toContain('  mystery: "TODO:unassigned",\n');
  expect(source).toContain('  wipe: "TODO:unassigned", // the server claims: destructive\n');
});
