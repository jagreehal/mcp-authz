import autoAntiSlop from 'auto-anti-slop';
import { defineConfig } from 'oxlint';

export default defineConfig({
  ...autoAntiSlop,
  ignorePatterns: [
    ...autoAntiSlop.ignorePatterns,
    '**/dist/**',
    '**/coverage/**',
    '**/docs/**',
    '**/.astro/**',
    'apps/docs/**',
    '**/.venv/**',
  ],
  jsPlugins: [
    ...autoAntiSlop.jsPlugins,
    {
      name: 'executable-stories-vitest',
      specifier: import.meta.resolve('eslint-plugin-executable-stories-vitest'),
    },
  ],
  rules: {
    ...autoAntiSlop.rules,
    // A story that calls init() without `task`, or a step before init(), is
    // dropped silently: the test still passes and the documentation loses it.
    // These rules are the only thing that turns that into a build error.
    'executable-stories-vitest/require-task-for-story-init': 'error',
    'executable-stories-vitest/require-test-context-for-story-init': 'error',
    'executable-stories-vitest/require-init-before-steps': 'error',
  },
});
