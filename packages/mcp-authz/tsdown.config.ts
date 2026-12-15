import { defineConfig } from 'tsdown';

export default defineConfig({
  outExtensions: () => ({ js: '.js', dts: '.d.ts' }),
  tsconfig: 'tsconfig.build.json',
  entry: {
    index: 'src/index.ts',
    node: 'src/node.ts',
    policy: 'src/policy.ts',
    cli: 'src/cli.ts',
    testing: 'src/testing.ts',
    proxy: 'src/proxy.ts',
    openapi: 'src/openapi.ts',
    otel: 'src/otel.ts',
    login: 'src/login.ts',
    config: 'src/config.ts',
  },
  format: ['esm'],
  dts: true,
  clean: true,
  sourcemap: false,
  target: false,
});
