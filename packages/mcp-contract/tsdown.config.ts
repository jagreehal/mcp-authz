import { defineConfig } from 'tsdown';

export default defineConfig({
  outExtensions: () => ({ js: '.js', dts: '.d.ts' }),
  tsconfig: 'tsconfig.build.json',
  entry: {
    index: 'src/index.ts',
    otel: 'src/otel.ts',
    cli: 'src/cli.ts',
    bridge: 'src/bridge.ts',
  },
  format: ['esm'],
  dts: true,
  clean: true,
  sourcemap: false,
  target: false,
});
