import { dirname, join } from 'node:path';
import { deploymentFrom } from './config';
import { printDiagnostics } from './diagnostics-report';
import { compileAt, defaultPolicy, findConfig, loadConfig, POLICY_FILE } from './project-files';

/** What answers requests, and the compiled bundle it answers by. */
type Serving = { handler: Awaited<ReturnType<ReturnType<typeof deploymentFrom>>>; bundle: string };

export async function serveCommand(path: string | undefined): Promise<number> {
  const at = findConfig(path);
  const config = await loadConfig(at);
  const base = dirname(at);
  const policyPath = join(base, config.policy ?? defaultPolicy(base));

  const deploy = deploymentFrom({
    config,
    env: process.env,
    onWarnings: printDiagnostics,
  });

  const build = async (): Promise<Serving | undefined> => {
    const result = await compileAt(policyPath, join(base, config.contracts ?? 'contracts'));

    printDiagnostics(result.diagnostics);

    return result.ok
      ? { handler: await deploy(result.value), bundle: result.value.provenance.bundleDigest }
      : undefined;
  };

  let serving: Serving | undefined;

  const first = build().then((built) => {
    serving = built;

    return built;
  });

  // Listening before the first build: unhandled, the signal ends the process. A reload waits for that build.
  const stop = reloadOnSignal(first, async () => {
    if (serving === undefined) {
      return;
    }

    try {
      serving = await rebuilt(policyPath, build);
      process.stdout.write(`Reloaded: bundle ${serving.bundle}\n`);
    } catch (error) {
      const why = error instanceof Error ? error.message : String(error);
      process.stderr.write(`Reload failed, still serving bundle ${serving.bundle}: ${why}\n`);
    }
  });

  const built = await first.catch((error: unknown) => {
    stop();
    throw error;
  });

  if (built === undefined) {
    stop();

    return 1;
  }

  const live = built;

  // An optional peer: check, test and diff never need it, so only serve loads it.
  const { listenMcp } = await import('./node').catch((error: unknown) => {
    throw new Error('serve needs @modelcontextprotocol/node: npm install @modelcontextprotocol/node', {
      cause: error,
    });
  });

  await listenMcp((request) => (serving ?? live).handler(request), {
    port: config.port ?? 8000,
    name: 'mcp-authz',
    info: { bundle: built.bundle, servers: Object.keys(config.servers).join(', ') },
  });

  return 0;
}

/** One reload at a time, so the files as they were last read win. SIGHUP is left alone: a closing terminal sends it. */
function reloadOnSignal(first: Promise<unknown>, reload: () => Promise<void>): () => void {
  let last: Promise<void> = first.then(
    () => undefined,
    () => undefined,
  );

  const onSignal = () => {
    last = last.then(reload);
  };

  process.on('SIGUSR2', onSignal);

  return () => process.off('SIGUSR2', onSignal);
}

/** The files built again, or an error that leaves what is running in place. */
async function rebuilt(policyPath: string, build: () => Promise<Serving | undefined>): Promise<Serving> {
  if (!POLICY_FILE.test(policyPath)) {
    throw new Error(
      `${policyPath} is a module, which Node loads once. Restart to apply a change, or keep the policy as JSON.`,
    );
  }

  const next = await build();

  if (next === undefined) {
    throw new Error('the policy does not compile.');
  }

  return next;
}
