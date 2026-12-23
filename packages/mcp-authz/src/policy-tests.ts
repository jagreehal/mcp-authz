import { decisionAt } from './compile';
import type { CompiledPolicy, Decision, Effect } from './compile';
import type { Arguments } from './conditions';
import type { Identity } from './identity';

/**
 * `mcp-authz.tests.json`: who should reach what, written down once and
 * checked on every change. A failing expectation names the capability, what
 * was expected and the decision that came back, reason and rule included.
 */

export type PolicyTest = {
  name: string;
  identity: Identity;
  /** The call's arguments, for a capability whose decision turns on them. Without them, conditions are left unjudged. */
  arguments?: Arguments;
  /** `server/label` to the effect this identity should get. */
  expect: Readonly<Record<string, Effect>>;
};

export type PolicyTestFailure = { capability: string; expected: Effect; actual: Decision };

export type PolicyTestResult = { name: string; failures: Array<PolicyTestFailure> };

/** `cases/get_case` to `['cases', 'get_case']`. Server names never hold a `/`; labels may. */
export function splitCapability(capability: string): [server: string, label: string] {
  const slash = capability.indexOf('/');

  if (slash <= 0 || slash === capability.length - 1) {
    throw new Error(`'${capability}' must be <server>/<label>, as in cases/get_case.`);
  }

  return [capability.slice(0, slash), capability.slice(slash + 1)];
}

export function runPolicyTests(
  compiled: CompiledPolicy,
  tests: ReadonlyArray<PolicyTest>,
): Array<PolicyTestResult> {
  return tests.map((test) => ({
    name: test.name,
    failures: Object.entries(test.expect).flatMap(([capability, expected]) => {
      const [server, label] = splitCapability(capability);
      const decided = compiled.decide(test.identity, server, label);
      const actual = test.arguments === undefined ? decided : decisionAt(decided, test.arguments);

      return actual.effect === expected ? [] : [{ capability, expected, actual }];
    }),
  }));
}
