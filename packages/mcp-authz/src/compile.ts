import { definitionsFrom, estimateTokens, INSTRUCTIONS, PACKAGE } from 'mcp-contract';
import type { Definition, Json } from 'mcp-contract';
import { UriTemplate } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { digestOf } from './canonical-json';
import { approvalApplies } from './conditions';
import type { Arguments, Condition } from './conditions';
import { deepFreeze } from './document';
import { EVALUATOR } from './evaluate';
import type { Evaluated } from './evaluate';
import type { Identity } from './identity';
import type { Policy } from './policy';
import type { CapabilityKind, Price, Requirement } from './prices';
import { projectIdentity } from './atoms';
import { uriEntry } from './resource-uris';
import type { UriEntry } from './resource-uris';

/**
 * Turn a policy document and the contracts recorded for its servers into the
 * one thing every other step reads: `check` prints it, `explain` and
 * `test` query it, `diff` compares two of them, and the proxy serves only
 * from one. Nothing here touches the network, the filesystem or the
 * environment, so CI and the runtime compile the same inputs to the same
 * result.
 */

/** What `mcp-contract record` wrote for one server: its `.schema.json` as imported, or its definitions by label. */
export type Contract = Json | ReadonlyMap<string, Definition>;

export type CompiledKind = 'tool' | 'prompt' | 'resource' | 'resource-template' | 'skill';

export type CompiledCapability<P extends string = string> = {
  server: string;
  kind: CompiledKind;
  name: string;
  /** The key `gate()` and the contract use: bare for a tool, `prompt:`, `resource:` or `skill:` otherwise. */
  label: string;
  /** A resource's URI, a template's URI template, or a skill's `SKILL.md` URI, from the contract. */
  uri?: string;
  price: Price<P> | 'unassigned';
  definition: Definition;
};

export type CompiledServer<P extends string = string> = {
  name: string;
  capabilities: ReadonlyMap<string, CompiledCapability<P>>;
  /** Every label the contract recorded, instructions included: what the proxy holds the upstream to. */
  contract: ReadonlyMap<string, Definition>;
};

export type Provenance = {
  schemaVersion: 1;
  evaluator: string;
  policyDigest: string;
  contractDigests: Readonly<Record<string, string>>;
  /** Hashes the evaluator in, so a new evaluator never shares a bundle id with an old one. */
  bundleDigest: string;
};

export type DenyReason =
  'unknown-capability' | 'unassigned' | 'disabled' | 'denied-by-rule' | 'no-permission' | 'outside-boundary';

export type Decision<P extends string = string> =
  | {
      effect: 'allow';
      permission: P;
      /** What this caller lacks for some calls: one whose arguments meet a requirement's conditions is denied. */
      missing?: ReadonlyArray<Requirement<P>>;
    }
  | {
      effect: 'require-approval';
      permission: P;
      /** Only calls whose arguments meet one of these; absent means every call. */
      when?: ReadonlyArray<Condition>;
      /** As on an allow. */
      missing?: ReadonlyArray<Requirement<P>>;
    }
  | { effect: 'deny'; reason: DenyReason; permission?: P; rule?: string; boundary?: string };

export type Effect = Decision['effect'];

/** One role reaching one capability, as a reviewer reads the policy. */
export type MatrixRow = {
  role: string;
  server: string;
  label: string;
  permission: string;
  effect: 'allow' | 'require-approval';
  /** Permissions the role lacks that some calls, by their arguments, also need. */
  missing?: ReadonlyArray<string>;
};

export type Severity = 'error' | 'warning' | 'note';

export type Diagnostic = {
  severity: Severity;
  code: string;
  message: string;
  server?: string;
  capability?: string;
};

export type CompiledPolicy<P extends string = string> = {
  readonly policy: Policy<P>;
  readonly provenance: Readonly<Provenance>;
  readonly servers: ReadonlyMap<string, CompiledServer<P>>;
  /** What this identity may do with this capability, and why not when it may not. */
  readonly decide: (identity: Identity, server: string, label: string) => Decision<P>;
  /** The same decision from an answer per fact (`policy.analysis.atoms`), for analysis. */
  readonly decideTruth: (truth: ReadonlyArray<boolean>, server: string, label: string) => Decision<P>;
  /** Every role, every capability it reaches. */
  readonly matrix: () => ReadonlyArray<MatrixRow>;
  /** Roughly what each role's tool definitions cost in a model's context, per server. */
  readonly tokens: () => ReadonlyArray<{ role: string; server: string; tools: number; tokens: number }>;
};

/** Each server's recorded contract, by the name the policy gives the server. */
export type Contracts = Readonly<Record<string, Contract>>;

export type CompileResult<P extends string = string> =
  | { ok: true; value: CompiledPolicy<P>; diagnostics: Array<Diagnostic> }
  | { ok: false; diagnostics: Array<Diagnostic> };

/** Only `compile` adds to this, so only a successful compile can be served. */
const COMPILED = new WeakSet<object>();

/** Whether this is a policy `compile` produced, rather than an object shaped like one. */
export function isCompiled(value: unknown): value is CompiledPolicy {
  return value !== null && typeof value === 'object' && COMPILED.has(value);
}

const PREFIXES = [
  ['prompt:', 'prompt'],
  ['resource:', 'resource'],
  ['skill:', 'skill'],
] as const;

/** Not capabilities: what else a contract records about its server. */
const NOT_CAPABILITIES = new Set([INSTRUCTIONS, PACKAGE]);

/** A tool name some clients accept: `[A-Za-z0-9_-]`, at most 64 characters. */
const PORTAL_NAME = /^[A-Za-z0-9_-]{1,64}$/;

const URI_FIELDS = z.looseObject({ uri: z.string().optional(), uriTemplate: z.string().optional() });

export async function compile<P extends string>({
  policy,
  contracts,
}: {
  policy: Policy<P>;
  contracts: Contracts;
}): Promise<CompileResult<P>> {
  const diagnostics: Array<Diagnostic> = [];
  const servers = new Map<string, CompiledServer<P>>();

  for (const name of Object.keys(contracts)) {
    if (!policy.servers.has(name)) {
      diagnostics.push({
        severity: 'warning',
        code: 'server-not-in-policy',
        server: name,
        message: `A contract was given for '${name}', which the policy does not mention: nothing on it is reachable.`,
      });
    }
  }

  for (const [name, prices] of policy.servers) {
    const contract = contracts[name];

    if (contract === undefined) {
      diagnostics.push({
        severity: 'error',
        code: 'no-contract',
        server: name,
        message: `The policy prices '${name}', but no contract was given for it. Record one with mcp-contract record.`,
      });
      continue;
    }

    servers.set(
      name,
      compileServer({ server: name, prices, contract: frozenContract(contract) }, diagnostics),
    );
  }

  checkUnused(policy, diagnostics);
  checkWildcards(policy, servers, diagnostics);
  checkRules(policy, diagnostics);

  if (diagnostics.some((diagnostic) => diagnostic.severity === 'error')) {
    return { ok: false, diagnostics };
  }

  const provenance = deepFreeze(await provenanceOf(policy, servers));
  // Frozen at its own level only: the policy belongs to the caller, who may still use it elsewhere.
  const compiled = Object.freeze(build(policy, frozenMap(servers), provenance));

  COMPILED.add(compiled);

  return { ok: true, value: compiled, diagnostics };
}

/** `compile` for a server starting up: the compiled policy, or an Error naming every error the compiler found. */
export async function compileOrThrow<P extends string>(input: {
  policy: Policy<P>;
  contracts: Contracts;
}): Promise<CompiledPolicy<P>> {
  const result = await compile(input);

  if (result.ok) {
    return result.value;
  }

  const errors = result.diagnostics.filter((diagnostic) => diagnostic.severity === 'error');

  throw new Error(
    `The policy does not compile:\n${errors.map((diagnostic) => `  ${diagnostic.code}  ${diagnostic.message}`).join('\n')}`,
  );
}

function frozenContract(contract: Contract): ReadonlyMap<string, Definition> {
  const entries = isMap(contract) ? [...contract] : [...definitionsFrom(contract)];

  // A copy, so a caller holding the original cannot change what was compiled.
  return frozenMap(entries.map(([label, definition]) => [label, deepFreeze(structuredClone(definition))]));
}

function isMap(contract: Contract): contract is ReadonlyMap<string, Definition> {
  return contract instanceof Map;
}

/**
 * A map nothing can add to: Object.freeze stops at a Map's own properties and
 * leaves `set` working, so a compiled policy hands out a read-only view instead.
 */
function frozenMap<K, V>(entries: Iterable<readonly [K, V]>): ReadonlyMap<K, V> {
  const map = new Map(entries);

  const view: ReadonlyMap<K, V> = {
    get size() {
      return map.size;
    },
    get: (key) => map.get(key),
    has: (key) => map.has(key),
    keys: () => map.keys(),
    values: () => map.values(),
    entries: () => map.entries(),
    forEach: (callback) => {
      for (const [key, value] of map) {
        callback(value, key, view);
      }
    },
    [Symbol.iterator]: () => map[Symbol.iterator](),
  };

  return Object.freeze(view);
}

type ServerInput<P extends string> = {
  server: string;
  prices: ReadonlyMap<CapabilityKind, ReadonlyMap<string, Price<P>>>;
  contract: ReadonlyMap<string, Definition>;
};

function compileServer<P extends string>(
  { server, prices, contract }: ServerInput<P>,
  diagnostics: Array<Diagnostic>,
): CompiledServer<P> {
  const capabilities = new Map<string, CompiledCapability<P>>();

  for (const [label, definition] of contract) {
    if (!NOT_CAPABILITIES.has(label)) {
      capabilities.set(label, deepFreeze(capabilityOf(server, prices, [label, definition])));
    }
  }

  const all = [...capabilities.values()];

  const skills = all.flatMap((capability) =>
    capability.kind === 'skill' ? (uriEntry(capability) ?? []) : [],
  );

  // A skills server also lists its skills' files, and a template for them, as
  // resources. The skill's price covers those, so they need none of their own.
  const unassigned = all.flatMap((capability) =>
    capability.price === 'unassigned' && !ofSkill(capability, skills) ? [capability.label] : [],
  );

  diagnostics.push(
    ...all.flatMap((capability) => portalNameProblem(capability)),
    ...notRecorded(server, prices, capabilities),
  );

  if (unassigned.length > 0) {
    diagnostics.push({
      severity: 'warning',
      code: 'unassigned',
      server,
      message: `Nobody can reach these on '${server}' until the policy prices them (or says false): ${unassigned.join(', ')}.`,
    });
  }

  checkTemplates(server, capabilities, diagnostics);

  return Object.freeze({ name: server, capabilities: frozenMap(capabilities), contract });
}

/** The resource template the skills extension registers for every skill's files. */
const SKILLS_TEMPLATE = 'io.modelcontextprotocol/skills';

function ofSkill(capability: CompiledCapability<string>, skills: ReadonlyArray<UriEntry>): boolean {
  const { kind, name, uri } = capability;

  if (kind !== 'resource' && kind !== 'resource-template') {
    return false;
  }

  return name === SKILLS_TEMPLATE || (uri !== undefined && skills.some((skill) => skill.matches(uri)));
}

function capabilityOf<P extends string>(
  server: string,
  prices: ServerInput<P>['prices'],
  [label, definition]: readonly [string, Definition],
): CompiledCapability<P> {
  const { kind, name } = kindOf(label);
  const uris = URI_FIELDS.safeParse(definition).data;

  const capability: CompiledCapability<P> = {
    server,
    kind: kind === 'resource' && uris?.uriTemplate !== undefined ? 'resource-template' : kind,
    name,
    label,
    price: prices.get(kind)?.get(name) ?? 'unassigned',
    definition,
  };

  const uri = uris?.uriTemplate ?? uris?.uri;

  if (uri !== undefined) {
    capability.uri = uri;
  }

  return capability;
}

function portalNameProblem<P extends string>({
  server,
  kind,
  name,
  label,
}: CompiledCapability<P>): Array<Diagnostic> {
  if (kind !== 'tool' || PORTAL_NAME.test(`${server}__${name}`)) {
    return [];
  }

  return [
    {
      severity: 'warning',
      code: 'portal-name',
      server,
      capability: label,
      message: `'${server}__${name}' is not a tool name every client accepts ([A-Za-z0-9_-], at most 64 characters), so a portal could not list it.`,
    },
  ];
}

/** A price for something the contract never recorded: a change to it would go unseen. */
function notRecorded<P extends string>(
  server: string,
  prices: ServerInput<P>['prices'],
  capabilities: ReadonlyMap<string, CompiledCapability<P>>,
): Array<Diagnostic> {
  return [...prices].flatMap(([kind, named]) =>
    [...named.keys()].flatMap((name): Array<Diagnostic> => {
      const label = kind === 'tool' ? name : `${kind}:${name}`;

      return capabilities.has(label)
        ? []
        : [
            {
              severity: 'error',
              code: 'not-recorded',
              server,
              capability: label,
              message: `'${label}' is priced, but the contract for '${server}' has no record of it, so a change to it would go unnoticed. Record the server again.`,
            },
          ];
    }),
  );
}

type LabelParts = { kind: CapabilityKind; name: string };

function kindOf(label: string): LabelParts {
  for (const [prefix, kind] of PREFIXES) {
    if (label.startsWith(prefix)) {
      return { kind, name: label.slice(prefix.length) };
    }
  }

  return { kind: 'tool', name: label };
}

/** Two templates whose literal starts agree may both cover one URI, and then both permissions are needed. */
function checkTemplates<P extends string>(
  server: string,
  capabilities: ReadonlyMap<string, CompiledCapability<P>>,
  diagnostics: Array<Diagnostic>,
): void {
  const templates = [...capabilities.values()].filter(
    (capability) => capability.kind === 'resource-template' && capability.uri !== undefined,
  );

  for (const [index, a] of templates.entries()) {
    for (const b of templates.slice(index + 1)) {
      const startA = literalStart(a.uri ?? '');
      const startB = literalStart(b.uri ?? '');

      if (startA.startsWith(startB) || startB.startsWith(startA)) {
        diagnostics.push({
          severity: 'warning',
          code: 'templates-overlap',
          server,
          capability: a.label,
          message: `'${a.uri}' and '${b.uri}' may cover the same URI. A read of one needs every matching permission, and one false among them denies it.`,
        });
      }
    }
  }

  for (const { label, uri } of templates) {
    // Parsed now, so a template the proxy cannot match fails here rather than at boot.
    const problem = templateProblem(uri ?? '');

    if (problem !== undefined) {
      diagnostics.push({
        severity: 'error',
        code: 'bad-template',
        server,
        capability: label,
        message: problem,
      });
    }
  }
}

function templateProblem(template: string): string | undefined {
  try {
    return new UriTemplate(template).variableNames.length > 0
      ? undefined
      : `'${template}' has no variables, so it names one URI: record it as a uri, not a uriTemplate.`;
  } catch (error) {
    return `'${template}' is not a URI template: ${error instanceof Error ? error.message : String(error)}`;
  }
}

function literalStart(template: string): string {
  const brace = template.indexOf('{');

  return brace === -1 ? template : template.slice(0, brace);
}

/** A granted permission no capability needs is a grant nobody reviewed the reach of. */
function checkUnused<P extends string>(policy: Policy<P>, diagnostics: Array<Diagnostic>): void {
  if (policy.servers.size === 0) {
    return;
  }

  const required = new Set<string>(
    [...policy.servers.values()].flatMap((prices) =>
      [...prices.values()].flatMap((named) =>
        [...named.values()].flatMap((price) =>
          price === 'off'
            ? []
            : [price.permission, ...(price.requires ?? []).map((requirement) => requirement.permission)],
        ),
      ),
    ),
  );

  for (const permission of new Set([...policy.roles.values()].flat())) {
    if (permission !== '*' && !required.has(permission)) {
      diagnostics.push({
        severity: 'warning',
        code: 'unused-permission',
        message: `'${permission}' is granted, but no capability on any server requires it.`,
      });
    }
  }
}

/** '*' reaches everything priced later too, so say what it reaches today. */
function checkWildcards<P extends string>(
  policy: Policy<P>,
  servers: ReadonlyMap<string, CompiledServer<P>>,
  diagnostics: Array<Diagnostic>,
): void {
  const reached = [...servers.values()].flatMap((server) =>
    [...server.capabilities.values()].flatMap((capability) =>
      capability.price === 'unassigned' || capability.price === 'off'
        ? []
        : [`${server.name}/${capability.label}`],
    ),
  );

  for (const [role, permissions] of policy.roles) {
    if (permissions.includes('*')) {
      diagnostics.push({
        severity: 'note',
        code: 'wildcard',
        message: `Role '${role}' grants '*', which today reaches: ${reached.join(', ') || 'nothing'}. Every capability priced later joins it.`,
      });
    }
  }
}

function checkRules<P extends string>(policy: Policy<P>, diagnostics: Array<Diagnostic>): void {
  for (const rule of policy.document.rules) {
    const { match } = rule;

    if (match.sub !== undefined && match.issuer === undefined) {
      diagnostics.push({
        severity: 'warning',
        code: 'sub-without-issuer',
        message: `Rule '${rule.id}' matches sub '${match.sub}' from any issuer. A subject is only unique within its issuer: add one.`,
      });
    }

    if (
      (match.email !== undefined || match.domain !== undefined) &&
      match.issuer === undefined &&
      !rule.deny
    ) {
      diagnostics.push({
        severity: 'note',
        code: 'email-without-issuer',
        message: `Rule '${rule.id}' trusts any issuer that verifies the email. Fine with one identity provider; with more, add issuer, or name a privileged person by issuer and sub.`,
      });
    }
  }
}

async function provenanceOf<P extends string>(
  policy: Policy<P>,
  servers: ReadonlyMap<string, CompiledServer<P>>,
): Promise<Provenance> {
  const policyDigest = await digestOf(policy.document);
  const contractDigests: Record<string, string> = {};

  for (const [name, server] of [...servers].toSorted(([a], [b]) => (a < b ? -1 : 1))) {
    contractDigests[name] = await digestOf(Object.fromEntries(server.contract));
  }

  const bundleDigest = await digestOf({
    schemaVersion: 1,
    evaluator: EVALUATOR,
    policy: policyDigest,
    contracts: contractDigests,
  });

  return { schemaVersion: 1, evaluator: EVALUATOR, policyDigest, contractDigests, bundleDigest };
}

function build<P extends string>(
  policy: Policy<P>,
  servers: ReadonlyMap<string, CompiledServer<P>>,
  provenance: Provenance,
): CompiledPolicy<P> {
  const decideFrom = (outcome: Evaluated, server: string, label: string): Decision<P> => {
    const capability = servers.get(server)?.capabilities.get(label);

    if (capability === undefined) {
      return { effect: 'deny', reason: 'unknown-capability' };
    }

    return decisionFor(capability.price, outcome);
  };

  const decideTruth = (truth: ReadonlyArray<boolean>, server: string, label: string): Decision<P> =>
    decideFrom(policy.analysis.evaluate(truth), server, label);

  const decide = (identity: Identity, server: string, label: string): Decision<P> =>
    decideTruth(projectIdentity(identity, policy.analysis.atoms), server, label);

  const reachable = function* () {
    for (const [role, permissions] of policy.roles) {
      for (const server of servers.values()) {
        for (const capability of server.capabilities.values()) {
          const { price } = capability;

          if (price !== 'unassigned' && price !== 'off' && holds(permissions, price.permission)) {
            yield { role, server: server.name, capability, price };
          }
        }
      }
    }
  };

  const matrix = (): Array<MatrixRow> =>
    [...reachable()].map(({ role, server, capability, price }) => {
      const held = policy.roles.get(role) ?? [];

      const missing = (price.requires ?? []).flatMap(({ permission }) =>
        holds(held, permission) ? [] : [permission],
      );

      const row: MatrixRow = {
        role,
        server,
        label: capability.label,
        permission: price.permission,
        effect: price.approval ? 'require-approval' : 'allow',
      };

      if (missing.length > 0) {
        row.missing = [...new Set<string>(missing)];
      }

      return row;
    });

  const tokens = () => {
    const totals = new Map<string, { role: string; server: string; tools: number; tokens: number }>();

    for (const { role, server, capability } of reachable()) {
      if (capability.kind !== 'tool') {
        continue;
      }

      const key = JSON.stringify([role, server]);
      const total = totals.get(key) ?? { role, server, tools: 0, tokens: 0 };

      total.tools += 1;
      total.tokens += estimateTokens(capability.definition);
      totals.set(key, total);
    }

    return [...totals.values()];
  };

  return { policy, provenance, servers, decide, decideTruth, matrix, tokens };
}

/** Whether a list of permissions grants one: by name, or by `*`. */
function holds(held: ReadonlyArray<string>, permission: string): boolean {
  return held.includes('*') || held.includes(permission);
}

/** Granted by a role, then capped: name the boundary that took it away. Otherwise never granted. */
function notHeld<P extends string>(permission: P, outcome: Evaluated): Decision<P> {
  const boundary = outcome.boundedBy.find((ceiling) => !ceiling.allow.includes(permission));
  const granted = holds(outcome.granted, permission);

  return granted && boundary !== undefined
    ? { effect: 'deny', reason: 'outside-boundary', permission, boundary: boundary.id }
    : { effect: 'deny', reason: 'no-permission', permission };
}

/** Disabled and unassigned first, then the rules, then whether a person must also say yes. */
function decisionFor<P extends string>(price: Price<P> | 'unassigned', outcome: Evaluated): Decision<P> {
  if (price === 'unassigned') {
    return { effect: 'deny', reason: 'unassigned' };
  }

  if (price === 'off') {
    return { effect: 'deny', reason: 'disabled' };
  }

  const { permission } = price;

  if (outcome.deniedBy !== undefined) {
    return { effect: 'deny', reason: 'denied-by-rule', permission, rule: outcome.deniedBy.id };
  }

  if (!holds(outcome.permissions, permission)) {
    return notHeld(permission, outcome);
  }

  const lacked = (price.requires ?? []).filter(
    (requirement) => !holds(outcome.permissions, requirement.permission),
  );

  const decision = asking(price, permission);

  if (lacked.length > 0) {
    decision.missing = lacked;
  }

  return decision;
}

/** A decision for someone who holds the permission: allowed, or allowed once a person agrees. */
function asking<P extends string>(
  price: Exclude<Price<P>, 'off'>,
  permission: P,
): Exclude<Decision<P>, { effect: 'deny' }> {
  if (!price.approval) {
    return { effect: 'allow', permission };
  }

  return price.when === undefined
    ? { effect: 'require-approval', permission }
    : { effect: 'require-approval', permission, when: price.when };
}

/**
 * A decision for one call, with its own arguments: denied when they meet a
 * requirement the caller lacks, and allowed when a conditional approval does
 * not ask about them.
 */
export function decisionAt<P extends string>(
  decision: Decision<P>,
  args: Arguments | undefined,
): Decision<P> {
  if (decision.effect === 'deny') {
    return decision;
  }

  const lacked = decision.missing?.find((requirement) => approvalApplies(requirement.when, args));

  if (lacked !== undefined) {
    return { effect: 'deny', reason: 'no-permission', permission: lacked.permission };
  }

  const { permission } = decision;

  if (decision.effect === 'allow' || (decision.when !== undefined && !approvalApplies(decision.when, args))) {
    return { effect: 'allow', permission };
  }

  return decision.when === undefined
    ? { effect: 'require-approval', permission }
    : { effect: 'require-approval', permission, when: decision.when };
}
