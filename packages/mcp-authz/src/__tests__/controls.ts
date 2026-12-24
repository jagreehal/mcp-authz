/**
 * The guarantees mcp-authz makes, the story that checks each one, and how to
 * take it away.
 *
 * `pnpm --filter mcp-authz test:controls` removes each control in turn and fails unless one of
 * its stories goes red, so "remove the check and a story fails" is checked
 * rather than claimed. These are verified controls, not proofs: a story shows
 * the guarantee holds on the cases it tries. `UPDATE_CONTROLS=1 pnpm vitest run
 * src/controls.test.ts` renders the docs page from this file.
 */

export type Mutation = {
  /** Relative to `src/`. */
  file: string;
  /** Must occur exactly once in the file, so a stale registry fails loudly. */
  find: string;
  replace: string;
};

export type Control = {
  id: `AUTHZ-${string}`;
  threat: string;
  guarantee: string;
  /** Where the control lives, for a reader. */
  code: string;
  /** Test titles, or describe names, found verbatim in a test file. Any one failing counts as caught. */
  stories: ReadonlyArray<string>;
  mutations: ReadonlyArray<Mutation>;
};

/** Types one entry of the registry, so each control reads as a literal. */
export function defineControl(control: Control): Control {
  return control;
}

const ATOMS = 'atoms.ts';
const COMPILE = 'compile.ts';
const PROXY = 'proxy.ts';
const JCS = 'canonical-json.ts';
const DIFF = 'diff.ts';
const CONFIG = 'config.ts';
const PORTAL = 'portal.ts';
const CODE_MODE = 'code-mode.ts';
const VERIFIER = 'verifier.ts';
const DPOP = 'dpop.ts';
const EXCHANGE = 'exchange.ts';
const CONDITIONS = 'conditions.ts';
const AUTHENTICATE = 'authenticate.ts';
const UPSTREAM_RECORD = 'upstream-record.ts';
const EVALUATE = 'evaluate.ts';
const PROXY_APPROVAL = 'proxy-approval.ts';
const PROXY_AUDIT = 'proxy-audit.ts';
const PROXY_CONTEXT = 'proxy-context.ts';
const PROXY_STATE = 'proxy-state.ts';
const PROXY_REWRITE = 'proxy-rewrite.ts';
const RESOURCE_URIS = 'resource-uris.ts';

const never = (file: string, condition: string): Mutation => ({
  file,
  find: `if (${condition}) {`,
  replace: 'if (false) {',
});

export const CONTROLS: ReadonlyArray<Control> = [
  defineControl({
    id: 'AUTHZ-001',
    threat: 'A person a deny rule names keeps the access another rule gives them',
    guarantee: 'A matching deny rule empties the grant, whatever else matches',
    code: '`evaluate.ts` `compileRules`',
    stories: [
      'the cross-language policy contract',
      'decides each capability for each person, and says why not',
    ],
    mutations: [
      {
        file: EVALUATE,
        find: 'const deniedBy = matched.find((rule) => rule.deny);',
        replace: 'const deniedBy = matched.find(() => false);',
      },
    ],
  }),
  defineControl({
    id: 'AUTHZ-002',
    threat: 'Someone signs up with an address they do not own and inherits its role',
    guarantee: 'An `email` or `domain` rule matches only an email the issuer marked verified',
    code: '`atoms.ts` `verifiedEmail`',
    stories: ['the cross-language policy contract'],
    mutations: [
      {
        file: ATOMS,
        find: 'return identity.emailVerified && identity.email',
        replace: 'return identity.email',
      },
    ],
  }),
  defineControl({
    id: 'AUTHZ-003',
    threat:
      'A token from another issuer, or a subject differing only in case, is taken for the person a rule names',
    guarantee: '`issuer` and `sub` match exactly, case included',
    code: '`atoms.ts` `holds`',
    stories: ['the cross-language policy contract'],
    mutations: [
      {
        file: ATOMS,
        find: 'return identity.issuer === atom.value;',
        replace: 'return identity.issuer.toLowerCase() === atom.value.toLowerCase();',
      },
      {
        file: ATOMS,
        find: 'return identity.sub === atom.value;',
        replace: 'return identity.sub.toLowerCase() === atom.value.toLowerCase();',
      },
    ],
  }),
  defineControl({
    id: 'AUTHZ-004',
    threat: 'A tool the upstream adds after review is reachable before anyone priced it',
    guarantee: 'A capability the policy does not price is denied to everyone',
    code: '`compile.ts` `decisionFor`, `proxy.ts` `pricesOf`',
    stories: [
      'the cross-language compile contract',
      'refuses an invocation that is not priced in the permission map',
    ],
    mutations: [
      never(COMPILE, "price === 'unassigned'"),
      {
        file: PROXY,
        find: "if (price === 'unassigned' || price === 'off') {",
        replace: "if (price === 'off') {",
      },
    ],
  }),
  defineControl({
    id: 'AUTHZ-005',
    threat: 'A capability switched off in the policy is still reachable by a wildcard role',
    guarantee: 'A capability priced `false` is denied to everyone, `*` included',
    code: '`compile.ts` `decisionFor`, `proxy.ts` `pricesOf`',
    stories: [
      'the cross-language compile contract',
      'decides each capability for each person, and says why not',
    ],
    mutations: [
      never(COMPILE, "price === 'off'"),
      // Not the proxy's own check: an entry it skips carries no permission, which it refuses as unpriced either way.
    ],
  }),
  defineControl({
    id: 'AUTHZ-006',
    threat: 'A call the policy says needs a person goes through without one',
    guarantee:
      'A capability priced with `approval: always` is decided `require-approval`, and the proxy asks before it forwards',
    code: '`compile.ts` `decisionFor`, `proxy-approval.ts` `approvalNeeded`',
    stories: [
      'decides each capability for each person, and says why not',
      'asks a person before forwarding a call priced with approval, and forwards it on a yes',
      'refuses a call a person said no to, and never forwards it',
    ],
    mutations: [
      {
        file: COMPILE,
        find: "  if (!price.approval) {\n    return { effect: 'allow', permission };",
        replace: "  if (price.approval) {\n    return { effect: 'allow', permission };",
      },
      { file: PROXY, find: 'if (price.approval) {', replace: 'if (false) {' },
    ],
  }),
  defineControl({
    id: 'AUTHZ-007',
    threat: 'An access review passes because the analysis gave up, not because nothing widened',
    guarantee:
      '`--no-new-access` passes only on `unchanged` or `restricted`; an analysis that could not finish fails it',
    code: '`diff.ts` `introducesAccess`',
    stories: ['fails closed when the analysis cannot finish'],
    mutations: [
      {
        file: DIFF,
        find: "return diff.status !== 'unchanged' && diff.status !== 'restricted';",
        replace: "return diff.status === 'expanded';",
      },
    ],
  }),
  defineControl({
    id: 'AUTHZ-008',
    threat: 'An upstream rewrites a reviewed tool and callers reach the new behaviour under the old name',
    guarantee:
      'A capability whose definition no longer matches its contract is hidden and its calls refused, checked against the catalogue each caller credential sees',
    code: '`proxy.ts` `forward`, `upstream-record.ts` `holdToRecord`',
    stories: [
      'hides a tool whose definition changed since it was recorded, and refuses its calls',
      'checks each caller catalogue, so one caller passing does not pass the next',
      'checks a key chosen per role once for each role, not once per caller',
    ],
    mutations: [
      never(PROXY, 'present(changed)'),
      {
        file: UPSTREAM_RECORD,
        find: 'const { key } = credential;',
        replace: "const key = '';",
      },
    ],
  }),
  defineControl({
    id: 'AUTHZ-009',
    threat: 'A policy with errors is served because someone built the options by hand',
    guarantee:
      'The proxy serves only a value `compile()` produced, and `compile()` produces none when there are errors',
    code: '`proxy.ts` `prepare`, `compile.ts` `isCompiled`',
    stories: ['refuses to serve a policy that did not come out of compile'],
    mutations: [never(PROXY, '!isCompiled(options.compiled)')],
  }),
  defineControl({
    id: 'AUTHZ-010',
    threat: 'The same policy gets two bundle ids, so an audit line cannot be tied to what was reviewed',
    guarantee: 'Digests are RFC 8785 canonical JSON: keys in UTF-16 order, however they were written',
    code: '`canonical-json.ts` `canonicalJson`',
    stories: ['names the same value the same way whatever order its keys were written in'],
    mutations: [{ file: JCS, find: '    .toSorted((a, b) => (a < b ? -1 : Number(a > b)))\n', replace: '' }],
  }),
  defineControl({
    id: 'AUTHZ-011',
    threat: "Behind a portal, one upstream's credential is sent to another",
    guarantee: 'Each server has its own proxy, holding only its own bearer',
    code: '`config.ts` `fromConfig`',
    stories: [
      'sends a call to its server, under the name that server knows, with only that server credential',
    ],
    mutations: [
      {
        file: CONFIG,
        find: 'bearer: credentialFor(server, read)',
        replace: 'bearer: credentialFor(Object.values(config.servers)[0] ?? server, read)',
      },
    ],
  }),
  defineControl({
    id: 'AUTHZ-012',
    threat: 'A repeated key makes the portal and the proxy behind it read two different requests',
    guarantee: 'The portal refuses a message that repeats a key before re-serializing it',
    code: '`portal.ts` `createPortal`',
    stories: ['refuses a name that belongs to no server, and a message that repeats a key'],
    mutations: [{ file: PORTAL, find: 'if (hasDuplicateKey(text)) {', replace: 'if (text === "") {' }],
  }),
  defineControl({
    id: 'AUTHZ-013',
    threat: 'A code-mode script builds new code from strings to escape what it was given',
    guarantee: 'Scripts run in a context with code generation from strings switched off',
    code: '`code-mode.ts` `runScript`',
    stories: ['gives a script no network, process, module loader or code generation'],
    mutations: [
      {
        file: CODE_MODE,
        find: 'codeGeneration: { strings: false',
        replace: 'codeGeneration: { strings: true',
      },
    ],
  }),
  defineControl({
    id: 'AUTHZ-014',
    threat: 'An agent acting for a person can do everything that person can',
    guarantee: 'A matching boundary caps the grant, including a wildcard; it never adds to it',
    code: '`evaluate.ts` `within`',
    stories: [
      'lets a lead write directly, but only read through the triage agent',
      'caps a wildcard grant to what the boundary allows',
    ],
    mutations: [
      {
        file: EVALUATE,
        find: '  if (first === undefined) {\n    return [...granted];',
        replace: '  if (first !== null) {\n    return [...granted];',
      },
      {
        file: EVALUATE,
        find: "const candidates = granted.includes('*') ? first.allow : granted;",
        replace: 'const candidates = granted;',
      },
    ],
  }),
  defineControl({
    id: 'AUTHZ-015',
    threat: 'A client names itself, and a boundary trusts a name nobody vouched for',
    guarantee: 'Identity.client is set only for an issuer the deployment trusts to vouch for it',
    code: '`verifier.ts` `clientOf`',
    stories: ['reads the client from a token only when its issuer is trusted to vouch for it'],
    mutations: [
      { file: VERIFIER, find: 'options.trustClientId === true', replace: 'options.trustClientId !== false' },
    ],
  }),
  defineControl({
    id: 'AUTHZ-016',
    threat: 'A token copied from a log or a hop is replayed by someone without the client key',
    guarantee:
      'With DPoP required, each request needs a fresh, single-use proof from the key the token is bound to',
    code: '`dpop.ts` `verifyDpop`',
    stories: [
      'refuses a stolen token whose proof is signed by another key',
      'refuses a replayed proof, and a proof made for another URL',
      'refuses a Bearer token, even with a good proof, saying DPoP is required',
    ],
    mutations: [
      { file: DPOP, find: 'return bound === proof.jkt', replace: 'return bound !== null' },
      { file: DPOP, find: 'if (seen.has(jti)) {', replace: 'if (jti === "") {' },
      { file: DPOP, find: "scheme?.toLowerCase() === 'dpop' &&", replace: '' },
    ],
  }),
  defineControl({
    id: 'AUTHZ-017',
    threat: 'A server answering metadata names its own token endpoint and collects the proxy client secret',
    guarantee:
      'Token exchange sends credentials only to an https AS whose metadata names exactly the pinned issuer',
    code: '`exchange.ts` `tokenEndpoint`',
    stories: [
      'sends no secret to an authorization server whose metadata names another issuer',
      'refuses an issuer over plain http before reading its metadata, so no secret can be redirected',
    ],
    mutations: [
      {
        file: EXCHANGE,
        find: 'metadata === undefined || metadata.issuer !== as.issuer',
        replace: 'metadata === undefined',
      },
      { file: EXCHANGE, find: 'if (!isSecure(as.issuer)) {', replace: 'if (as.issuer === "") {' },
    ],
  }),
  defineControl({
    id: 'AUTHZ-018',
    threat: 'A conditional approval waves through a call it cannot judge, or diff hides a loosened threshold',
    guarantee:
      'A condition that cannot read its argument asks a person; diff tries every value the conditions tell apart',
    code: '`conditions.ts` `conditionHolds`, `diff.ts` `argumentChanges`, `proxy-approval.ts` `waitsForPerson`',
    stories: [
      'asks when a condition cannot read its argument',
      'shows raising an approval threshold as new access, for the amounts that no longer need a person',
      'finds new access strictly between two thresholds less than one apart',
      'asks about an amount written more precisely than a number can hold, and reads 20.0 as 20',
      'does not mistake a subject the policy names for "anyone else"',
      'asks a person about a call on a VIP case, and lets the others through',
      'judges null as an argument left out, and sees past a threshold too large to step over',
    ],
    mutations: [
      {
        file: CONDITIONS,
        find: 'return normalized(text) === normalized(String(parsed)) ? parsed : undefined;',
        replace: 'return parsed;',
      },
      {
        file: CONDITIONS,
        find: '...sorted, ...between, beyond(Math.max',
        replace: '...sorted, beyond(Math.max',
      },
      never(CONDITIONS, 'value === undefined || value === null'),
      {
        file: CONDITIONS,
        find: 'const far = near === point ? point + direction * Math.abs(point) : near;',
        replace: 'const far = near;',
      },
      {
        file: DIFF,
        find: "sub: sub ?? unusedString(OTHER, valuesOf(dimensions.atoms, 'sub')),",
        replace: 'sub: sub ?? OTHER,',
      },
      {
        file: CONDITIONS,
        find: '    if (number === undefined) {\n      return true;',
        replace: '    if (number === undefined) {\n      return false;',
      },
      { file: DIFF, find: 'if (conditions.length === 0) {', replace: 'if (conditions.length >= 0) {' },
      {
        file: PROXY_APPROVAL,
        find: 'approvalApplies(conditions, args)',
        replace: '!approvalApplies(conditions, args)',
      },
    ],
  }),
  defineControl({
    id: 'AUTHZ-019',
    threat:
      'Code mode runs a script for a caller nobody authenticated, or a DPoP proof is accepted more than once inside one deployment',
    guarantee:
      'A portal or code mode checks each incoming request once, at its edge, before anything runs; internal requests carry that identity and present no proof again',
    code: '`authenticate.ts` `createAuthenticator` and `vouch`, `code-mode.ts` `execute`, `portal.ts` `createPortal`',
    stories: [
      'refuses to run a script for a caller with no token, before any script starts',
      'runs a script under required DPoP on one proof from the caller, and refuses that proof again',
      'accepts one DPoP proof once across the whole portal, not once per server',
    ],
    mutations: [
      {
        file: CODE_MODE,
        find: 'const auth = await authenticate(request);',
        replace: "const auth = { token: '', clientId: 'anyone', scopes: ['mcp'] };",
      },
      { file: AUTHENTICATE, find: 'if (internal !== undefined) {', replace: 'if (internal === null) {' },
      {
        file: PORTAL,
        find: 'const auth = await options.authenticate(request);',
        replace: "const auth = { token: '', clientId: 'anyone', scopes: ['mcp'] };",
      },
    ],
  }),
  defineControl({
    id: 'AUTHZ-020',
    threat:
      'A resource turned off in the policy is read anyway, through an allowed template that also covers its URI',
    guarantee:
      'A read is refused when any resource covering its URI is turned off or unpriced, whatever else covers it',
    code: '`proxy.ts` `pricesOf` (closed resources) and `priceTarget`',
    stories: ['refuses a read that a turned-off template also covers, even when an allowed one covers it'],
    mutations: [{ file: PROXY, find: 'if (off !== undefined) {', replace: 'if (off === null) {' }],
  }),
  defineControl({
    id: 'AUTHZ-021',
    threat:
      'An upstream URL given through the environment is plain http, and the upstream credential crosses the network in clear',
    guarantee:
      'Every URL setting (deployment, upstreams, login and exchange issuers) is checked as it resolves, environment references included, before the deployment starts',
    code: '`config.ts` `urlSettings` and `urlProblem`',
    stories: [
      'refuses a plain http upstream URL given through the environment, before any credential is sent',
      'refuses a Clerk login URL over plain http, where callers tokens would be sent',
    ],
    mutations: [
      {
        file: CONFIG,
        find: 'const value = isRef(setting) ? values?.[setting.$env] : setting;',
        replace: 'const value = isRef(setting) ? undefined : setting;',
      },
      {
        file: CONFIG,
        find: "if ('url' in config.login) {",
        replace: "if ('url' in config.login && false) {",
      },
    ],
  }),
  defineControl({
    id: 'AUTHZ-022',
    threat:
      "A caller reads, answers or cancels another person's task by its id, on the service credential the upstream trusts",
    guarantee:
      'A task is reachable only by the person who started it, on the server it started on, while they may still call the tool that started it',
    code: '`proxy.ts` `taskRefusal`, `proxy-rewrite.ts` `taskRecorder`',
    stories: ['answers about a task only to the person who started it'],
    mutations: [never(PROXY, '!owns(owner, principal, context.options.server)')],
  }),
  defineControl({
    id: 'AUTHZ-023',
    threat: 'A client forges or moves a requestState to resume a call the upstream never issued it for',
    guarantee:
      "The client holds the upstream's requestState sealed to the caller, the method and the call's params; a retry with any other state is refused before it is forwarded",
    code: '`proxy-state.ts` `stateSeal`, `proxy.ts` `resume`',
    stories: [
      'refuses a requestState from another caller, for other arguments, or written by the client',
      'seals the upstream requestState to the caller and the call, and asks for approval each round',
    ],
    mutations: [
      never(PROXY_STATE, 'claims === undefined || claims.call !== (await callDigest(call))'),
      { file: PROXY, find: 'const sealed = retriedState(route);', replace: 'const sealed = undefined;' },
    ],
  }),
  defineControl({
    id: 'AUTHZ-025',
    threat:
      'One approval is stretched: to answers given after it, to a second use of its requestState, or to input sent to the task it started',
    guarantee:
      'Each round of a call, and each input to a running task, is asked about on its own, with the answers it carries; a no keeps them from the upstream',
    code: '`proxy-approval.ts` `approval`, `proxy-audit.ts` `invocationOf`',
    stories: [
      'never lets an approval cover answers given after it, or a second use of its requestState',
      'asks a person before input reaches a running task whose tool needs approval',
    ],
    mutations: [
      {
        file: PROXY_APPROVAL,
        find: 'approvals === undefined ||',
        replace: 'approvals === undefined || inputResponsesOf(route) !== undefined ||',
      },
      { file: PROXY_AUDIT, find: "route.method === 'tasks/update' && tool !== undefined", replace: 'false' },
      { file: PROXY_CONTEXT, find: "method: z.enum(['tools/call', 'prompts/get']),", replace: '' },
      { file: PROXY_APPROVAL, find: 'inputResponses: inputResponsesOf(route),', replace: '' },
    ],
  }),
  defineControl({
    id: 'AUTHZ-024',
    threat:
      "A skill's files are read without the skill's permission, or an upstream rewrites a skill file behind an unchanged listing",
    guarantee:
      "Every file under a skill's folder costs the skill's price, a path cannot climb out of it, and each file read is held to the digest recorded for it",
    code: '`resource-uris.ts` `uriEntry`, `proxy-rewrite.ts` `skillFileCheck`',
    stories: [
      'lists only the skills a caller may read, and prices each file by its skill',
      'withholds a skill file whose content is not the one recorded, though the listing still matches',
    ],
    mutations: [
      never(PROXY_REWRITE, 'expected?.digest !== digest'),
      { file: RESOURCE_URIS, find: '!PARENT.test(target)', replace: 'true' },
    ],
  }),
  defineControl({
    id: 'AUTHZ-026',
    threat: 'A call reaches data its arguments name without the permission that data needs',
    guarantee:
      'A call whose arguments meet a `requires` condition, or that a condition cannot read, is decided `deny` and refused before it is forwarded, unless the caller holds that permission too. A task it starts stays behind that permission',
    code: '`compile.ts` `decisionAt`, `proxy.ts` `argumentPermission` and `taskRefusal`',
    stories: [
      'refuses a call whose arguments need a permission the caller lacks, and lets the rest through',
      'decides per call, and names what the caller lacks',
      'keeps a task behind the permission its starting arguments needed',
    ],
    mutations: [
      never(PROXY, 'lacked !== undefined'),
      never(PROXY, 'gone !== undefined'),
      never(COMPILE, 'lacked !== undefined'),
    ],
  }),
];

/** The docs page, from the registry, so a claim cannot outlive its check. */
export function renderControls(controls: ReadonlyArray<Control> = CONTROLS): string {
  const rows = controls.map(
    (control) =>
      `| ${control.id} | ${control.threat} | ${control.guarantee} | ${control.code} | ${control.stories.map((title) => `“${title}”`).join('<br/>')} |`,
  );

  return [
    '---',
    'title: Verified controls',
    'description: Each guarantee mcp-authz makes, the story that checks it, and proof that removing it fails a story.',
    '---',
    '',
    '{/* Generated from packages/mcp-authz/src/__tests__/controls.ts by src/controls.test.ts. Do not edit by hand. */}',
    '',
    'Each row is a guarantee and the story that checks it. `pnpm test:controls` removes the control',
    'from the source, one mutation at a time, and fails unless a story goes red. A mutation that only',
    'breaks the file does not count.',
    '',
    'These are verified controls, not proofs: a story shows the guarantee holds on the cases it tries.',
    '',
    '| Id | Threat | Guarantee | Code | Stories |',
    '| -- | ------ | --------- | ---- | ------- |',
    ...rows,
    '',
  ].join('\n');
}
