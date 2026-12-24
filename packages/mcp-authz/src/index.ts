export { discoverOAuth, type DiscoverOptions } from './discovery';
export { gate, type GateOptions, type PermissionMap } from './gate';

export {
  createMcpFetch,
  type AuthorizationDecisionEvent,
  type AuthorizationDecisionSink,
  type McpFetchOptions,
} from './handler';

export { AccessDeniedError, type DenialReason, type Identity } from './identity';

export {
  definePolicy,
  definePermissions,
  parsePolicy,
  createPrincipal,
  reconcile,
  type Explanation,
  type Match,
  type MatchedRule,
  type PermissionOf,
  type PermissionCatalog,
  type Policy,
  type PolicySpec,
  type Principal,
  type Rule,
  type Boundary,
  type CapabilityEntry,
} from './policy';

export {
  scopesFromMcpHeaders,
  scopesForCapability,
  decodeMcpNameHeader,
  type CapabilityScopeMap,
  type ScopeRequirement,
  type ToolScopeMap,
} from './scopes';

export type { TrustedMcpRoute } from './routing';

export {
  authz,
  ApprovalRefusedError,
  type ApprovalDecision,
  type ApprovalRefusal,
  type ApprovalRequest,
  type ApprovalSink,
  type AuditEvent,
  type AuditDeliveryFailure,
  type AuditErrorSink,
  type AuditSink,
  type Capability,
  type Definition,
  type PromptConfig,
  type ResourceConfig,
  type ServerOptions,
  type ToolConfig,
} from './tools';

export { identityFromAuth, jwksVerifier, type VerifierOptions } from './verifier';

export {
  compile,
  compileOrThrow,
  decisionAt,
  isCompiled,
  type CompiledCapability,
  type CompiledPolicy,
  type CompiledServer,
  type CompileResult,
  type Contract,
  type Contracts,
  type Decision,
  type Diagnostic,
  type MatrixRow,
  type Provenance,
} from './compile';

export { canonicalJson, digestOf } from './canonical-json';
export { composePolicies } from './compose';
export type { PolicyModule } from './compose';
export { createPortal } from './portal';
export { SEPARATOR } from './portal-wire';
export { EXECUTE, runScript, withCodeMode } from './code-mode';
export type { Authenticate } from './authenticate';
export { approvalApplies, argumentWitnesses, conditionHolds } from './conditions';
export type { ArgumentWitness, Arguments, Condition } from './conditions';
export { DPOP_ALGORITHMS, memoryReplayCache, verifyDpop } from './dpop';
export type { DpopOptions, ReplayCache } from './dpop';
export { tokenExchange } from './exchange';
export type { ClientCredentials, TokenExchangeOptions } from './exchange';
export type { Caller } from './upstream';
export type { CodeModeOptions, ScriptOutcome, ToolCaller } from './code-mode';
export type { PortalOptions } from './portal';
export { diffPolicy, enumerateIdentityClasses, introducesAccess } from './diff';
export type { AccessChange, AccessDiff, DiffOptions, IdentityClass } from './diff';
export { DIFF_LIMITS, describeWitness, formatDiff } from './diff-report';
export type { DiffFormat, DiffReport } from './diff-report';
export { runPolicyTests, splitCapability } from './policy-tests';
export type { PolicyTest, PolicyTestFailure, PolicyTestResult } from './policy-tests';

export { POLICY_DOCUMENT, POLICY_SCHEMA_URL, policyJsonSchema } from './policy-schema';
