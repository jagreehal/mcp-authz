import { PARSED_OBJECT } from 'mcp-contract';
import { approvalApplies } from './conditions';
import type { TrustedMcpRoute } from './routing';
import { askApproval } from './tools';
import type { ApprovalRefusal } from './tools';
import { coveringResources } from './resource-uris';
import { argumentsOf, inputResponsesOf, now } from './proxy-context';
import type { Approvals, Audited, ProxyContext, ProxyResourceIndex } from './proxy-context';
import { isAuditedMethod } from './proxy-audit';

/** A call that needed a person and did not get a yes: the code a client acts on, and the text it shows. */
type Refused = { refusal: ApprovalRefusal; message: string };

/**
 * Why no person said yes to this call, or `undefined` when it needs no one or
 * someone said yes. `audited` names the call for the person, and carries who
 * answered into its audit record.
 */
export async function approval<P extends string>(
  route: TrustedMcpRoute,
  audited: Audited | undefined,
  context: ProxyContext<P>,
): Promise<Refused | undefined> {
  const { approvals } = context;

  if (
    approvals === undefined ||
    audited === undefined ||
    approvalNeeded(route, approvals, context.resources) === undefined
  ) {
    return undefined;
  }

  return approve(audited, route, approvals);
}

/** The label whose price asks for a person, when this invocation reaches one. */
function approvalNeeded<P extends string>(
  route: TrustedMcpRoute,
  approvals: Approvals,
  resources: ProxyResourceIndex<P>,
): string | undefined {
  const { name } = route;

  if (!isAuditedMethod(route.method) || name === undefined || name === '') {
    return undefined;
  }

  if (route.method === 'resources/read') {
    return coveringResources(resources, name).find((entry) => approvals.labels.has(entry.label))?.label;
  }

  const label = route.method === 'tools/call' ? name : `prompt:${name}`;

  return waitsForPerson(label, route, approvals) ? label : undefined;
}

/**
 * Whether this call, with its own arguments, waits for a person. A call whose
 * arguments meet no condition goes straight through; one the conditions
 * cannot read waits.
 */
function waitsForPerson(label: string, route: TrustedMcpRoute, approvals: Approvals): boolean {
  if (!approvals.labels.has(label)) {
    return false;
  }

  const conditions = approvals.labels.get(label);
  const args = PARSED_OBJECT.safeParse(argumentsOf(route)).data;

  return conditions === undefined || approvalApplies(conditions, args);
}

/**
 * Ask a person about this one call, with its own arguments and answers, inside the request:
 * the yes can only ever apply to the call it was asked about. Returns why it is
 * a no, or nothing once someone has said yes.
 */
async function approve(
  audited: Audited,
  route: TrustedMcpRoute,
  approvals: Approvals,
): Promise<Refused | undefined> {
  const answer = await askApproval(
    () =>
      approvals.ask({
        issuer: audited.issuer,
        sub: audited.sub,
        email: audited.email,
        kind: audited.kind === 'operation' ? 'tool' : audited.kind,
        name: audited.name,
        permission: audited.permission,
        arguments: argumentsOf(route),
        inputResponses: inputResponsesOf(route),
        resource: audited.resource,
        at: now(),
      }),
    approvals.timeoutMs,
  );

  if (!answer.approved) {
    if (answer.by !== undefined) {
      audited.approvedBy = answer.by;
    }

    return { refusal: answer.refusal, message: `${audited.name} was not approved: ${answer.reason}` };
  }

  audited.approvedBy = answer.by;

  return undefined;
}
