import { parseVerbatim, PARSED_OBJECT } from 'mcp-contract';
import type { ParsedJson } from 'mcp-contract';
import type { AuthInfo } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { vouch } from './authenticate';

/**
 * How the portal, and code mode in front of it, read and write the messages
 * they pass on: one encoding of names, one way of reading an answer.
 */

/** Joins a server's name to a capability's: server names never hold `__`, so the first one splits them. */
export const SEPARATOR = '__';

export const MESSAGE = PARSED_OBJECT;

export type Message = z.infer<typeof MESSAGE>;

/** An incoming request, and who the edge authenticated it as. */
export type Edge = { request: Request; auth: AuthInfo };

const METHOD = z.object({ method: z.string() }).loose();
const ERROR = z.object({ error: z.object({ message: z.string() }).loose() }).loose();

/** Text as verbatim JSON, or `undefined` when it is not JSON. */
export function parsed(text: string): ParsedJson | undefined {
  try {
    return parseVerbatim(text);
  } catch {
    return undefined;
  }
}

/** Printable ASCII goes as written; anything else in the base64 form the 2026 transport defines. */
function nameHeader(name: string): string {
  return /^[\u0021-\u007E](?:[\u0020-\u007E]*[\u0021-\u007E])?$/u.test(name)
    ? name
    : `=?base64?${btoa(String.fromCodePoint(...new TextEncoder().encode(name)))}?=`;
}

/**
 * The incoming request again, carrying `body` instead, with its routing
 * headers naming what `body` does, and vouched for as the edge's caller so
 * the caller's one DPoP proof is never presented twice.
 */
export function forwarded(edge: Edge, body: Message, name?: string): Request {
  const headers = new Headers(edge.request.headers);
  const method = METHOD.safeParse(body).data?.method;

  if (method !== undefined) {
    headers.set('mcp-method', method);
  }

  if (name === undefined) {
    headers.delete('mcp-name');
  } else {
    headers.set('mcp-name', nameHeader(name));
  }

  headers.delete('content-length');

  return vouch(
    new Request(edge.request.url, { method: 'POST', headers, body: JSON.stringify(body) }),
    edge.auth,
  );
}

/** The result in a response, whether it came as JSON or as one event of a stream, or the error it carried. */
export async function answerOf(response: Response): Promise<{ result?: ParsedJson; error?: string }> {
  const text = await response.text();

  const candidates = (response.headers.get('content-type') ?? '').includes('text/event-stream')
    ? text.split(/\r\n|\r|\n/u).flatMap((line) => (line.startsWith('data:') ? [line.slice(5).trim()] : []))
    : [text];

  for (const candidate of candidates) {
    const message = MESSAGE.safeParse(parsed(candidate)).data;

    if (message?.['result'] !== undefined) {
      return { result: message['result'] };
    }

    const failed = ERROR.safeParse(message).data;

    if (failed !== undefined) {
      return { error: failed.error.message };
    }
  }

  return { error: `answered ${response.status}` };
}

/** `payments__list_clients` as the server `payments` and the name `list_clients`; no server when it has no separator. */
export function splitWire(wire: string): { server: string; name: string } {
  const split = wire.indexOf(SEPARATOR);

  return split > 0
    ? { server: wire.slice(0, split), name: wire.slice(split + SEPARATOR.length) }
    : { server: '', name: wire };
}
