import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import {
  canonical,
  changedFields,
  definitionChanged,
  definitionOf,
  INSTRUCTIONS,
  instructionsChanged,
  isJson,
  listCatalogue,
} from 'mcp-contract';
import type { Definition, ListedItem, SecurityReport } from 'mcp-contract';
import { deadlineAfter, upstreamSignal } from './upstream';
import type { UpstreamConfig, UpstreamCredential } from './upstream';
import { warn } from './warn';

/**
 * An upstream held to the definitions recorded when its permission map was
 * approved.
 *
 * Every capability starts unchecked. A listing that passes through the proxy
 * checks what it carries, and an invocation of anything not checked recently
 * makes the proxy list the upstream itself first, because a client may call
 * without listing, or from a catalogue it cached before the upstream changed.
 * A capability is only ever called after its live definition matched.
 */
export type UpstreamRecord = {
  /**
   * Whether a listed item matches its record, noting the answer for the
   * credential the listing was made with. Unrecorded items pass: pricing decides those.
   */
  matches(label: string, item: ListedItem, credential: UpstreamCredential): boolean;
  /**
   * Why these labels may not be invoked, or `undefined` when each is recorded, checked and unchanged.
   * A listing to check them is made with `credential`, the one the call goes on.
   */
  refuse(labels: ReadonlyArray<string>, credential: UpstreamCredential): Promise<string | undefined>;
  /** The instructions to pass on: the live ones when they match the record, otherwise none. */
  instructions<T>(live: T): T | undefined;
};

// How long a checked definition stays trusted before a call checks it again.
const FRESH_MS = 60_000;

// The most credentials whose checks are held at once; the oldest goes first.
const MAX_VIEWS = 1000;

/** What one upstream credential has been shown: when each label last matched, what changed, the listing under way. */
type View = {
  checkedAt: Map<string, number>;
  changed: Map<string, Array<string>>;
  listing?: Promise<void>;
};

export function holdToRecord(
  definitions: ReadonlyMap<string, Definition>,
  upstream: Pick<UpstreamConfig, 'url' | 'fetch' | 'timeoutMs'>,
  {
    report,
    list = (bearer) => listUpstream(upstream, bearer),
  }: { report: SecurityReport; list?: (bearer: string) => Promise<Map<string, Definition>> },
): UpstreamRecord {
  // Each upstream credential can be shown a different catalogue, so what one
  // credential's listing proved says nothing about another's.
  const views = new Map<string, View>();

  const viewOf = (credential: UpstreamCredential): View => {
    const { key } = credential;
    let view = views.get(key);

    if (view === undefined) {
      if (views.size >= MAX_VIEWS) {
        views.delete(views.keys().next().value ?? '');
      }

      view = { checkedAt: new Map(), changed: new Map() };
      views.set(key, view);
    }

    return view;
  };

  // Each live definition is reported once, so a listing repeated or alternated does not flood.
  const announced = new Set<string>();
  const MAX_ANNOUNCED = 1000;

  const fresh = ({ checkedAt }: View, label: string) =>
    Date.now() - (checkedAt.get(label) ?? -Infinity) < FRESH_MS;

  const matches = (label: string, item: ListedItem, credential: UpstreamCredential): boolean => {
    const recorded = definitions.get(label);
    const { checkedAt, changed } = viewOf(credential);

    if (recorded === undefined) {
      return true;
    }

    const live = definitionOf(item);
    const fields = changedFields(recorded, live);

    if (fields.length === 0) {
      changed.delete(label);
      checkedAt.set(label, Date.now());

      return true;
    }

    const key = JSON.stringify([label, canonical(live)]);

    if (!announced.has(key)) {
      // An upstream that sends endless variants must not grow this without limit.
      if (announced.size >= MAX_ANNOUNCED) {
        announced.clear();
      }

      announced.add(key);
      warn(
        `mcp-authz proxy: hid ${label}: its ${fields.join(', ')} changed since it was recorded. ` +
          'Review with mcp-contract check <server>.jsonc, then mcp-contract approve it to record the change.',
      );
      report(definitionChanged(label, { recorded, live }));
    }

    changed.set(label, fields);
    checkedAt.delete(label);

    return false;
  };

  // One listing at a time per credential, however many calls are waiting on it.
  const relist = (view: View, credential: UpstreamCredential) =>
    (view.listing ??= list(credential.bearer)
      .then((listed) => {
        for (const [label, item] of listed) {
          if (label !== INSTRUCTIONS) {
            matches(label, item, credential);
          }
        }
      })
      .finally(() => (view.listing = undefined)));

  let warnedInstructions: unknown;

  return {
    matches,
    async refuse(labels, credential) {
      const recorded = labels.filter((label) => definitions.has(label));
      const view = viewOf(credential);

      if (recorded.some((label) => !view.changed.has(label) && !fresh(view, label))) {
        try {
          await relist(view, credential);
        } catch (error) {
          const reason = error instanceof Error ? error.message : String(error);

          return `the upstream's catalogue could not be read to check it (${reason})`;
        }
      }

      for (const label of recorded) {
        const fields = view.changed.get(label);

        if (fields) {
          return `'${label}', whose ${fields.join(', ')} changed since it was recorded`;
        }

        if (!fresh(view, label)) {
          return `'${label}', which the upstream no longer lists`;
        }
      }

      return undefined;
    },
    instructions(live) {
      if (live === undefined || live === definitions.get(INSTRUCTIONS)?.instructions) {
        return live;
      }

      if (warnedInstructions !== live) {
        warnedInstructions = live;
        warn(
          "mcp-authz proxy: removed the upstream's instructions: they differ from the recorded ones. " +
            'Review with mcp-contract check <server>.jsonc, then mcp-contract approve it to record the change.',
        );
        report(
          instructionsChanged(definitions.get(INSTRUCTIONS), { instructions: isJson(live) ? live : null }),
        );
      }

      return undefined;
    },
  };
}

/** The upstream's catalogue, read with `bearer` as a 2026-07-28 client. */
async function listUpstream(
  upstream: Pick<UpstreamConfig, 'url' | 'fetch' | 'timeoutMs'>,
  bearer: string,
): Promise<Map<string, Definition>> {
  const fetchFn = upstream.fetch ?? fetch;

  const transport = new StreamableHTTPClientTransport(new URL(upstream.url), {
    // The proxy's own listing is held to the same deadline as a forwarded call.
    fetch: (input: string | URL, init?: RequestInit) => {
      const signal = upstreamSignal(init?.signal ?? undefined, deadlineAfter(upstream.timeoutMs));

      const deadlined: RequestInit = { ...init };

      if (signal !== undefined) {
        deadlined.signal = signal;
      }

      return fetchFn(input, deadlined);
    },
    authProvider: { token: () => Promise.resolve(bearer) },
  });

  const client = new Client(
    { name: 'mcp-authz-proxy', version: '1.0.0' },
    { versionNegotiation: { mode: { pin: '2026-07-28' } } },
  );

  try {
    return await listCatalogue(client, transport);
  } finally {
    await client.close();
  }
}
