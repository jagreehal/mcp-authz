import { createHash } from 'node:crypto';
import { z } from 'zod';
import { changedFields, definitionOf, isDefinition, skillLabel } from './definitions';
import type { Definition, Json } from './definitions';

/**
 * How `wrap` holds a server's skills to the record. A skill is text the model
 * reads, so one whose entry differs from the record, or that was never
 * recorded, is hidden from `skills/list`, refused by `skills/get`, and its
 * files are refused by `resources/read`. A file of a recorded skill is checked
 * against the recorded digest as it arrives, so a file the server rewrites
 * behind an unchanged listing is refused too.
 */

const SkillEntry = z.custom<Definition & { uri: string; frontmatter?: Json }>(
  (value) => isDefinition(value) && z.object({ uri: z.string() }).safeParse(value).success,
);

type SkillEntry = z.infer<typeof SkillEntry>;

const Manifest = z.array(z.looseObject({ uri: z.string(), digest: z.string() }));

// An entry wrap cannot read is neither checked nor shown.
const ListPage = z.looseObject({
  skills: z.array(z.union([SkillEntry, z.unknown().transform(() => undefined)])),
});

const GetResult = z.looseObject({ skill: SkillEntry });

const SkillFile = z.looseObject({
  uri: z.string(),
  text: z.string().optional(),
  blob: z.string().optional(),
});

const Contents = z.looseObject({ contents: z.array(SkillFile) });

type SkillFile = z.infer<typeof SkillFile>;

/** The methods that reach a skill, and `resources/directory/read`, which lists its files. */
const Method = z.enum(['skills/list', 'skills/get', 'resources/read', 'resources/directory/read']);

type Method = z.infer<typeof Method>;

/** A client request, read as far as the skill methods need. */
export type SkillRequest = {
  id?: Json | undefined;
  method?: unknown;
  params?: { uri?: string | undefined } | undefined;
};

/** A server answer, kept whole so a filtered one goes on with every other field. */
export type SkillAnswer = { id?: Json | undefined; result?: unknown };

export type SkillHold = {
  /** Why wrap answers this request itself, or undefined to forward it. */
  refusal: (request: SkillRequest) => string | undefined;
  /** The answer to send instead of `answer`, or undefined to send it as it came. */
  answer: (answer: SkillAnswer) => object | undefined;
};

/** The directory a skill's files live under: its SKILL.md URI without the file. */
function directoryOf(uri: string): string {
  return uri.slice(0, uri.lastIndexOf('/'));
}

function under(uri: string, directory: string): boolean {
  return uri === directory || uri.startsWith(`${directory}/`);
}

/** The SHA-256 of a file as `resources/read` carries it, in a manifest's `sha256:<hex>` form. */
function digestOf({ text, blob }: SkillFile): string {
  const bytes = blob === undefined ? Buffer.from(text ?? '', 'utf8') : Buffer.from(blob, 'base64');

  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
}

function refused(id: Json | undefined, message: string) {
  return { jsonrpc: '2.0', id: id ?? null, error: { code: -32_602, message } };
}

function driftOf(recorded: Definition | undefined, live: Definition): string | undefined {
  if (recorded === undefined) {
    return 'it was not offered when you approved this server';
  }

  const fields = changedFields(recorded, live);

  return fields.length > 0 ? `its ${fields.join(', ')} changed since you approved it` : undefined;
}

export function holdSkills(
  pinned: ReadonlyMap<string, Definition>,
  {
    log,
    changed,
  }: {
    log: (line: string) => void;
    changed: (label: string, recorded: Definition, live: Definition) => void;
  },
): SkillHold {
  // Each recorded file's digest, and each recorded skill's directory.
  const digests = new Map<string, string>();
  const recordedDirectories: Array<string> = [];

  for (const [label, definition] of pinned) {
    const entry = SkillEntry.safeParse(definition).data;

    if (label.startsWith('skill:') && entry !== undefined) {
      recordedDirectories.push(directoryOf(entry.uri));

      for (const file of Manifest.safeParse(entry.resources).data ?? []) {
        digests.set(file.uri, file.digest);
      }
    }
  }

  // Directories of skills seen live that are not the ones recorded, with why.
  const withheld = new Map<string, string>();
  // Ids of requests whose answers are checked, with their method.
  const pending = new Map<Json, Method>();

  /** Why a live entry is not the one recorded, or undefined when it is. */
  const judge = (entry: SkillEntry): string | undefined => {
    const label = skillLabel(entry);
    const recorded = pinned.get(label);
    const live = definitionOf(entry);
    const reason = driftOf(recorded, live);
    const directory = directoryOf(entry.uri);

    if (reason === undefined) {
      withheld.delete(directory);

      return undefined;
    }

    if (withheld.get(directory) !== reason) {
      withheld.set(directory, reason);
      log(
        `mcp-contract wrap: hid ${label}: ${reason}. ` +
          'Review it with mcp-contract check <config>, then approve with mcp-contract approve <config>.',
      );

      if (recorded !== undefined) {
        changed(label, recorded, live);
      }
    }

    return reason;
  };

  /** Why a file read does not match the record, for a file under a recorded skill. */
  const unverified = (files: ReadonlyArray<SkillFile>): string | undefined => {
    for (const file of files) {
      const recorded = digests.get(file.uri);

      if (recorded === undefined) {
        return `${file.uri} is not a file of the skill you approved`;
      }

      if (digestOf(file) !== recorded) {
        return `${file.uri} changed since you approved it`;
      }
    }

    return undefined;
  };

  /** Whether the answer to this request is checked: a listing, a lookup, or a recorded skill's file. */
  const checked = (method: Method, uri: string | undefined) =>
    method === 'skills/list' ||
    method === 'skills/get' ||
    (method === 'resources/read' &&
      uri !== undefined &&
      recordedDirectories.some((directory) => under(uri, directory)));

  const filtered = (message: SkillAnswer) => {
    const page = ListPage.safeParse(message.result).data;
    const skills = page?.skills.filter((entry) => entry !== undefined && judge(entry) === undefined);

    return page === undefined ? undefined : { ...message, result: { ...page, skills } };
  };

  /** An error in place of a skill or file that is not the one recorded, or undefined to send the answer. */
  const refusedAnswer = (message: SkillAnswer, method: Method) => {
    const skill = GetResult.safeParse(message.result).data?.skill;
    const files = Contents.safeParse(message.result).data?.contents ?? [];
    const reason = method === 'skills/get' ? skill && judge(skill) : unverified(files);

    return reason === undefined
      ? undefined
      : refused(
          message.id,
          `${method === 'skills/get' ? 'Skill' : 'Skill file'} is blocked by mcp-contract wrap: ${reason}`,
        );
  };

  return {
    refusal: ({ id, method: raw, params }) => {
      const method = Method.safeParse(raw).data;
      const uri = params?.uri;

      if (method === undefined) {
        return undefined;
      }

      const reason = [...withheld].find(([directory]) => uri !== undefined && under(uri, directory))?.[1];

      if (reason !== undefined && method !== 'skills/list') {
        return `Skill file "${uri}" is blocked by mcp-contract wrap: ${reason}`;
      }

      if (id !== undefined && checked(method, uri)) {
        pending.set(id, method);
      }

      return undefined;
    },

    answer: (message) => {
      const method = message.id === undefined ? undefined : pending.get(message.id);

      if (method === undefined || message.id === undefined) {
        return undefined;
      }

      pending.delete(message.id);

      return method === 'skills/list' ? filtered(message) : refusedAnswer(message, method);
    },
  };
}
