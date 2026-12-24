import { z } from 'zod';
import type { Principal } from './policy';
import type { RequestBody } from './routing';

/** Who started a task, on which server, through which tool. */
export type TaskOwner = {
  server: string;
  issuer: string;
  sub: string;
  tool: string;
  /** The further permissions the starting call's arguments needed, which its owner must still hold. */
  requires?: ReadonlyArray<string>;
};

/**
 * Where a proxy keeps who started each task. A task outlives the call that
 * started it, so every later request about it is checked against this record.
 * Give every instance of a proxy the same store, so any of them can answer.
 */
export type TaskStore = {
  get(taskId: string): Promise<TaskOwner | undefined>;
  set(taskId: string, owner: TaskOwner, ttlMs: number): Promise<void>;
};

/** How long a task is kept when the upstream gives no `ttlMs`, and the most any task is kept. */
const DEFAULT_TTL_MS = 60 * 60 * 1000;
const MAX_TTL_MS = 24 * 60 * 60 * 1000;

/** The most tasks one in-memory store holds; the oldest goes first. */
const MAX_TASKS = 10_000;

/** One process's tasks, for a proxy that runs as a single instance. */
export function memoryTaskStore(): TaskStore {
  const tasks = new Map<string, { owner: TaskOwner; until: number }>();

  return {
    get(taskId) {
      const held = tasks.get(taskId);

      if (held !== undefined && held.until <= Date.now()) {
        tasks.delete(taskId);
      }

      return Promise.resolve(held !== undefined && held.until > Date.now() ? held.owner : undefined);
    },
    set(taskId, owner, ttlMs) {
      if (tasks.size >= MAX_TASKS) {
        tasks.delete(tasks.keys().next().value ?? '');
      }

      tasks.set(taskId, { owner, until: Date.now() + ttlMs });

      return Promise.resolve();
    },
  };
}

/** A `tools/call` result that started a task, read with how long to keep it. */
export const STARTED_TASK = z
  .object({ resultType: z.literal('task'), taskId: z.string().min(1), ttlMs: z.number().nullish() })
  .transform(({ taskId, ttlMs }) => ({
    taskId,
    ttlMs: Math.min(Math.max(ttlMs ?? DEFAULT_TTL_MS, 0), MAX_TTL_MS),
  }));

/** Whether this principal started the task on this server. */
export function owns(
  owner: TaskOwner | undefined,
  principal: Pick<Principal, 'issuer' | 'sub'>,
  server: string,
): owner is TaskOwner {
  return (
    owner !== undefined &&
    owner.server === server &&
    owner.issuer === principal.issuer &&
    owner.sub === principal.sub
  );
}

const LISTEN_TASKS = z.object({
  params: z.object({ notifications: z.object({ taskIds: z.unknown().optional() }) }),
});

/** The task ids a `subscriptions/listen` asks to hear about, or `undefined` when they are not a list of strings. */
export function listenedTasks(body: RequestBody): Array<string> | undefined {
  const listen = LISTEN_TASKS.safeParse(body);
  const requested = listen.success ? listen.data.params.notifications.taskIds : undefined;

  return requested === undefined ? [] : z.array(z.string()).safeParse(requested).data;
}
