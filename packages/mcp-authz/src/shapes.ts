import { z } from 'zod';

/** The checks a policy document and an identity are both held to. */

export const nonEmpty = z.string().min(1);

/** Any non-null, non-array object, whatever its prototype. */
export const anObject = z.looseObject({});

export const anArray = z.array(z.unknown());

export function rejectUnknownFields(
  keys: ReadonlyArray<string>,
  allowed: ReadonlyArray<string>,
  subject: string,
): void {
  const unknown = keys.find((key) => !allowed.includes(key));

  if (unknown !== undefined) {
    throw new Error(`${subject} has unknown field '${unknown}'.`);
  }
}
