/** A string none of these values is, so it stands for "anything else". */
export function unusedString(base: string, taken: ReadonlyArray<unknown>): string {
  let value = base;

  while (taken.includes(value)) {
    value += '-else';
  }

  return value;
}
