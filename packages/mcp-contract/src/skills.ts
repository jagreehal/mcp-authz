import { cpSync, existsSync, mkdirSync, readdirSync, realpathSync, symlinkSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';

/**
 * The agent skills shipped in the package's `skills/`, linked into a project
 * so an agent there knows how to use mcp-contract. One directory per skill, each
 * with a SKILL.md.
 */

/** `skills/` beside `dist/` (or `src/`, run from source). */
export function packagedSkillsDir(): string {
  return resolve(import.meta.dirname, '..', 'skills');
}

/**
 * Link each packaged skill into `dir`, leaving anything already there alone.
 * A relative symlink keeps a skill current across upgrades; where symlinks are
 * not allowed (Windows without developer mode) the directory is copied.
 */
export type Installed = { dir: string; installed: Array<string>; skipped: Array<string> };

export function installSkills(dir: string, source = packagedSkillsDir()): Installed {
  const target = resolve(dir);

  const names = readdirSync(source, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && existsSync(join(source, entry.name, 'SKILL.md')))
    .map((entry) => entry.name)
    .toSorted();

  const installed: Array<string> = [];
  const skipped: Array<string> = [];

  mkdirSync(target, { recursive: true });

  for (const name of names) {
    const path = join(target, name);

    if (existsSync(path)) {
      skipped.push(name);
      continue;
    }

    // From real paths, so a symlinked ancestor (macOS's /var) cannot bend the link.
    try {
      symlinkSync(relative(realpathSync(target), realpathSync(join(source, name))), path, 'dir');
    } catch {
      cpSync(join(source, name), path, { recursive: true });
    }

    installed.push(name);
  }

  return { dir: target, installed, skipped };
}
