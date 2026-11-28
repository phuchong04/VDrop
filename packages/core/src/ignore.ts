import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

export interface IgnoreMatcher {
  (relativePosixPath: string): boolean;
}

const DEFAULT_IGNORED_SEGMENTS = new Set(['.git']);

function globPatternToRegex(pattern: string): RegExp {
  const clean = pattern.replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/+$/, '');
  const escaped = clean
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '::DOUBLE_STAR::')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]')
    .replace(/::DOUBLE_STAR::/g, '.*');
  return new RegExp(`(^|/)${escaped}(/|$)`);
}

/**
 * Loads `.vdropignore` from `rootDir` (if present) and combines it with
 * built-in partial-transfer and `.git` guards.
 */
export async function loadIgnoreMatcher(rootDir: string): Promise<IgnoreMatcher> {
  const regexes: RegExp[] = [];

  try {
    const raw = await readFile(join(rootDir, '.vdropignore'), 'utf8');
    for (const rawLine of raw.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      regexes.push(globPatternToRegex(line));
    }
  } catch {
    // No .vdropignore present
  }

  return (relPosixPath: string): boolean => {
    const normalized = relPosixPath.replace(/\\/g, '/').replace(/^\/+/, '');
    if (!normalized) return false;
    if (normalized.endsWith('.vdrop.part') || normalized.endsWith('.vdrop.part.staging')) {
      return true;
    }
    const segments = normalized.split('/');
    for (const seg of segments) {
      if (DEFAULT_IGNORED_SEGMENTS.has(seg)) {
        return true;
      }
    }
    for (const re of regexes) {
      if (re.test(normalized)) {
        return true;
      }
    }
    return false;
  };
}
