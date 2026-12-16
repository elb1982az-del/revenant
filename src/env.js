import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const DEFAULT_ENV_PATH = fileURLToPath(new URL('../.env', import.meta.url));

function unquoteDouble(value) {
  return value
    .replace(/\\n/g, '\n')
    .replace(/\\r/g, '\r')
    .replace(/\\t/g, '\t')
    .replace(/\\"/g, '"')
    .replace(/\\\\/g, '\\');
}

/**
 * Parse KEY=VALUE lines from dotenv-style text. Comments and blank lines are
 * ignored. Never logs or returns values anywhere except the returned object.
 */
export function parseEnv(text) {
  const result = {};

  for (const rawLine of String(text).split(/\r?\n/)) {
    let line = rawLine.trim();
    if (line === '' || line.startsWith('#')) {
      continue;
    }
    if (line.startsWith('export ')) {
      line = line.slice(7).trim();
    }

    const equalsIndex = line.indexOf('=');
    if (equalsIndex <= 0) {
      continue;
    }

    const key = line.slice(0, equalsIndex).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      continue;
    }

    let value = line.slice(equalsIndex + 1).trim();

    if (value.startsWith('"') || value.startsWith("'")) {
      const quote = value[0];
      let closingIndex = -1;
      for (let index = 1; index < value.length; index += 1) {
        const char = value[index];
        if (quote === '"' && char === '\\') {
          index += 1;
          continue;
        }
        if (char === quote) {
          closingIndex = index;
          break;
        }
      }
      if (closingIndex > 0) {
        const inner = value.slice(1, closingIndex);
        value = quote === '"' ? unquoteDouble(inner) : inner;
      }
    } else {
      const commentIndex = value.search(/\s+#/);
      if (commentIndex >= 0) {
        value = value.slice(0, commentIndex).trim();
      }
    }

    result[key] = value;
  }

  return result;
}

/**
 * Load /opt/revenant/.env by default into env (process.env by default).
 * Existing environment values win; missing .env files are ignored.
 */
export function loadEnv(options = {}) {
  let envPath = DEFAULT_ENV_PATH;
  let env = process.env;
  let fsImpl = null;

  if (typeof options === 'string') {
    envPath = options;
  } else {
    envPath = options.envPath ?? options.filePath ?? options.path ?? DEFAULT_ENV_PATH;
    env = options.env ?? process.env;
    fsImpl = options.fs ?? options.fsImpl ?? null;
  }

  let text;
  try {
    text = fsImpl
      ? fsImpl.readFileSync(envPath, 'utf8')
      : readFileSync(envPath, 'utf8');
  } catch (error) {
    if (error && error.code === 'ENOENT') {
      return env;
    }
    throw error;
  }

  const parsed = parseEnv(text);
  for (const [key, value] of Object.entries(parsed)) {
    if (env[key] === undefined) {
      env[key] = value;
    }
  }

  return env;
}
