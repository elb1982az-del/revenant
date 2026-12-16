import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { parseEnv, loadEnv } from '../src/env.js';

test('parseEnv parses KEY=VALUE lines, comments, quotes, and export', () => {
  const parsed = parseEnv([
    '# comment line',
    '',
    'KEY_ONE=value-one',
    'KEY_TWO = "value two" # trailing comment',
    "KEY_THREE='single value'",
    'export KEY_FOUR=value-four',
    'KEY_FIVE=value#notcomment',
    'KEY_SIX=value # inline comment',
    'not a valid line'
  ].join('\n'));

  assert.equal(parsed.KEY_ONE, 'value-one');
  assert.equal(parsed.KEY_TWO, 'value two');
  assert.equal(parsed.KEY_THREE, 'single value');
  assert.equal(parsed.KEY_FOUR, 'value-four');
  assert.equal(parsed.KEY_FIVE, 'value#notcomment');
  assert.equal(parsed.KEY_SIX, 'value');
  assert.equal(parsed['not a valid line'], undefined);
});

test('loadEnv loads .env values while existing environment wins and missing file is ignored', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-env-'));
  const envPath = path.join(dir, '.env');
  await writeFile(
    envPath,
    [
      '# synthetic test values',
      'DEEPSEEK_API_KEY=file-key-value',
      'DEEPSEEK_MODEL=file-model',
      'NEW_VALUE=from-file'
    ].join('\n'),
    'utf8'
  );

  const env = { DEEPSEEK_API_KEY: 'existing-key-value' };
  const loaded = loadEnv({ filePath: envPath, env });
  assert.equal(loaded, env);
  assert.equal(env.DEEPSEEK_API_KEY, 'existing-key-value');
  assert.equal(env.DEEPSEEK_MODEL, 'file-model');
  assert.equal(env.NEW_VALUE, 'from-file');

  const missingEnv = {};
  loadEnv({ filePath: path.join(dir, 'does-not-exist.env'), env: missingEnv });
  assert.deepEqual(missingEnv, {});
});
