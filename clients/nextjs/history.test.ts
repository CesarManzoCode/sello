import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { recordingFetch, result } from './history.ts';

test('the history line of a refresh has every field of the contract', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sello-nextjs-'));
  const realFetch = globalThis.fetch;
  process.env.SELLO_HISTORY_DIR = dir;
  t.after(() => {
    globalThis.fetch = realFetch;
    rmSync(dir, { recursive: true, force: true });
  });
  const claims = Buffer.from(JSON.stringify({ session_id: 's-1', aal: 'aal1' })).toString('base64url');
  let sentTo = '';
  globalThis.fetch = async (input) => {
    sentTo = String(input);
    return new Response(JSON.stringify({ access_token: `h.${claims}.sig`, refresh_token: 'rt-2' }), { status: 200 });
  };

  const res = await recordingFetch('middleware')('http://auth.sello.test:9999/auth/v1/token?grant_type=refresh_token', {
    method: 'POST', body: JSON.stringify({ refresh_token: 'rt-1' }),
  });
  assert.equal(res.status, 200);
  assert.equal(sentTo, 'http://auth.sello.test:9999/token?grant_type=refresh_token');

  const text = readFileSync(join(dir, 'history.jsonl'), 'utf8');
  assert.ok(text.endsWith('\n'));
  assert.equal(text.trimEnd().split('\n').length, 1);
  const got = JSON.parse(text);
  assert.deepEqual(Object.keys(got).sort(), ['args', 'client', 'http', 'kind', 'op', 'phase', 'result', 't_complete', 't_invoke']);
  assert.deepEqual(Object.keys(got.result).sort(), ['aal', 'error_code', 'ok', 'refresh_token', 'session_id', 'status']);
  assert.equal(got.client, 'middleware');
  assert.equal(got.kind, 'refresh');
  assert.deepEqual(got.args, { refresh_token: 'rt-1' });
  assert.deepEqual(got.result, { ok: true, status: 200, error_code: '', refresh_token: 'rt-2', session_id: 's-1', aal: 'aal1' });
  assert.match(got.t_invoke, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$/);
  assert.ok(got.t_complete >= got.t_invoke);
  const http = JSON.parse(readFileSync(join(dir, 'http.jsonl'), 'utf8'));
  assert.deepEqual(got.http, [http.id]);
});

test('the error code is read from both error formats of auth', () => {
  const body = JSON.stringify({ code: 'refresh_token_already_used', message: 'Invalid Refresh Token: Already Used' });
  assert.equal(result(400, body).error_code, 'refresh_token_already_used');
  assert.equal(result(400, JSON.stringify({ code: 400, error_code: 'session_not_found', msg: 'x' })).error_code, 'session_not_found');
});
