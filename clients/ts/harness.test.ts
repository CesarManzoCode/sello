import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { readSchedule, result, writeHistoryLine } from './harness.ts';
import type { HistoryLine } from './harness.ts';

test('readSchedule reads the program written by sello', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sello-harness-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'schedule.json');
  writeFileSync(path, JSON.stringify({
    url: 'http://127.0.0.1:9999', anon_key: 'anon', admin_key: 'admin',
    victim: { email: 'victim@gen.sello.test', password: 'p1' }, noise: { email: 'noise@gen.sello.test', password: 'p2' },
    new_password: 'p3',
    groups: [
      { wait_ms: 0, steps: [{ op: 1, client: 'c3', kind: 'login', phase: 'inicio', offset_ms: 0, token: { op: 0, returned: false }, session: 0, scope: '', noise_op: '' }] },
      { wait_ms: 12000, steps: [{ op: 2, client: 'c1', kind: 'refresh', phase: 'fuera-ventana', offset_ms: 7, token: { op: 1, returned: true }, session: 0, scope: '', noise_op: '' }] },
    ],
  }));
  const s = readSchedule(path);
  assert.equal(s.url, 'http://127.0.0.1:9999');
  assert.equal(s.victim.email, 'victim@gen.sello.test');
  assert.equal(s.groups.length, 2);
  assert.equal(s.groups[1]?.wait_ms, 12000);
  assert.deepEqual(s.groups[1]?.steps[0]?.token, { op: 1, returned: true });

  writeFileSync(path, '{"groups": 3}');
  assert.throws(() => readSchedule(path), /not a schedule/);
});

test('writeHistoryLine writes one line with every field of the contract', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sello-harness-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'history.jsonl');
  const line: HistoryLine = {
    op: 4, client: 'c2', kind: 'refresh', phase: 'concurrente', args: { refresh_token: 'rt-1' },
    t_invoke: '2026-11-28T12:00:00.000001Z', t_complete: '2026-11-28T12:00:00.020002Z', http: [7],
    result: { ok: true, status: 200, error_code: '', refresh_token: 'rt-2', session_id: 's-1', aal: 'aal1' },
  };
  writeHistoryLine(path, line);
  const text = readFileSync(path, 'utf8');
  assert.ok(text.endsWith('\n'));
  assert.equal(text.trimEnd().split('\n').length, 1);
  const got = JSON.parse(text);
  assert.deepEqual(Object.keys(got).sort(), ['args', 'client', 'http', 'kind', 'op', 'phase', 'result', 't_complete', 't_invoke']);
  assert.deepEqual(Object.keys(got.result).sort(), ['aal', 'error_code', 'ok', 'refresh_token', 'session_id', 'status']);
  assert.deepEqual(got, line);
});

test('the error code is read from both error formats of auth', () => {
  const body = JSON.stringify({ code: 'refresh_token_already_used', message: 'Invalid Refresh Token: Already Used' });
  assert.equal(result({ status: 400, body }).error_code, 'refresh_token_already_used');
  assert.equal(result({ status: 400, body: JSON.stringify({ code: 400, error_code: 'session_not_found', msg: 'x' }) }).error_code, 'session_not_found');
});
