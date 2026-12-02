// harness executes a schedule.json written by sello (the program that the Go
// generator builds from the seed) with @supabase/supabase-js and writes
// history.jsonl and http.jsonl in the format of the contract (§5), so that
// sello judges it with the same checker as the raw client.
//
// Usage: node harness.ts <schedule.json> <run-dir>
//
// The result of every operation is read from its last HTTP response, as the
// raw client does, and not from what supabase-js returns: signOut, for
// instance, reports success when the server answers 401, 403 or 404.
import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { createClient } from '@supabase/supabase-js';

export interface Ref {
  op: number;
  returned: boolean;
}

export interface Step {
  op: number;
  client: string;
  kind: string;
  phase: string;
  offset_ms: number;
  token: Ref;
  session: number;
  scope: string;
  noise_op: string;
}

export interface Group {
  wait_ms: number;
  steps: Step[];
}

export interface User {
  email: string;
  password: string;
}

export interface Schedule {
  url: string;
  anon_key: string;
  admin_key: string;
  victim: User;
  noise: User;
  new_password: string;
  groups: Group[];
}

export interface Result {
  ok: boolean;
  status: number;
  error_code: string;
  refresh_token: string;
  session_id: string;
  aal: string;
}

export interface HistoryLine {
  op: number;
  client: string;
  kind: string;
  phase: string;
  args: Record<string, string>;
  t_invoke: string;
  t_complete: string;
  http: number[];
  result: Result;
}

type Client = ReturnType<typeof createClient>;

// Call is one recorded exchange of a step.
interface Call {
  id: number;
  status: number;
  body: string;
  error: string | null;
}

// Target is where a client's fetch records its exchanges: the step that is
// using the client.
interface Target {
  client: string;
  calls: Call[];
}

interface Outcome {
  presented: string;
  refresh: string;
  session: string;
  client: Client | null;
  target: Target | null;
}

const setupClient = 'c0';

export function readSchedule(path: string): Schedule {
  const s = JSON.parse(readFileSync(path, 'utf8')) as Schedule;
  if (typeof s.url !== 'string' || !Array.isArray(s.groups)) {
    throw new Error(`${path}: not a schedule`);
  }
  return s;
}

export function writeHistoryLine(path: string, line: HistoryLine): void {
  appendFileSync(path, JSON.stringify(line) + '\n');
}

// stamp is the wall clock as RFC 3339 in UTC with microseconds.
function stamp(): string {
  const ms = performance.timeOrigin + performance.now();
  const whole = Math.floor(ms);
  const micros = Math.floor((ms - whole) * 1000);
  return new Date(whole).toISOString().replace('Z', String(micros).padStart(3, '0') + 'Z');
}

class Recorder {
  path: string;
  lastID = 0;

  constructor(path: string) {
    this.path = path;
    writeFileSync(path, '');
  }

  // fetch records every exchange in http.jsonl under the target's client.
  // It also plays the API gateway in front of auth: supabase-js calls
  // <url>/auth/v1/..., and the bench serves auth at the root.
  fetch(target: Target): typeof fetch {
    return async (input, init) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      url.pathname = url.pathname.replace(/^\/auth\/v1/, '');
      const id = ++this.lastID;
      const reqHeaders = headerMap(new Headers(init?.headers));
      const reqBody = typeof init?.body === 'string' ? init.body : '';
      const tStart = stamp();
      let status = 0;
      let respHeaders: Record<string, string[]> | null = null;
      let body = '';
      let error: string | null = null;
      let res: Response | null = null;
      try {
        res = await fetch(url, init);
        body = await res.text();
        status = res.status;
        respHeaders = headerMap(res.headers);
      } catch (e) {
        error = String(e);
      }
      appendFileSync(this.path, JSON.stringify({
        id, client: target.client, t_start: tStart, t_end: stamp(), method: init?.method ?? 'GET', url: url.href,
        req_headers: reqHeaders, req_body: reqBody, status, resp_headers: respHeaders, resp_body: body, error,
      }) + '\n');
      target.calls.push({ id, status, body, error });
      if (res === null) {
        throw new Error(error ?? 'fetch failed');
      }
      return new Response(body === '' ? null : body, { status: res.status, statusText: res.statusText, headers: res.headers });
    };
  }
}

function headerMap(h: Headers): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  h.forEach((v, k) => {
    (out[k] ??= []).push(v);
  });
  return out;
}

function newClient(s: Schedule, key: string, f: typeof fetch): Client {
  return createClient(s.url, key, {
    auth: { autoRefreshToken: false, persistSession: false, detectSessionInUrl: false },
    global: { fetch: f },
  });
}

// result reads the observed result from the last response of an op: the
// refresh token from the body and session_id and aal from the access token.
// supabase-js sends X-Supabase-Api-Version: 2024-01-01, and auth then answers
// an error as {"code": <error code>, "message"} instead of {"code": <status>,
// "error_code", "msg"} (internal/api/errors.go:76-78 and 166-170 of v2.199.0).
export function result(c: Pick<Call, 'status' | 'body'>): Result {
  let body: { access_token?: string; refresh_token?: string; error_code?: string; code?: unknown } = {};
  try {
    body = JSON.parse(c.body);
  } catch {
    // not JSON (204 of /logout)
  }
  const r: Result = {
    ok: c.status >= 200 && c.status < 300, status: c.status, error_code: body.error_code ?? (typeof body.code === 'string' ? body.code : ''),
    refresh_token: body.refresh_token ?? '', session_id: '', aal: '',
  };
  const parts = (body.access_token ?? '').split('.');
  if (parts.length === 3) {
    try {
      const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString()) as { session_id?: string; aal?: string };
      r.session_id = claims.session_id ?? '';
      r.aal = claims.aal ?? '';
    } catch {
      // not a JWT payload
    }
  }
  return r;
}

async function run(s: Schedule, dir: string): Promise<void> {
  const rec = new Recorder(join(dir, 'http.jsonl'));
  const outs = new Map<number, Outcome>();
  const lines: HistoryLine[] = [];

  for (const u of [s.victim, s.noise]) {
    const target: Target = { client: setupClient, calls: [] };
    await newClient(s, s.admin_key, rec.fetch(target)).auth.admin.createUser({ email: u.email, password: u.password, email_confirm: true });
    const last = target.calls.at(-1);
    if (last?.status !== 200) {
      throw new Error(`createUser ${u.email}: status ${last?.status}: ${last?.body}`);
    }
  }

  const token = (ref: Ref): string => {
    const o = outs.get(ref.op);
    if (o === undefined) {
      throw new Error(`op ${ref.op} has no outcome`);
    }
    return (ref.returned || o.presented === '') && o.refresh !== '' ? o.refresh : o.presented;
  };

  const step = async (st: Step): Promise<void> => {
    const kind = st.kind === 'noise' ? st.noise_op : st.kind;
    const args: Record<string, string> = {};
    const target: Target = { client: st.client, calls: [] };
    const out: Outcome = { presented: '', refresh: '', session: '', client: null, target: null };
    const sess = outs.get(st.session);
    const t_invoke = stamp();
    switch (kind) {
      case 'login': {
        const u = st.kind === 'noise' ? s.noise : s.victim;
        args.email = u.email;
        out.client = newClient(s, s.anon_key, rec.fetch(target));
        out.target = target;
        await out.client.auth.signInWithPassword({ email: u.email, password: u.password });
        break;
      }
      case 'refresh':
        out.presented = token(st.token);
        args.refresh_token = out.presented;
        await newClient(s, s.anon_key, rec.fetch(target)).auth.refreshSession({ refresh_token: out.presented });
        break;
      case 'logout':
      case 'password': {
        if (sess?.client == null || sess.target == null) {
          throw new Error(`op ${st.op}: op ${st.session} has no session`);
        }
        args.session_id = sess.session;
        sess.target.client = st.client;
        sess.target.calls = target.calls;
        if (kind === 'logout') {
          if (st.scope !== 'global' && st.scope !== 'local' && st.scope !== 'others') {
            throw new Error(`op ${st.op}: scope ${st.scope}`);
          }
          args.scope = st.scope;
          await sess.client.auth.signOut({ scope: st.scope });
        } else {
          await sess.client.auth.updateUser({ password: s.new_password });
        }
        break;
      }
      default:
        throw new Error(`op ${st.op}: unsupported kind ${st.kind}`);
    }
    const t_complete = stamp();
    const last = target.calls.at(-1);
    if (last === undefined || last.error !== null) {
      throw new Error(`op ${st.op} (${st.client} ${kind}): ${last?.error ?? 'supabase-js sent no request'}`);
    }
    const res = result(last);
    if (kind === 'login' && !res.ok) {
      throw new Error(`op ${st.op} (${st.client} login): status ${last.status}: ${last.body}`);
    }
    out.refresh = res.refresh_token;
    out.session = res.session_id;
    outs.set(st.op, out);
    lines.push({
      op: st.op, client: st.client, kind: st.kind, phase: st.phase, args, t_invoke, t_complete,
      http: target.calls.map((c) => c.id), result: res,
    });
  };

  for (const g of s.groups) {
    if (g.wait_ms > 0) {
      await sleep(g.wait_ms);
    }
    await Promise.all(g.steps.map(async (st) => {
      if (st.offset_ms > 0) {
        await sleep(st.offset_ms);
      }
      await step(st);
    }));
  }

  const path = join(dir, 'history.jsonl');
  writeFileSync(path, '');
  for (const line of lines.sort((a, b) => a.op - b.op)) {
    writeHistoryLine(path, line);
  }
}

if (import.meta.main) {
  const [schedulePath, dir] = process.argv.slice(2);
  if (schedulePath === undefined || dir === undefined) {
    console.error('usage: node harness.ts <schedule.json> <run-dir>');
    process.exit(2);
  }
  try {
    await run(readSchedule(schedulePath), dir);
  } catch (e) {
    console.error(`harness: ${e instanceof Error ? e.message : String(e)}`);
    process.exitCode = 1;
  }
}
