// history records what the app does against auth: every exchange in
// http.jsonl and every login and refresh in history.jsonl, in the format of
// the contract (§5), in the directory SELLO_HISTORY_DIR (the volume that
// sello mounts). The client of a line is who made the call: "login" (the
// login route), "middleware" (proxy.ts) or "server-component" (app/page.jsx).
//
// The result of an operation is read from its HTTP response, as the raw
// client does: the refresh token from the body and session_id and aal from
// the access token.
//
// Next.js bundles proxy.ts and the app separately, so each bundle has its own
// counters; op and exchange ids are unique because each client numbers its own
// from a different base.
import { appendFileSync } from 'node:fs';
import { join } from 'node:path';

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

const bases: Record<string, number> = { login: 0, middleware: 1_000_000, 'server-component': 2_000_000 };
const last: Record<string, number> = {};

function nextID(client: string): number {
  const base = bases[client];
  if (base === undefined) {
    throw new Error(`history: unknown client ${client}`);
  }
  last[client] = (last[client] ?? base) + 1;
  return last[client];
}

function dir(): string {
  return process.env.SELLO_HISTORY_DIR ?? '/sello';
}

// stamp is the wall clock as RFC 3339 in UTC with microseconds.
function stamp(): string {
  const ms = performance.timeOrigin + performance.now();
  const whole = Math.floor(ms);
  const micros = Math.floor((ms - whole) * 1000);
  return new Date(whole).toISOString().replace('Z', String(micros).padStart(3, '0') + 'Z');
}

function headerMap(h: Headers): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  h.forEach((v, k) => {
    (out[k] ??= []).push(v);
  });
  return out;
}

// supabase-js sends X-Supabase-Api-Version: 2024-01-01, and auth then answers
// an error as {"code": <error code>, "message"} instead of {"code": <status>,
// "error_code", "msg"} (internal/api/errors.go:76-78 and 166-170 of v2.199.0).
export function result(status: number, body: string): Result {
  let b: { access_token?: string; refresh_token?: string; error_code?: string; code?: unknown } = {};
  try {
    b = JSON.parse(body);
  } catch {
    // not JSON
  }
  const r: Result = {
    ok: status >= 200 && status < 300, status, error_code: b.error_code ?? (typeof b.code === 'string' ? b.code : ''),
    refresh_token: b.refresh_token ?? '', session_id: '', aal: '',
  };
  const parts = (b.access_token ?? '').split('.');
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

export function writeHistoryLine(path: string, line: HistoryLine): void {
  appendFileSync(path, JSON.stringify(line) + '\n');
}

// recordingFetch is the fetch that client passes to createServerClient. It
// also plays the API gateway in front of auth: supabase-js calls
// <url>/auth/v1/..., and the bench serves auth at the root.
export function recordingFetch(client: string): typeof fetch {
  return async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    url.pathname = url.pathname.replace(/^\/auth\/v1/, '');
    const grant = url.pathname === '/token' ? url.searchParams.get('grant_type') : null;
    const kind = grant === 'password' ? 'login' : grant === 'refresh_token' ? 'refresh' : '';
    const id = nextID(client);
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
    const tEnd = stamp();
    appendFileSync(join(dir(), 'http.jsonl'), JSON.stringify({
      id, client, t_start: tStart, t_end: tEnd, method: init?.method ?? 'GET', url: url.href,
      req_headers: reqHeaders, req_body: reqBody, status, resp_headers: respHeaders, resp_body: body, error,
    }) + '\n');
    if (kind !== '' && error === null) {
      let sent: { email?: string; refresh_token?: string } = {};
      try {
        sent = JSON.parse(reqBody);
      } catch {
        // supabase-js sends JSON
      }
      const args: Record<string, string> = kind === 'login' ? { email: sent.email ?? '' } : { refresh_token: sent.refresh_token ?? '' };
      writeHistoryLine(join(dir(), 'history.jsonl'), {
        op: id, client, kind, phase: kind === 'login' ? 'inicio' : 'concurrente', args,
        t_invoke: tStart, t_complete: tEnd, http: [id], result: result(status, body),
      });
    }
    if (res === null) {
      throw new Error(error ?? 'fetch failed');
    }
    return new Response(body === '' ? null : body, { status: res.status, statusText: res.statusText, headers: res.headers });
  };
}
