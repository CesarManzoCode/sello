// proxy (the middleware of Next.js 16) refreshes the session of every request
// to / with createServerClient and passes the new cookies both to the page,
// on the request, and to the browser, on the response.
import { createServerClient } from '@supabase/ssr';
import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';
import { recordingFetch } from './history.ts';

export async function proxy(request: NextRequest) {
  let response = NextResponse.next({ request });
  const supabase = createServerClient(process.env.SUPABASE_URL ?? '', process.env.SUPABASE_ANON_KEY ?? '', {
    cookies: {
      getAll() {
        return request.cookies.getAll();
      },
      setAll(cookiesToSet, headers) {
        cookiesToSet.forEach(({ name, value }) => request.cookies.set(name, value));
        response = NextResponse.next({ request });
        cookiesToSet.forEach(({ name, value, options }) => response.cookies.set(name, value, options));
        Object.entries(headers).forEach(([key, value]) => response.headers.set(key, value));
      },
    },
    global: { fetch: recordingFetch('middleware') },
  });
  await supabase.auth.refreshSession();
  return response;
}

export const config = {
  matcher: '/',
};
