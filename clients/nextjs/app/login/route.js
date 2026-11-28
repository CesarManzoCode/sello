// POST /login {"email", "password"} signs in with the password and sets the
// session cookies of @supabase/ssr on the response.
import { createServerClient } from '@supabase/ssr';
import { cookies } from 'next/headers';
import { recordingFetch } from '../../history.ts';

export async function POST(request) {
  const { email, password } = await request.json();
  const store = await cookies();
  const supabase = createServerClient(process.env.SUPABASE_URL ?? '', process.env.SUPABASE_ANON_KEY ?? '', {
    cookies: {
      getAll() {
        return store.getAll();
      },
      setAll(cookiesToSet) {
        cookiesToSet.forEach(({ name, value, options }) => store.set(name, value, options));
      },
    },
    global: { fetch: recordingFetch('login') },
  });
  const { error } = await supabase.auth.signInWithPassword({ email, password });
  return Response.json({ ok: error === null, error: error?.code ?? null }, { status: error === null ? 200 : 401 });
}
