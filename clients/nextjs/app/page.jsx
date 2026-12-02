// The page refreshes the session again from a server component, with the
// cookies that the proxy left on the request.
import { createServerClient } from '@supabase/ssr';
import { cookies } from 'next/headers';
import { recordingFetch } from '../history.ts';

export const dynamic = 'force-dynamic';

export default async function Page() {
  const store = await cookies();
  const supabase = createServerClient(process.env.SUPABASE_URL ?? '', process.env.SUPABASE_ANON_KEY ?? '', {
    cookies: {
      getAll() {
        return store.getAll();
      },
      setAll(cookiesToSet) {
        try {
          cookiesToSet.forEach(({ name, value, options }) => store.set(name, value, options));
        } catch {
          // A server component cannot set cookies; the proxy sends them.
        }
      },
    },
    global: { fetch: recordingFetch('server-component') },
  });
  const { data, error } = await supabase.auth.refreshSession();
  return <p>{error ? `error ${error.code ?? error.message}` : `session ${data.session?.user.id}`}</p>;
}
