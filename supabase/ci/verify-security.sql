-- Post-migration SECURITY assertions for the CI job in
-- `.github/workflows/migrations.yml` (AUDIT_NOTES.md D3).
--
-- verify-schema.sql checks that the schema got built. This file checks
-- the properties the security advisories were about, against the real
-- catalog instead of a reading of the migration files:
--
--   1. Every table in `public` has row-level security enabled.
--   2. Every SECURITY DEFINER function in `public` pins search_path.
--   3. `anon` cannot execute any SECURITY DEFINER function in `public`
--      (trigger functions excepted), apart from an explicit allowlist.
--      Supabase grants EXECUTE to `anon` by default, and
--      `REVOKE ... FROM PUBLIC` does not undo it (GHSA-3xcm-m99v-7h3r).
--   4. No view in `public` runs with its owner's rights. A view without
--      `security_invoker` would let PostgREST read past RLS.
--
-- Same rules as verify-schema.sql: EXACTLY ONE top-level statement
-- (`supabase db query --file` sends a prepared statement), and add new
-- assertions inside the DO block. Failures are collected and raised
-- together so one CI run shows every problem.
DO $$
DECLARE
  -- Callable by anon on purpose:
  --   is_account_member  RLS policies may evaluate it for any role; it
  --                      returns false when auth.uid() is NULL.
  --   peek_invitation    the anonymous invitation-link preview.
  anon_allowlist CONSTANT text[] := ARRAY['is_account_member', 'peek_invitation'];
  failures text[] := ARRAY[]::text[];
  r record;
BEGIN
  -- 1. RLS on every public table.
  FOR r IN
    SELECT c.relname
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relkind IN ('r', 'p')
      AND NOT c.relrowsecurity
    ORDER BY 1
  LOOP
    failures := failures || format('table public.%I has RLS disabled', r.relname);
  END LOOP;

  -- 2. SECURITY DEFINER functions must pin search_path.
  FOR r IN
    SELECT p.oid::regprocedure AS fn
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public'
      AND p.prosecdef
      AND NOT EXISTS (
        SELECT 1 FROM unnest(coalesce(p.proconfig, ARRAY[]::text[])) cfg
        WHERE cfg LIKE 'search_path=%'
      )
    ORDER BY 1
  LOOP
    failures := failures || format('%s is SECURITY DEFINER without SET search_path', r.fn);
  END LOOP;

  -- 3. anon must not execute SECURITY DEFINER RPCs.
  FOR r IN
    SELECT p.oid::regprocedure AS fn
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public'
      AND p.prosecdef
      AND p.prorettype <> 'trigger'::regtype
      AND NOT (p.proname = ANY (anon_allowlist))
      AND has_function_privilege('anon', p.oid, 'EXECUTE')
    ORDER BY 1
  LOOP
    failures := failures || format('anon can execute SECURITY DEFINER %s', r.fn);
  END LOOP;

  -- 4. Views in public must be security_invoker (extension-owned ones excepted).
  FOR r IN
    SELECT c.relname
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relkind IN ('v', 'm')
      AND NOT coalesce('security_invoker=true' = ANY (c.reloptions), false)
      AND NOT EXISTS (
        SELECT 1 FROM pg_depend d
        WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e'
      )
    ORDER BY 1
  LOOP
    failures := failures || format('view public.%I is not security_invoker and bypasses RLS', r.relname);
  END LOOP;

  IF array_length(failures, 1) > 0 THEN
    RAISE EXCEPTION E'security verification failed:\n  - %', array_to_string(failures, E'\n  - ');
  END IF;

  RAISE NOTICE 'security verification passed';
END
$$;
