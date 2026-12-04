-- ============================================================
-- 061_definer_anon_revokes
--
-- Defense-in-depth for SECURITY DEFINER RPCs (AUDIT_NOTES.md D1, D2).
--
-- D1. On Supabase, default privileges grant EXECUTE on new functions
-- in `public` to `anon` explicitly, so `REVOKE ... FROM PUBLIC` alone
-- does not take it away (same mechanism as GHSA-3xcm-m99v-7h3r). The
-- functions below are meant for signed-in members only. Each already
-- raises when `auth.uid()` is NULL, so this is not exploitable today;
-- revoking `anon` just stops relying on that.
--
-- `is_account_member` and `peek_invitation` are deliberately left
-- alone: RLS policies may evaluate the former for any role, and the
-- latter is the anonymous invitation-link preview.
--
-- D2. `replace_flow_graph` had no authorization check of its own. It
-- was safe only because its first statement calls `replace_flow_nodes`,
-- which raises unless the caller is an `agent` in the flow's account.
-- Reordering those statements would have opened a cross-tenant flow
-- rewrite, so the check is now explicit. Body otherwise unchanged
-- from 058.
-- ============================================================

-- D1 ---------------------------------------------------------
REVOKE ALL ON FUNCTION public.redeem_invitation(TEXT) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.redeem_invitation(TEXT) TO authenticated;

REVOKE ALL ON FUNCTION public.remove_account_member(UUID) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.remove_account_member(UUID) TO authenticated;

REVOKE ALL ON FUNCTION public.set_member_role(UUID, account_role_enum) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.set_member_role(UUID, account_role_enum) TO authenticated;

REVOKE ALL ON FUNCTION public.transfer_account_ownership(UUID) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.transfer_account_ownership(UUID) TO authenticated;

REVOKE ALL ON FUNCTION public.touch_presence(TEXT) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.touch_presence(TEXT) TO authenticated;

-- D2 ---------------------------------------------------------
CREATE OR REPLACE FUNCTION public.replace_flow_graph(
  p_flow_id UUID,
  p_nodes JSONB,
  p_flow JSONB
) RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_account_id UUID;
  v_cancelled INTEGER;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'Unauthorized' USING ERRCODE = '42501';
  END IF;

  IF p_flow IS NULL OR jsonb_typeof(p_flow) <> 'object' THEN
    RAISE EXCEPTION 'p_flow must be a JSON object' USING ERRCODE = '22023';
  END IF;

  SELECT account_id INTO v_account_id
  FROM flows
  WHERE id = p_flow_id
  FOR UPDATE;

  IF v_account_id IS NULL OR NOT is_account_member(v_account_id, 'agent') THEN
    RAISE EXCEPTION 'Flow not found' USING ERRCODE = '42501';
  END IF;

  v_cancelled := replace_flow_nodes(p_flow_id, p_nodes);

  UPDATE flows
  SET name = CASE WHEN p_flow ? 'name' THEN p_flow->>'name' ELSE name END,
      description = CASE WHEN p_flow ? 'description' THEN p_flow->>'description' ELSE description END,
      trigger_type = CASE WHEN p_flow ? 'trigger_type' THEN p_flow->>'trigger_type' ELSE trigger_type END,
      trigger_config = CASE WHEN p_flow ? 'trigger_config' THEN p_flow->'trigger_config' ELSE trigger_config END,
      entry_node_id = CASE WHEN p_flow ? 'entry_node_id' THEN p_flow->>'entry_node_id' ELSE entry_node_id END,
      fallback_policy = CASE WHEN p_flow ? 'fallback_policy' THEN p_flow->'fallback_policy' ELSE fallback_policy END,
      updated_at = NOW()
  WHERE id = p_flow_id;

  RETURN v_cancelled;
END;
$$;
REVOKE ALL ON FUNCTION public.replace_flow_graph(UUID, JSONB, JSONB) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.replace_flow_graph(UUID, JSONB, JSONB) TO authenticated, service_role;
