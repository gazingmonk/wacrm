# Audit notes: Milestone 1 (security and Cloudflare Workers readiness)

- **Audited:** upstream `ArnasDon/wacrm` at `97f74e0` (v0.8.0), on branch `milestone-1-audit`, 2026-12-04.
- **Baseline:** `npm run typecheck` is clean and `npm test` passes all 1,728 tests (160 files).
- **Changes:** none. This file is the only addition.

## Summary

| Area                                                       | Result                                                                                                                                |
| ---------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Published security advisories (12)                         | All fixed upstream. Each fix commit is in this branch.                                                                                |
| Row-level security (37 tables in `public`)                 | Enabled on every table. Two tables are service-role only by design.                                                                   |
| `SECURITY DEFINER` functions (28: 23 callable, 5 triggers) | All set `search_path = public`. No exploitable gap found. There are defense-in-depth gaps (findings D1 and D2).                       |
| SSRF guard                                                 | Used at every outbound fetch whose URL a user can set, with `redirect: 'manual'` and timeouts.                                        |
| Meta webhook signature                                     | HMAC-SHA256 compared in constant time. Supports rotating secrets.                                                                     |
| Token encryption                                           | AES-256-GCM, with decrypt-only support for legacy CBC.                                                                                |
| Node APIs on Workers                                       | Everything the server code imports works under `nodejs_compat`, tested in local workerd. No port is needed.                           |
| Real Workers blockers                                      | Background work after the response (`after()`), the 300 s broadcast resume, `output: "standalone"`, `next/image`, and `middleware.ts` |

## 1. Published security advisories

Each advisory's patch commit was checked with `git merge-base --is-ancestor <sha> HEAD`. I also re-read the code where the last column says so.

| Advisory                                 | Severity | Issue                                                                                     | Fix commit | Present | What I re-checked                                                                                                                                                                      |
| ---------------------------------------- | -------- | ----------------------------------------------------------------------------------------- | ---------- | ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| GHSA-8jqh-598v-rfxc / **CVE-2026-67530** | high     | SSRF through the automation `send_webhook` step                                           | `23838a9`  | yes     | `lib/automations/engine.ts:~967`: `isDeliverableUrl` runs first, then `redirect:'manual'` and a 10 s timeout                                                                           |
| GHSA-34q7-fv77-625j / CVE-2026-77239     | high     | Service-role routes had no role check (flows, automations)                                | `03e851b`  | yes     | Every write route in `app/api/flows/**` and `app/api/automations/**` calls a role check                                                                                                |
| GHSA-fg5p-2qc3-jmxr / **CVE-2026-77240** | critical | `profiles` UPDATE policy; `SECURITY DEFINER` bypasses                                     | `e01f7ed`  | yes     | Trigger `enforce_profile_privilege_columns` (034, rewritten in 055) blocks `authenticated` from changing `account_role`/`account_id`, and blocks direct profile inserts. See section 2 |
| GHSA-xvrq-88hg-44q6                      | critical | A removed member kept access to automations                                               | `5d1619b`  | yes     | `automations/[id]/route.ts` matches on `account_id` and calls `requireRole('agent')`                                                                                                   |
| GHSA-m4fx-g6pr-hrw8                      | high     | Messages injected into another account's conversations; template edits without permission | `c87a3e7`  | yes     | `automations/meta-send.ts` scopes the conversation update with `.eq('account_id', …)`                                                                                                  |
| GHSA-hxp9-37p2-rvxv                      | high     | A viewer could send broadcasts                                                            | `c87a3e7`  | yes     | `whatsapp/broadcast/route.ts` has a role gate                                                                                                                                          |
| GHSA-m4cp-pqxq-x9f7                      | high     | SSRF bypass with IPv4-mapped IPv6 addresses                                               | `4881110`  | yes     | `ssrf.ts` parses addresses byte by byte                                                                                                                                                |
| GHSA-q4p6-pj4g-26xx                      | high     | SSRF bypass with 6to4, NAT64 and Teredo addresses                                         | `4881110`  | yes     | Same as above                                                                                                                                                                          |
| GHSA-6fr5-pxw7-r3xw                      | medium   | SSRF through a template's image header                                                    | `840089f`  | yes     | `template-header-handle.ts` guards the URL, with manual redirects                                                                                                                      |
| GHSA-338g-rch4-mrjc                      | high     | Anyone could list storage buckets                                                         | `3f2db49`  | yes     | Migration 043 swaps the public SELECT policies for ones scoped to members                                                                                                              |
| GHSA-3xcm-m99v-7h3r                      | medium   | Anonymous callers could run internal definer functions                                    | `3f2db49`  | yes     | Migrations 044 and 053 revoke anon and authenticated access                                                                                                                            |
| GHSA-8wxh-rv3x-hxvm                      | medium   | Shared caches stored authenticated HTML                                                   | `fd846d1`  | yes     | Page responses send `private, no-store`; `/api/*` sends `no-store`                                                                                                                     |

The blueprint's "≤ 0.7.0" applies only to the three advisories with CVE numbers. Some of the others were confirmed against v0.8.0 and fixed after it. All of them are fixed at this commit.

### Every outbound `fetch` on the server

| Call site                                                 | Who controls the URL                    | SSRF guard | `redirect:'manual'` | Timeout |
| --------------------------------------------------------- | --------------------------------------- | ---------- | ------------------- | ------- |
| `lib/automations/engine.ts` `send_webhook`                | account admin                           | yes        | yes                 | 10 s    |
| `lib/webhooks/deliver.ts`                                 | admin with `webhooks:manage`            | yes        | yes                 | yes     |
| `lib/whatsapp/template-header-handle.ts`                  | any member                              | yes        | yes                 | 10 s    |
| `lib/ai/providers/openai-compatible.ts`                   | admin (custom base URL)                 | yes        | yes                 | —       |
| `lib/ai/providers/{openai,anthropic}.ts`, `embeddings.ts` | fixed URL                               | n/a        | n/a                 | —       |
| `lib/whatsapp/meta-api.ts` (15 sites)                     | fixed Graph API URL                     | n/a        | n/a                 | —       |
| `meta-api.ts:~1252` media download                        | URL returned by the Graph API           | none       | no                  | —       |
| `whatsapp/templates/sync/route.ts:182` paging             | `paging.next` returned by the Graph API | none       | no                  | —       |

**I1 (informational).** The media download and template-sync paging send the WABA bearer token to whatever URL the Graph API returns. Today that is always a Meta CDN host. A host allowlist (`*.fbsbx.com`, `*.fbcdn.net`, `*.whatsapp.net`) would be cheap protection if that ever changes. Low priority.

**I2 (residual risk, as upstream already documents).** DNS rebinding is not covered, because `fetch` can't pin the IP it resolved. Workers egress through Cloudflare's network, which can't reach a private RFC1918 network or a cloud metadata service. So this risk is lower on Workers than on the current Docker/VPS deployment.

## 2. Row-level security and `SECURITY DEFINER` functions

I replayed all 60 migrations statically, in order. The scripts compute the final table, policy, function and grant state.

- **Tables:** 37 in `public`, and every one has RLS enabled.
- **Views:** none. No migration creates a view, so there is no way to bypass RLS through PostgREST views.
  - `automation_pending_executions` and `pending_message_statuses` have RLS on and no policies, so only the service role can reach them. That is intended: they are engine queues.
  - The remaining tables' policies are all scoped with `auth.uid()` or `is_account_member(account_id, role)`. No policy grants anything to `anon`.
- **Storage:** no public SELECT policies remain after migration 043. Reads, writes and deletes are limited to members of the account that owns the folder (`account-<uuid>/`), per 043 and 055. The buckets are still `public = true`, so anyone holding an object's URL can download it. That is by design, because Meta and the inbox need to load media by URL.
- **`profiles` privilege columns (CVE-2026-77240 C1):** the `profiles_update` policy alone wouldn't stop a user from changing their own role or account. The BEFORE INSERT OR UPDATE trigger `enforce_profile_privilege_columns` raises for the `authenticated` role when `account_role` or `account_id` changes, and refuses direct inserts. Definer RPCs run as the owner, so they still work.
- **`SECURITY DEFINER` functions:** 28 final definitions: 23 callable RPCs and 5 triggers. I counted with the attributes both before and after the `$$` body. All 28 set `search_path = public`. The callable functions fall into four groups:
  - **Service role only** (`REVOKE … FROM PUBLIC, anon, authenticated`): `bump_conversation_on_inbound`, `create_broadcast_with_recipients`, `increment_*_execution_count`, `list_timed_out_flow_runs`, `merge_duplicate_*`, `_bcast_bump`, `claim_ai_reply_slot`, `record_webhook_failure`, `recompute_broadcast_counts`
  - **Callable by authenticated users, with a membership or role check inside:** `acquire_/renew_broadcast_delivery_lease`, `dashboard_overview`, `replace_flow_nodes`, `redeem_invitation`, `remove_account_member`, `set_member_role`, `transfer_account_ownership`, `touch_presence`
  - **`replace_flow_graph`:** has no check of its own. Its first statement calls `replace_flow_nodes`, which raises unless the caller is an `agent` in the flow's account, so it is safe today. It is fragile, though: reorder those statements and you have a cross-tenant flow takeover.
  - **`peek_invitation`:** anonymous access is intended (it previews an invitation link). It reads by token.

**D1 (defense-in-depth, recommended).** Supabase's default privileges grant EXECUTE to `anon` explicitly, so `REVOKE … FROM PUBLIC` alone leaves anonymous callers able to run a function. GHSA-3xcm describes the same mechanism. Five authenticated-only functions only revoke `PUBLIC`, or have no revoke at all:

- `redeem_invitation`
- `remove_account_member`
- `set_member_role`
- `transfer_account_ownership`
- `touch_presence`

Each raises at once when `auth.uid()` is null, so this isn't exploitable. A new migration adding `REVOKE … FROM anon` would close it.

**D2 (recommended).** Add an explicit `auth.uid()` / `is_account_member` check at the top of `replace_flow_graph`, so its safety doesn't depend on statement order.

**D3 (recommended).** Add a security assertion file to the CI migration job, next to `supabase/ci/verify-schema.sql`. It would query `pg_class.relrowsecurity`, `pg_proc.prosecdef`/`proconfig` and `has_function_privilege('anon', …)`, so these properties are checked against a real database rather than by my static replay. This machine has no Docker or Postgres, so I couldn't do a live check here.

## 3. Cryptography

- **Webhook signature** (`lib/whatsapp/webhook-signature.ts`): HMAC-SHA256 over the raw body, compared with `timingSafeEqual` after a length check. Requires `sha256=`. `META_APP_SECRET` takes a comma-separated list so the secret can be rotated. The GET verify token is compared through a SHA-256 digest with `timingSafeEqual`.
- **Token encryption** (`lib/whatsapp/encryption.ts`): AES-256-GCM, a 12-byte IV and a 16-byte tag, stored as `iv:ct:tag` in hex. Legacy CBC values (`iv:ct`) are decrypt-only and get re-encrypted when read.
- **Cron authentication:** a constant-time comparison against `AUTOMATION_CRON_SECRET`. The blueprint calls this `CRON_SECRET`; we keep the existing name.

The blueprint asks to move all of this to Web Crypto (`crypto.subtle`). That isn't needed (see section 4), and it would make `encrypt`/`decrypt` async at every call site. **Recommendation: keep `node:crypto`.**

## 4. Node APIs on Cloudflare Workers

Every Node built-in the server code imports:

| Module                                                                                   | Used in                                                           | Works under `nodejs_compat`?                                                      |
| ---------------------------------------------------------------------------------------- | ----------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| `node:crypto` `timingSafeEqual`, `createHash`, `createHmac`, `randomBytes`, `randomUUID` | cron routes, api-keys, invitations, webhook signing and endpoints | yes                                                                               |
| `node:crypto` `createCipheriv`/`createDecipheriv` with aes-256-gcm                       | `encryption.ts`                                                   | yes, round-trip passes                                                            |
| `node:crypto` aes-256-cbc decrypt in the repo's style (`update(hex,'hex','utf8')`)       | `encryption.ts` (legacy)                                          | yes, decrypts a ciphertext made by Node 24                                        |
| `node:net` `isIP`                                                                        | `ssrf.ts`                                                         | yes                                                                               |
| `node:dns/promises` `lookup`                                                             | `ssrf.ts`                                                         | yes locally; per the docs it resolves over DoH (confirm in production, see below) |
| `Buffer`                                                                                 | 9 files                                                           | yes                                                                               |

**How I tested:** a throwaway Worker with `compatibility_date: 2026-12-01` and `nodejs_compat`, run in local workerd through `wrangler dev` (wrangler 4.171.0). Nothing was deployed. Cloudflare's [`node:dns` docs](https://developers.cloudflare.com/workers/runtime-apis/nodejs/dns/) say every function except `lookupService` is implemented, over DoH to 1.1.1.1, and that each lookup counts as a subrequest. An older changelog listed `lookup` as unimplemented, but it passed locally. Milestone 3 should re-run the probe from a preview deployment to confirm `lookup` works in production.

My first legacy-CBC test failed. That was my test: it called `update()` with no encoding. The repo's own call pattern passes.

`setInterval` appears only in client components, so it is unaffected.

### Real blockers for Milestone 2–3

1. **Background work after the response.** 9 call sites use Next's `after()`: the WhatsApp webhook, broadcasts and broadcast resume, `v1/messages`, outbound webhook delivery, AI auto-reply and the automations engine. `ctx.waitUntil()` gets at most 30 s after the response, shared across all its calls, and then it is cancelled ([Workers context docs](https://developers.cloudflare.com/workers/runtime-apis/context/#waituntil)). A queue consumer or cron run gets 15 min. Milestone 3 must still confirm that OpenNext maps `after()` to `waitUntil`.
   - This is the main reason to move the webhook processing and the flow engine onto **Cloudflare Queues**, as the blueprint intends.
2. **`whatsapp/broadcast/[id]/resume` has `maxDuration = 300`.** It relies on long `after()` work, so it needs to become chunked queue jobs.
   - `v1/broadcasts` and the webhook use 60 s, which has the same problem at smaller scale.
3. **`output: "standalone"`** in `next.config.ts` exists for Docker. It needs removing or adjusting for OpenNext, and there should be a separate Docker build config if Docker hosting stays supported.
4. **`next/image`** is used in 5 places. It needs OpenNext's image setup (the Cloudflare Images binding) or `unoptimized`.
5. **`src/middleware.ts`.** Next 16 replaces it with `proxy.ts`, so check what OpenNext Cloudflare supports before moving it. Per the repo's `AGENTS.md`, read `node_modules/next/dist/docs/` first.
6. **Two engines.** `lib/automations/*` (migration 006) and `lib/flows/*` (migration 010) both run from the webhook. The plan freezes automations and puts new work into flows.
7. **Bundle size.** Next 16, next-intl, Recharts and the xyflow editor will likely exceed the free plan's Worker size limit. Measure it in Milestone 3. The free plan also allows only 50 subrequests per invocation, against 10,000 on the paid plan, and each DNS lookup and Supabase call counts. Broadcasts and flow runs need the paid Workers plan.
8. **`mcp-server/`** is a separate package and must stay out of the Worker build.

## 5. Recommended actions before or alongside Milestone 2

| #   | Action                                                                                    | Type              |
| --- | ----------------------------------------------------------------------------------------- | ----------------- |
| D1  | New migration: `REVOKE EXECUTE … FROM anon` on the 5 authenticated-only definer functions | migration         |
| D2  | Explicit auth check inside `replace_flow_graph`                                           | migration         |
| D3  | `supabase/ci/verify-security.sql` catalog assertions in the existing migrations CI job    | CI                |
| I1  | Host allowlist for Meta media downloads                                                   | small code change |
| —   | Keep `node:crypto`; don't port to Web Crypto                                              | decision          |
| —   | Replace `after()` with Queues for the webhook and broadcasts                              | Milestone 3/4     |
