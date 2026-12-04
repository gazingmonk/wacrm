import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

// Static checks for AUDIT_NOTES.md D1/D2 (migration 061). The live
// catalog check is supabase/ci/verify-security.sql in the migrations CI
// job; this keeps the same guarantees visible in `npm test`.

const migrationsDir = join(process.cwd(), 'supabase', 'migrations');

const migrations = readdirSync(migrationsDir)
  .filter((name) => name.endsWith('.sql'))
  .sort()
  .map((name) => ({
    name,
    sql: readFileSync(join(migrationsDir, name), 'utf8'),
  }));

function latestFunctionBody(functionName: string): string {
  const header = new RegExp(
    `create\\s+or\\s+replace\\s+function\\s+(?:public\\.)?${functionName}\\s*\\(`,
    'i'
  );
  const latest = migrations.filter(({ sql }) => header.test(sql)).at(-1);
  if (!latest)
    throw new Error(`${functionName} is not defined in any migration`);
  const start = latest.sql.search(header);
  const bodyStart = latest.sql.indexOf('$$', start);
  const bodyEnd = latest.sql.indexOf('$$', bodyStart + 2);
  return latest.sql.slice(bodyStart + 2, bodyEnd);
}

/** Every REVOKE on the function, in migration order. */
function revokes(functionName: string): string[] {
  const re = new RegExp(
    `revoke\\s+(?:all|execute)\\s+on\\s+function\\s+(?:public\\.)?${functionName}\\s*\\([^)]*\\)\\s+from\\s+([^;]+);`,
    'gi'
  );
  return migrations.flatMap(({ sql }) =>
    [...sql.matchAll(re)].map((m) => m[1].toLowerCase().replace(/\s+/g, ''))
  );
}

describe('SECURITY DEFINER grants (migration 061)', () => {
  it.each([
    'redeem_invitation',
    'remove_account_member',
    'set_member_role',
    'transfer_account_ownership',
    'touch_presence',
    'replace_flow_graph',
  ])('revokes anon EXECUTE on %s', (fn) => {
    expect(revokes(fn).some((roles) => roles.split(',').includes('anon'))).toBe(
      true
    );
  });

  it('checks the caller in replace_flow_graph before touching the graph', () => {
    const body = latestFunctionBody('replace_flow_graph');
    const authCheck = body.search(/auth\.uid\(\)\s+is\s+null/i);
    const memberCheck = body.search(
      /is_account_member\(\s*v_account_id\s*,\s*'agent'\s*\)/i
    );
    const firstWrite = body.search(/replace_flow_nodes\(|update\s+flows/i);
    expect(authCheck).toBeGreaterThanOrEqual(0);
    expect(memberCheck).toBeGreaterThan(authCheck);
    expect(firstWrite).toBeGreaterThan(memberCheck);
  });
});
