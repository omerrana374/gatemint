/**
 * migrate-to-auth.js
 *
 * Run this on your Replit to migrate your existing users and roles
 * into the Taleemabad Auth Service.
 *
 * Requirements:
 *   npm install pg node-fetch   (or pg + axios — both work)
 *
 * Usage:
 *   AUTH_SERVICE_URL=https://your-auth-service.com \
 *   AUTH_ADMIN_TOKEN=<platform-admin-jwt> \
 *   AUTH_ORG_ID=<your-org-uuid> \
 *   node migrate-to-auth.js
 *
 * All three env vars are provided by Taleemabad — do not hardcode them.
 * DATABASE_URL is read from your existing Replit secrets automatically.
 */

const { Pool } = require('pg');

// node-fetch v2 (CommonJS) or native fetch (Node 18+)
const fetch = globalThis.fetch ?? require('node-fetch');

// ── Config ────────────────────────────────────────────────────────────────────

const AUTH_SERVICE_URL = process.env.AUTH_SERVICE_URL;
const AUTH_ADMIN_TOKEN = process.env.AUTH_ADMIN_TOKEN;
const AUTH_ORG_ID      = process.env.AUTH_ORG_ID;
const DATABASE_URL     = process.env.DATABASE_URL;

const BATCH_SIZE = 200; // users per API call

// ── Validate ─────────────────────────────────────────────────────────────────

if (!AUTH_SERVICE_URL || !AUTH_ADMIN_TOKEN || !AUTH_ORG_ID || !DATABASE_URL) {
  console.error(`
Missing required environment variables. Set all four:
  AUTH_SERVICE_URL   — provided by Taleemabad
  AUTH_ADMIN_TOKEN   — provided by Taleemabad
  AUTH_ORG_ID        — provided by Taleemabad
  DATABASE_URL       — already in your Replit secrets
  `);
  process.exit(1);
}

// ── DB ────────────────────────────────────────────────────────────────────────

const pool = new Pool({ connectionString: DATABASE_URL, ssl: { rejectUnauthorized: false } });

// ── Helpers ───────────────────────────────────────────────────────────────────

async function callImport(payload) {
  const url = `${AUTH_SERVICE_URL}/api/admin/organizations/${AUTH_ORG_ID}/import`;
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${AUTH_ADMIN_TOKEN}`,
    },
    body: JSON.stringify(payload),
  });

  const text = await res.text();
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${text}`);
  }
  return JSON.parse(text);
}

function chunks(arr, size) {
  const result = [];
  for (let i = 0; i < arr.length; i += size) result.push(arr.slice(i, i + size));
  return result;
}

// ── Main ─────────────────────────────────────────────────────────────────────

async function main() {
  console.log('Connecting to database...');

  // 1. Fetch all roles
  const { rows: roleRows } = await pool.query(`
    SELECT
      id,
      name,
      COALESCE(level, 0)            AS level,
      COALESCE(permissions, '{}')   AS permissions,
      COALESCE(description, '')     AS description
    FROM roles
    ORDER BY level DESC
  `);

  console.log(`Found ${roleRows.length} roles`);

  const roles = roleRows.map(r => ({
    id:          r.id,
    name:        r.name,
    level:       r.level,
    permissions: typeof r.permissions === 'string' ? JSON.parse(r.permissions) : r.permissions,
    description: r.description,
  }));

  // 2. Fetch all users
  const { rows: userRows } = await pool.query(`
    SELECT
      id,
      name,
      mobile_number                   AS "mobileNumber",
      email,
      password                        AS "passwordHash",
      role_id                         AS "roleId",
      COALESCE(is_active, true)       AS "isActive",
      COALESCE(is_staff, false)       AS "isStaff",
      created_at                      AS "createdAt",
      last_login_at                   AS "lastLoginAt",
      consent_given_at                AS "consentGivenAt",
      jsonb_build_object(
        'phase',               phase,
        'isWhatsappConnected', "isWhatsappConnected"
      )                               AS metadata
    FROM users
    ORDER BY created_at ASC
  `);

  console.log(`Found ${userRows.length} users`);

  // 3. Send roles first (single call — there are few)
  console.log('\nImporting roles...');
  const rolesResult = await callImport({ roles, users: [] });
  console.log(`  ✓ ${rolesResult.rolesImported} roles imported`);
  if (rolesResult.errors?.length) {
    console.warn('  Role errors:', rolesResult.errors);
  }

  // 4. Send users in batches
  console.log('\nImporting users in batches of', BATCH_SIZE, '...');
  let totalImported = 0;
  let totalErrors   = [];
  const batches = chunks(userRows, BATCH_SIZE);

  for (let i = 0; i < batches.length; i++) {
    const batch = batches[i];
    process.stdout.write(`  Batch ${i + 1}/${batches.length} (${batch.length} users)... `);

    try {
      const result = await callImport({ roles: [], users: batch });
      totalImported += result.usersImported;
      if (result.errors?.length) totalErrors.push(...result.errors);
      console.log(`✓ ${result.usersImported} imported`);
    } catch (err) {
      console.error(`✗ failed: ${err.message}`);
      totalErrors.push(`batch ${i + 1}: ${err.message}`);
    }
  }

  // 5. Summary
  console.log('\n─────────────────────────────────────');
  console.log(`Roles imported : ${rolesResult.rolesImported}`);
  console.log(`Users imported : ${totalImported} / ${userRows.length}`);
  if (totalErrors.length) {
    console.log(`Errors (${totalErrors.length}):`);
    totalErrors.forEach(e => console.log('  -', e));
  } else {
    console.log('No errors.');
  }
  console.log('─────────────────────────────────────');
  console.log('Done. Safe to re-run — it will update existing records, not duplicate them.');

  await pool.end();
}

main().catch(err => {
  console.error('Fatal:', err.message);
  process.exit(1);
});
