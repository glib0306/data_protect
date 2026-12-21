/**
 * Management database schema (SRS §10). Version-controlled migrations
 * (§10.3): each entry runs once, in order, inside a transaction.
 *
 * Conventions (§10.3):
 *  - TEXT primary keys (UUIDv4 / stable codes) so records can be exchanged with
 *    distributors and LAN peers without id clashes.
 *  - Money is INTEGER minor units plus an ISO 4217 currency code.
 *  - Timestamps are ISO-8601 UTC text; licence validity uses unix seconds,
 *    matching the signed .perm payload.
 *  - History-bearing records (invoices, payments, licences, revocations) are
 *    protected by triggers against modification/deletion (BR-006/007/008).
 *  - No secrets here: private keys and DEKs live only in the key vault (§10.3).
 */
export const MIGRATIONS: { version: number; name: string; sql: string }[] = [
  {
    version: 1,
    name: 'baseline',
    sql: `
-- ---------------------------------------------------------------- administration
CREATE TABLE users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  display_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  failed_logins INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  must_change_password INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  last_login_at TEXT
);
CREATE TABLE roles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  builtin INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE permissions (
  code TEXT PRIMARY KEY,
  description TEXT NOT NULL
);
CREATE TABLE role_permissions (
  role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_code TEXT NOT NULL REFERENCES permissions(code),
  PRIMARY KEY (role_id, permission_code)
);
CREATE TABLE user_roles (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, role_id)
);
CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  remote_addr TEXT
);
CREATE TABLE system_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE counters (
  name TEXT PRIMARY KEY,
  next_value INTEGER NOT NULL
);

-- ---------------------------------------------------------------- customers
CREATE TABLE customers (
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL CHECK (kind IN ('individual','organization')),
  name TEXT NOT NULL,
  email TEXT,
  phone TEXT,
  country TEXT,
  tax_id TEXT,
  organization_id TEXT REFERENCES customers(id),
  customer_group TEXT,
  notes TEXT,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','inactive','anonymized')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX customers_name ON customers(name);
CREATE TABLE customer_addresses (
  id TEXT PRIMARY KEY,
  customer_id TEXT NOT NULL REFERENCES customers(id),
  kind TEXT NOT NULL DEFAULT 'billing',
  line1 TEXT NOT NULL,
  line2 TEXT,
  city TEXT,
  region TEXT,
  postal_code TEXT,
  country TEXT
);

-- ---------------------------------------------------------------- products
CREATE TABLE product_categories (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE
);
CREATE TABLE products (
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  category_id TEXT REFERENCES product_categories(id),
  description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','discontinued')),
  created_at TEXT NOT NULL
);
CREATE TABLE product_editions (
  id TEXT PRIMARY KEY,
  product_id TEXT NOT NULL REFERENCES products(id),
  code TEXT NOT NULL,
  name TEXT NOT NULL,
  license_type TEXT NOT NULL,
  validity_days INTEGER,              -- NULL = perpetual
  grace_days INTEGER NOT NULL DEFAULT 0,
  max_devices INTEGER NOT NULL DEFAULT 1 CHECK (max_devices >= 1),
  features TEXT NOT NULL DEFAULT '[]',   -- JSON array (BR-005: entitlements come from the edition)
  tables_json TEXT NOT NULL DEFAULT '{}',-- JSON map table -> {access, fields?, rowFilter?}
  datasets TEXT NOT NULL DEFAULT '[]',
  geo TEXT NOT NULL DEFAULT '[]',
  min_version TEXT,
  max_version TEXT,
  is_trial INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','discontinued')),
  UNIQUE (product_id, code)
);
CREATE TABLE product_versions (
  id TEXT PRIMARY KEY,
  product_id TEXT NOT NULL REFERENCES products(id),
  version TEXT NOT NULL,
  released_at TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '',
  UNIQUE (product_id, version)
);
CREATE TABLE currencies (
  code TEXT PRIMARY KEY CHECK (length(code) = 3),
  minor_units INTEGER NOT NULL CHECK (minor_units BETWEEN 0 AND 4),
  name TEXT NOT NULL
);
CREATE TABLE exchange_rates (
  id TEXT PRIMARY KEY,
  base TEXT NOT NULL REFERENCES currencies(code),
  quote TEXT NOT NULL REFERENCES currencies(code),
  rate TEXT NOT NULL,                  -- decimal string, manually maintained (FR-159)
  valid_from TEXT NOT NULL
);
CREATE TABLE product_prices (
  id TEXT PRIMARY KEY,
  edition_id TEXT NOT NULL REFERENCES product_editions(id),
  currency TEXT NOT NULL REFERENCES currencies(code),
  amount_minor INTEGER NOT NULL CHECK (amount_minor >= 0),
  valid_from TEXT NOT NULL,
  valid_to TEXT
);
CREATE INDEX product_prices_lookup ON product_prices(edition_id, currency, valid_from);
CREATE TABLE tax_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  rate_bp INTEGER NOT NULL CHECK (rate_bp BETWEEN 0 AND 10000),  -- basis points, 1600 = 16%
  country TEXT,
  active INTEGER NOT NULL DEFAULT 1
);

-- ---------------------------------------------------------------- protection
CREATE TABLE database_assets (
  id TEXT PRIMARY KEY,                 -- asset id, e.g. crops-2026.1
  product_id TEXT NOT NULL REFERENCES products(id),
  key_id TEXT NOT NULL,                -- DEK id in the vault (never the key itself)
  format TEXT NOT NULL CHECK (format IN ('edb','sqlcipher')),
  file TEXT NOT NULL,
  source_sha256 TEXT NOT NULL,
  output_sha256 TEXT NOT NULL,
  alg TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '{}',  -- JSON: tables included, row counts ...
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL
);
CREATE TABLE encryption_jobs (
  id TEXT PRIMARY KEY,
  asset_id TEXT,
  source TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('running','done','failed')),
  error TEXT,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  started_by TEXT NOT NULL
);

-- ---------------------------------------------------------------- devices
CREATE TABLE devices (
  id TEXT PRIMARY KEY,                 -- deviceId derived from the device public keys
  kx_public TEXT NOT NULL,
  sign_public TEXT NOT NULL,
  platform TEXT NOT NULL,
  product_id TEXT NOT NULL REFERENCES products(id),
  customer_id TEXT REFERENCES customers(id),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','deactivated')),
  first_seen_at TEXT NOT NULL
);
CREATE TABLE activation_requests (
  id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL REFERENCES devices(id),
  product_id TEXT NOT NULL,
  product_version TEXT NOT NULL,
  platform TEXT NOT NULL,
  customer_ref TEXT,
  request_created_at INTEGER NOT NULL,
  imported_at TEXT NOT NULL,
  imported_by TEXT NOT NULL,
  raw BLOB NOT NULL
);

-- ---------------------------------------------------------------- sales
CREATE TABLE sales_orders (
  id TEXT PRIMARY KEY,
  number TEXT NOT NULL UNIQUE,
  customer_id TEXT NOT NULL REFERENCES customers(id),
  currency TEXT NOT NULL REFERENCES currencies(code),
  status TEXT NOT NULL CHECK (status IN ('draft','invoiced','partially_paid','paid','cancelled','refunded')),
  tax_rule_id TEXT REFERENCES tax_rules(id),
  subtotal_minor INTEGER NOT NULL,
  discount_minor INTEGER NOT NULL,
  tax_minor INTEGER NOT NULL,
  total_minor INTEGER NOT NULL,
  notes TEXT,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL,
  license_exception_by TEXT,           -- approver of licence issuance before payment (§14.2)
  license_exception_reason TEXT
);
CREATE TABLE sales_order_items (
  id TEXT PRIMARY KEY,
  order_id TEXT NOT NULL REFERENCES sales_orders(id),
  edition_id TEXT NOT NULL REFERENCES product_editions(id),
  description TEXT NOT NULL,
  quantity INTEGER NOT NULL CHECK (quantity >= 1),   -- number of licences purchased
  unit_price_minor INTEGER NOT NULL CHECK (unit_price_minor >= 0),
  discount_minor INTEGER NOT NULL DEFAULT 0 CHECK (discount_minor >= 0),
  tax_rate_bp INTEGER NOT NULL DEFAULT 0,
  tax_minor INTEGER NOT NULL,
  line_total_minor INTEGER NOT NULL
);
CREATE TABLE invoices (
  id TEXT PRIMARY KEY,
  number TEXT NOT NULL UNIQUE,
  order_id TEXT NOT NULL UNIQUE REFERENCES sales_orders(id),
  customer_id TEXT NOT NULL REFERENCES customers(id),
  currency TEXT NOT NULL,
  total_minor INTEGER NOT NULL,
  snapshot TEXT NOT NULL,              -- JSON copy of customer, lines, prices, tax at issue (BR-006)
  issued_at TEXT NOT NULL,
  issued_by TEXT NOT NULL
);
CREATE TABLE payments (
  id TEXT PRIMARY KEY,
  invoice_id TEXT NOT NULL REFERENCES invoices(id),
  amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),
  currency TEXT NOT NULL,
  method TEXT NOT NULL,                -- cash, bank-transfer, mobile-money, cheque ... (FR-174)
  reference TEXT,
  received_at TEXT NOT NULL,
  recorded_at TEXT NOT NULL,
  recorded_by TEXT NOT NULL,
  receipt_number TEXT NOT NULL UNIQUE
);
CREATE TABLE refunds (
  id TEXT PRIMARY KEY,
  payment_id TEXT NOT NULL REFERENCES payments(id),
  credit_note_number TEXT NOT NULL UNIQUE,
  amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),
  reason TEXT NOT NULL,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL
);

-- ---------------------------------------------------------------- licensing
CREATE TABLE licenses (
  id TEXT PRIMARY KEY,
  order_item_id TEXT REFERENCES sales_order_items(id),
  customer_id TEXT NOT NULL REFERENCES customers(id),
  product_id TEXT NOT NULL REFERENCES products(id),
  edition_id TEXT REFERENCES product_editions(id),
  edition_code TEXT NOT NULL,
  license_type TEXT NOT NULL,
  not_before INTEGER NOT NULL,
  not_after INTEGER,
  issued_at INTEGER NOT NULL,
  issued_by TEXT NOT NULL,
  issuer_id TEXT NOT NULL,
  supersedes TEXT REFERENCES licenses(id),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','superseded','revoked')),
  file TEXT NOT NULL,
  perm BLOB NOT NULL
);
CREATE INDEX licenses_order_item ON licenses(order_item_id);
CREATE INDEX licenses_expiry ON licenses(status, not_after);
CREATE TABLE license_devices (
  license_id TEXT NOT NULL REFERENCES licenses(id),
  device_id TEXT NOT NULL REFERENCES devices(id),
  PRIMARY KEY (license_id, device_id)
);
CREATE TABLE license_assets (
  license_id TEXT NOT NULL REFERENCES licenses(id),
  asset_id TEXT NOT NULL REFERENCES database_assets(id),
  PRIMARY KEY (license_id, asset_id)
);
CREATE TABLE license_revocations (
  id TEXT PRIMARY KEY,
  license_id TEXT REFERENCES licenses(id),
  device_id TEXT REFERENCES devices(id),
  reason TEXT NOT NULL,
  rev_seq INTEGER NOT NULL,
  revoked_at TEXT NOT NULL,
  revoked_by TEXT NOT NULL,
  CHECK (license_id IS NOT NULL OR device_id IS NOT NULL)
);
CREATE TABLE revocation_lists (
  seq INTEGER PRIMARY KEY,
  issued_at TEXT NOT NULL,
  file TEXT NOT NULL,
  rev BLOB NOT NULL
);

-- ---------------------------------------------------------------- history protection (BR-006/007/008)
CREATE TRIGGER invoices_immutable BEFORE UPDATE ON invoices
BEGIN SELECT RAISE(ABORT, 'invoices are immutable; issue a credit note'); END;
CREATE TRIGGER invoices_no_delete BEFORE DELETE ON invoices
BEGIN SELECT RAISE(ABORT, 'invoices cannot be deleted'); END;
CREATE TRIGGER payments_immutable BEFORE UPDATE ON payments
BEGIN SELECT RAISE(ABORT, 'payments are immutable; record a refund'); END;
CREATE TRIGGER payments_no_delete BEFORE DELETE ON payments
BEGIN SELECT RAISE(ABORT, 'payments cannot be deleted'); END;
CREATE TRIGGER refunds_immutable BEFORE UPDATE ON refunds
BEGIN SELECT RAISE(ABORT, 'refunds are immutable'); END;
CREATE TRIGGER refunds_no_delete BEFORE DELETE ON refunds
BEGIN SELECT RAISE(ABORT, 'refunds cannot be deleted'); END;
CREATE TRIGGER licenses_no_delete BEFORE DELETE ON licenses
BEGIN SELECT RAISE(ABORT, 'licence history cannot be deleted'); END;
CREATE TRIGGER licenses_frozen BEFORE UPDATE ON licenses
WHEN NEW.id <> OLD.id OR NEW.perm <> OLD.perm OR NEW.not_after IS NOT OLD.not_after OR NEW.customer_id <> OLD.customer_id
  OR (OLD.status = 'revoked' AND NEW.status <> 'revoked')
BEGIN SELECT RAISE(ABORT, 'issued licences can only change status (and never un-revoke)'); END;
CREATE TRIGGER revocations_immutable BEFORE UPDATE ON license_revocations
BEGIN SELECT RAISE(ABORT, 'revocation records are immutable'); END;
CREATE TRIGGER revocations_no_delete BEFORE DELETE ON license_revocations
BEGIN SELECT RAISE(ABORT, 'revocation records cannot be deleted'); END;
CREATE TRIGGER order_lines_frozen BEFORE UPDATE ON sales_order_items
WHEN (SELECT status FROM sales_orders WHERE id = OLD.order_id) <> 'draft'
BEGIN SELECT RAISE(ABORT, 'order lines are frozen once invoiced'); END;
`,
  },
  {
    version: 2,
    name: 'packages-and-distribution',
    sql: `
-- ---------------------------------------------------------------- packaging (FR-185..FR-199)
CREATE TABLE encrypted_packages (
  id TEXT PRIMARY KEY,                 -- packageId from the signed manifest
  product_id TEXT NOT NULL REFERENCES products(id),
  kind TEXT NOT NULL CHECK (kind IN ('full','update')),
  version TEXT NOT NULL,
  previous_version TEXT,
  file TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  manifest BLOB NOT NULL,              -- signed COSE manifest
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL,
  UNIQUE (product_id, kind, version)
);
CREATE TABLE package_resources (
  package_id TEXT NOT NULL REFERENCES encrypted_packages(id),
  name TEXT NOT NULL,
  role TEXT NOT NULL,
  asset_id TEXT REFERENCES database_assets(id),
  size_bytes INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  PRIMARY KEY (package_id, name)
);

-- ---------------------------------------------------------------- distribution (FR-175..FR-184)
CREATE TABLE distributors (
  id TEXT PRIMARY KEY,                 -- short code, e.g. emea-01
  name TEXT NOT NULL,
  contact_email TEXT,
  territories TEXT NOT NULL DEFAULT '[]',   -- JSON array of ISO country codes
  commission_bp INTEGER NOT NULL DEFAULT 0 CHECK (commission_bp BETWEEN 0 AND 10000),
  currency TEXT NOT NULL REFERENCES currencies(code),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
  sign_public TEXT,                    -- distributor's own Ed25519 key (from its registration request)
  kx_public TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE distributor_pricing (
  distributor_id TEXT NOT NULL REFERENCES distributors(id),
  edition_id TEXT NOT NULL REFERENCES product_editions(id),
  wholesale_minor INTEGER NOT NULL CHECK (wholesale_minor >= 0),
  PRIMARY KEY (distributor_id, edition_id)
);
CREATE TABLE distributor_quotas (
  id TEXT PRIMARY KEY,
  distributor_id TEXT NOT NULL REFERENCES distributors(id),
  edition_id TEXT NOT NULL REFERENCES product_editions(id),
  licenses INTEGER NOT NULL CHECK (licenses > 0),
  valid_until TEXT NOT NULL,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL
);
CREATE TABLE distributor_certificates (
  id TEXT PRIMARY KEY,
  distributor_id TEXT NOT NULL REFERENCES distributors(id),
  cert BLOB NOT NULL,
  kit BLOB NOT NULL,                   -- signed distributor kit (.dkit)
  not_after TEXT NOT NULL,
  issued_at TEXT NOT NULL,
  issued_by TEXT NOT NULL
);
CREATE TABLE distributor_sales (
  license_id TEXT PRIMARY KEY REFERENCES licenses(id),
  distributor_id TEXT NOT NULL REFERENCES distributors(id),
  sales_file_seq INTEGER NOT NULL,
  edition_id TEXT REFERENCES product_editions(id),
  customer_id TEXT NOT NULL REFERENCES customers(id),
  currency TEXT NOT NULL,
  price_minor INTEGER NOT NULL,        -- end-customer price reported by the distributor
  wholesale_minor INTEGER NOT NULL,    -- what the distributor owes
  commission_minor INTEGER NOT NULL,
  sold_at TEXT NOT NULL,
  imported_at TEXT NOT NULL,
  imported_by TEXT NOT NULL,
  over_quota INTEGER NOT NULL DEFAULT 0,
  outside_territory INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE distributor_sales_files (
  distributor_id TEXT NOT NULL REFERENCES distributors(id),
  seq INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  records INTEGER NOT NULL,
  imported_at TEXT NOT NULL,
  imported_by TEXT NOT NULL,
  PRIMARY KEY (distributor_id, seq)
);
CREATE TABLE commissions (
  id TEXT PRIMARY KEY,
  distributor_id TEXT NOT NULL REFERENCES distributors(id),
  period TEXT NOT NULL,                -- YYYY-MM
  currency TEXT NOT NULL,
  licenses INTEGER NOT NULL,
  wholesale_minor INTEGER NOT NULL,
  commission_minor INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL,
  UNIQUE (distributor_id, period, currency)
);
CREATE TRIGGER distributor_sales_immutable BEFORE UPDATE ON distributor_sales
BEGIN SELECT RAISE(ABORT, 'distributor sales records are immutable'); END;
CREATE TRIGGER distributor_sales_no_delete BEFORE DELETE ON distributor_sales
BEGIN SELECT RAISE(ABORT, 'distributor sales records cannot be deleted'); END;
`,
  },
  {
    version: 3,
    name: 'background-jobs',
    sql: `
-- Background protection jobs with progress and cancellation (FR-057/058).
CREATE TABLE encryption_jobs_v3 (
  id TEXT PRIMARY KEY,
  asset_id TEXT,
  product_id TEXT,
  kind TEXT NOT NULL DEFAULT 'edb' CHECK (kind IN ('edb','sqlcipher')),
  source TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('queued','running','done','failed','cancelled')),
  progress_done INTEGER NOT NULL DEFAULT 0,
  progress_total INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  started_by TEXT NOT NULL
);
INSERT INTO encryption_jobs_v3 (id, asset_id, source, status, error, started_at, finished_at, started_by)
  SELECT id, asset_id, source, status, error, started_at, finished_at, started_by FROM encryption_jobs;
DROP TABLE encryption_jobs;
ALTER TABLE encryption_jobs_v3 RENAME TO encryption_jobs;
CREATE INDEX encryption_jobs_started ON encryption_jobs(started_at);
`,
  },
  {
    version: 4,
    name: 'site-licences',
    sql: `
-- Concurrent / network editions served by a site licence server (FR-085, FR-086) and usage limits (FR-094).
ALTER TABLE product_editions ADD COLUMN seats INTEGER CHECK (seats IS NULL OR seats >= 1);
ALTER TABLE product_editions ADD COLUMN usage_limit INTEGER CHECK (usage_limit IS NULL OR usage_limit >= 0);
`,
  },
  {
    version: 5,
    name: 'root-key-ceremony',
    sql: `
-- Certificates the root signs on an offline machine: what the studio asked for, and what came back (SRS 11.2).
CREATE TABLE cert_requests (
  fingerprint TEXT PRIMARY KEY,
  purpose TEXT NOT NULL CHECK (purpose IN ('issuer','distributor')),
  subject TEXT NOT NULL,
  request BLOB NOT NULL,
  cert_payload BLOB NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('open','fulfilled','cancelled')),
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL
);
CREATE TABLE root_certificates (
  id TEXT PRIMARY KEY,
  purpose TEXT NOT NULL CHECK (purpose IN ('issuer','distributor')),
  subject TEXT NOT NULL,
  key_id TEXT NOT NULL,
  certificate BLOB NOT NULL,
  not_before INTEGER NOT NULL,
  not_after INTEGER NOT NULL,
  request_fingerprint TEXT REFERENCES cert_requests(fingerprint),
  imported_at TEXT NOT NULL,
  imported_by TEXT NOT NULL
);
CREATE INDEX root_certificates_subject ON root_certificates(purpose, subject);
-- Issuer or distributor keys withdrawn after a compromise (FR-070): every later revocation list carries them.
CREATE TABLE revoked_issuer_keys (
  key_id TEXT PRIMARY KEY,
  reason TEXT NOT NULL,
  seq INTEGER NOT NULL,
  revoked_at TEXT NOT NULL,
  revoked_by TEXT NOT NULL
);
`,
  },
];
