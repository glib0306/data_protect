/**
 * Local authentication and RBAC (SRS §6, §20.1, §20.2).
 *
 * - Passwords: Argon2id (PHC string), minimum length 12.
 * - Lockout: 5 consecutive failures lock the account for 15 minutes.
 * - Sessions: 256-bit random bearer tokens; only SHA-256(token) is stored.
 *   8 h absolute lifetime, 30 min idle timeout.
 * - Separation of duties: built-in roles never mix key custody with sales.
 */
import * as crypto from 'crypto';
import { argon2Verify, argon2id } from 'hash-wasm';
import { AuditLog } from '../core/audit';
import { Db, nowIso, uuid } from './db';

export const PERMISSIONS: Record<string, string> = {
  'users.manage': 'Create users, assign roles',
  'keys.manage': 'Key vault: rotate, back up, distributor certificates',
  'assets.read': 'Inspect databases and protected assets',
  'assets.protect': 'Encrypt / protect databases and files',
  'products.read': 'View product catalogue',
  'products.write': 'Manage products, editions, versions, prices',
  'customers.read': 'View customers',
  'customers.write': 'Manage customers',
  'sales.read': 'View orders and invoices',
  'sales.write': 'Create orders, issue invoices',
  'sales.price_override': 'Sell below/above list price (customer-specific or promotional pricing)',
  'payments.write': 'Record payments',
  'refunds.write': 'Issue refunds and credit notes',
  'devices.write': 'Import activation requests',
  'licenses.read': 'View licences',
  'licenses.issue': 'Issue licences for paid orders',
  'licenses.approve_exception': 'Approve licence issuance before payment',
  'licenses.revoke': 'Revoke licences and devices',
  'packages.build': 'Build signed product packages and updates',
  'distributors.manage': 'Distributors: pricing, quotas, kits, sales import, commissions',
  'reports.read': 'Dashboards and reports',
  'audit.read': 'Read and verify the audit log',
  'settings.manage': 'System settings, currencies, tax rules',
};

const ALL = Object.keys(PERMISSIONS);
export const BUILTIN_ROLES: Record<string, { description: string; permissions: string[] }> = {
  super_admin: { description: 'Complete system administration', permissions: ALL },
  security_admin: { description: 'Security configuration', permissions: ['users.manage', 'audit.read', 'settings.manage', 'licenses.read'] },
  key_custodian: { description: 'Cryptographic key protection', permissions: ['keys.manage', 'audit.read'] },
  database_engineer: { description: 'Database processing', permissions: ['assets.read', 'assets.protect', 'products.read', 'packages.build'] },
  product_manager: { description: 'Commercial product management', permissions: ['products.read', 'products.write', 'assets.read', 'reports.read', 'packages.build'] },
  license_manager: {
    description: 'Permission generation',
    permissions: ['licenses.read', 'licenses.issue', 'licenses.revoke', 'devices.write', 'customers.read', 'products.read', 'sales.read', 'assets.read'],
  },
  sales_manager: {
    description: 'Sales supervision',
    permissions: ['sales.read', 'sales.write', 'sales.price_override', 'customers.read', 'customers.write', 'products.read', 'reports.read', 'licenses.read', 'licenses.approve_exception', 'distributors.manage'],
  },
  sales_operator: { description: 'Sales transactions', permissions: ['sales.read', 'sales.write', 'customers.read', 'customers.write', 'products.read'] },
  accountant: { description: 'Financial administration', permissions: ['sales.read', 'payments.write', 'refunds.write', 'customers.read', 'reports.read'] },
  auditor: { description: 'Compliance and audit inspection', permissions: ['audit.read', 'reports.read', 'sales.read', 'licenses.read', 'customers.read', 'products.read', 'assets.read'] },
};

const MAX_FAILURES = 5;
const LOCK_MINUTES = 15;
const SESSION_HOURS = 8;
const IDLE_MINUTES = 30;

export class AuthError extends Error {
  constructor(message: string, readonly status: 401 | 403 | 423 = 401) {
    super(message);
  }
}

export interface Principal {
  userId: string;
  username: string;
  permissions: Set<string>;
}

async function hashPassword(password: string): Promise<string> {
  if (password.length < 12) throw new Error('password must be at least 12 characters');
  return argon2id({ password, salt: crypto.randomBytes(16), parallelism: 1, iterations: 3, memorySize: 19 * 1024, hashLength: 32, outputType: 'encoded' });
}

/** Idempotent: creates permission rows and built-in roles. */
export function seedRbac(db: Db): void {
  db.transaction(() => {
    for (const [code, d] of Object.entries(PERMISSIONS)) db.prepare('INSERT OR IGNORE INTO permissions VALUES (?, ?)').run(code, d);
    for (const [name, r] of Object.entries(BUILTIN_ROLES)) {
      db.prepare('INSERT OR IGNORE INTO roles VALUES (?, ?, ?, 1)').run(name, name, r.description);
      for (const p of r.permissions) db.prepare('INSERT OR IGNORE INTO role_permissions VALUES (?, ?)').run(name, p);
    }
  })();
}

export class AuthService {
  constructor(private readonly db: Db, private readonly audit: AuditLog) {}

  async createUser(username: string, displayName: string, password: string, roles: string[], actor: string): Promise<string> {
    if (!/^[a-zA-Z0-9._-]{3,64}$/.test(username)) throw new Error('username: 3-64 letters, digits, . _ -');
    for (const r of roles) if (!this.db.prepare('SELECT 1 FROM roles WHERE id = ?').get(r)) throw new Error(`unknown role ${r}`);
    const id = uuid();
    const hash = await hashPassword(password);
    this.db.transaction(() => {
      this.db.prepare(`INSERT INTO users (id, username, display_name, password_hash, created_at) VALUES (?, ?, ?, ?, ?)`).run(id, username, displayName, hash, nowIso());
      for (const r of roles) this.db.prepare('INSERT INTO user_roles VALUES (?, ?)').run(id, r);
    })();
    this.audit.append(actor, 'user.create', username, { roles: roles.join(',') });
    return id;
  }

  setRoles(userId: string, roles: string[], actor: string): void {
    const u = this.db.prepare('SELECT username FROM users WHERE id = ?').get(userId) as { username: string } | undefined;
    if (!u) throw new Error('unknown user');
    for (const r of roles) if (!this.db.prepare('SELECT 1 FROM roles WHERE id = ?').get(r)) throw new Error(`unknown role ${r}`);
    this.db.transaction(() => {
      this.db.prepare('DELETE FROM user_roles WHERE user_id = ?').run(userId);
      for (const r of roles) this.db.prepare('INSERT INTO user_roles VALUES (?, ?)').run(userId, r);
      this.db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId); // re-login picks up new rights
    })();
    this.audit.append(actor, 'user.roles.set', u.username, { roles: roles.join(',') }); // FR-248
  }

  async changePassword(userId: string, newPassword: string, actor: string): Promise<void> {
    const hash = await hashPassword(newPassword);
    this.db.prepare('UPDATE users SET password_hash = ?, must_change_password = 0, failed_logins = 0, locked_until = NULL WHERE id = ?').run(hash, userId);
    this.db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
    this.audit.append(actor, 'user.password.change', userId, {});
  }

  async login(username: string, password: string, remoteAddr: string | null): Promise<{ token: string; expiresAt: string; user: { id: string; username: string; displayName: string; permissions: string[] } }> {
    const u = this.db.prepare('SELECT * FROM users WHERE username = ?').get(username) as any;
    const fail = (reason: string, status: 401 | 423 = 401): never => {
      this.audit.append(username, 'auth.login.failed', username, { reason, remoteAddr }); // FR-241
      throw new AuthError(status === 423 ? 'account locked; try again later' : 'invalid username or password', status);
    };
    if (!u) {
      await hashPassword('timing-equaliser-pw'); // similar cost whether or not the user exists
      return fail('unknown user');
    }
    if (u.status !== 'active') return fail('disabled');
    if (u.locked_until && new Date(u.locked_until) > new Date()) return fail('locked', 423);
    const ok = await argon2Verify({ password, hash: u.password_hash });
    if (!ok) {
      const n = u.failed_logins + 1;
      const lock = n >= MAX_FAILURES ? new Date(Date.now() + LOCK_MINUTES * 60_000).toISOString() : null;
      this.db.prepare('UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?').run(lock ? 0 : n, lock, u.id);
      if (lock) this.audit.append('system', 'auth.account.locked', username, { minutes: LOCK_MINUTES });
      return fail('bad password');
    }
    const token = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + SESSION_HOURS * 3600_000).toISOString();
    this.db.transaction(() => {
      this.db.prepare('UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = ? WHERE id = ?').run(nowIso(), u.id);
      this.db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(nowIso());
      this.db.prepare('INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?)').run(this.tokenHash(token), u.id, nowIso(), expiresAt, nowIso(), remoteAddr);
    })();
    this.audit.append(username, 'auth.login', username, { remoteAddr });
    return { token, expiresAt, user: { id: u.id, username: u.username, displayName: u.display_name, permissions: [...this.permissionsOf(u.id)] } };
  }

  logout(token: string): void {
    this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(this.tokenHash(token));
  }

  private tokenHash(token: string): string {
    return crypto.createHash('sha256').update(token).digest('hex');
  }

  permissionsOf(userId: string): Set<string> {
    const rows = this.db
      .prepare('SELECT DISTINCT rp.permission_code AS p FROM user_roles ur JOIN role_permissions rp ON rp.role_id = ur.role_id WHERE ur.user_id = ?')
      .all(userId) as { p: string }[];
    return new Set(rows.map((r) => r.p));
  }

  authenticate(token: string | undefined): Principal {
    if (!token) throw new AuthError('authentication required');
    const s = this.db
      .prepare('SELECT s.*, u.username, u.status FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?')
      .get(this.tokenHash(token)) as any;
    const now = new Date();
    if (!s || s.status !== 'active') throw new AuthError('invalid session');
    if (new Date(s.expires_at) < now || now.getTime() - new Date(s.last_seen_at).getTime() > IDLE_MINUTES * 60_000) {
      this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(s.token_hash);
      throw new AuthError('session expired');
    }
    this.db.prepare('UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?').run(now.toISOString(), s.token_hash);
    return { userId: s.user_id, username: s.username, permissions: this.permissionsOf(s.user_id) };
  }

  static require(p: Principal, permission: string): void {
    if (!p.permissions.has(permission)) throw new AuthError(`missing permission ${permission}`, 403);
  }
}
