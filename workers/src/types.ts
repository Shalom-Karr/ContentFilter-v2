export interface Env {
  DB: D1Database;
  /** Needed once, to create the owner's account on a new server. */
  BOOTSTRAP_SECRET?: string;
  RESEND_API_KEY: string;
  /** Protects the codes in the database, see codes.ts. With another value, open codes end and recovery codes are made again. */
  JWT_SECRET: string;
  /** Reads the support mail. A key of its own, because the sending key should only be able to send. */
  RESEND_READ_KEY?: string;
  ASSETS?: { fetch: (request: Request) => Promise<Response> };
}

export interface Account {
  id: string;
  email: string;
  password_hash: string;
  name: string;
  /** `user` is a family account: its own PCs only, no approval, and at most MOST_FAMILY_PCS of them. */
  role: 'super_admin' | 'it_partner' | 'user';
  status: 'pending' | 'pending_verification' | 'approved' | 'denied' | 'suspended';
  parent_id: string | null;
  organization: string | null;
  application_reason: string | null;
  unlocked_categories: string;
  reviewed_at: string | null;
  reviewed_by: string | null;
  created_at: string;
}

export interface Device {
  id: string;
  device_id: string;
  name: string;
  managed_by: string;
  /** The IT partner in charge of a family's PC. */
  partner_id: string | null;
  pin_hash: string | null;
  max_pause_minutes: number;
  pin_permissions: string;
  settings: string;
  last_heartbeat: string | null;
  token_hash: string | null;
  applied_revision: string | null;
  agent_version: string | null;
  update_state: string | null;
  unprotected: number;
  reported: string | null;
  removed_at: string | null;
  request_id: string | null;
  recovery_code: string | null;
  recovery_hash: string | null;
  recovery_next_code: string | null;
  recovery_next_hash: string | null;
  recovery_shown_at: string | null;
  applied_at: string | null;
  created_at: string;
}

export interface DevicePause {
  id: string;
  device_id: string;
  started_at: string;
  expires_at: string;
  cancelled: number;
  created_by: string;
}

export interface UnblockRequest {
  id: string;
  device_id: string;
  domain: string;
  reason: string | null;
  status: 'pending' | 'approved' | 'denied' | 'revoked';
  reviewed_by: string | null;
  created_at: string;
  reviewed_at: string | null;
  /** 0 is always. Null from a filter before 0.5.2, which asks for no time. */
  asked_minutes: number | null;
  /** When an approved site closes again. Null is never. */
  open_until: string | null;
}

export interface ActivityLog {
  id: string;
  device_id: string;
  event_type: string;
  details: string | null;
  created_at: string;
}

export interface BlocklistEntry {
  id: string;
  category: string;
  domain: string;
  added_by: string | null;
  created_at: string;
}

export interface RequestContext {
  account?: Account;
  device?: Device;
}
