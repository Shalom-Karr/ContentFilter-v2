export interface Env {
  DB: D1Database;
  JWT_SECRET: string;
  RESEND_API_KEY: string;
  ASSETS?: { fetch: (request: Request) => Promise<Response> };
}

export interface Account {
  id: string;
  email: string;
  password_hash: string;
  name: string;
  role: 'super_admin' | 'it_partner' | 'user';
  status: 'pending' | 'pending_verification' | 'approved' | 'denied' | 'suspended';
  parent_id: string | null;
  organization: string | null;
  application_reason: string | null;
  reviewed_at: string | null;
  reviewed_by: string | null;
  created_at: string;
}

export interface Device {
  id: string;
  device_id: string;
  name: string;
  managed_by: string;
  pin_hash: string | null;
  max_pause_minutes: number;
  pin_permissions: string;
  settings: string;
  last_heartbeat: string | null;
  token_hash: string | null;
  applied_revision: string | null;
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
  status: 'pending' | 'approved' | 'denied';
  reviewed_by: string | null;
  created_at: string;
  reviewed_at: string | null;
}

export interface UninstallChallenge {
  id: string;
  device_id: string;
  challenge_code: string;
  response_code: string;
  expires_at: string;
  used: number;
  created_at: string;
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

export interface JwtPayload {
  sub: string;
  role: string;
  status: string;
  exp: number;
}

export interface RequestContext {
  account?: Account;
  device?: Device;
}
