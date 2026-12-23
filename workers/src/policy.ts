import { Env, Device } from './types';
import { queryAll, queryOne } from './db';
import { sha256Hex } from './middleware';

// Must match FilterCategory in agent/src/config/mod.rs; an unknown name would fail the agent's parse.
const CATEGORIES = ['Adult', 'Gambling', 'Malware', 'SocialMedia', 'Streaming', 'Gaming', 'Drugs', 'Violence', 'Proxy'];
export const DEFAULT_CATEGORIES = ['Adult', 'Gambling', 'Malware', 'Drugs', 'Proxy'];

export interface PauseCommand {
  id: string;
  expires_at: string | null;
}

export interface DevicePolicy {
  categories: string[];
  whitelisted_domains: string[];
  blacklisted_domains: string[];
  blocked_apps: string[];
  whitelist_only: boolean;
  pin_hash: string | null;
  max_pause_minutes: number;
  pin_permissions: string[];
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : [];
}

export function normalizeDomain(input: string): string {
  return input.trim().toLowerCase()
    .replace(/^[a-z]+:\/\//, '')
    .replace(/[/?#:].*$/, '')
    .replace(/^\*\./, '')
    .replace(/\.$/, '');
}

export async function buildPolicy(env: Env, device: Device): Promise<{ revision: string; policy: DevicePolicy; pause: PauseCommand | null }> {
  const settings = JSON.parse(device.settings || '{}') as Record<string, unknown>;

  const approved = await queryAll<{ domain: string }>(
    env.DB,
    "SELECT DISTINCT domain FROM unblock_requests WHERE device_id = ? AND status = 'approved' ORDER BY domain",
    [device.id]
  );
  const allow = [...strings(settings.whitelisted_domains), ...approved.map(a => a.domain)];

  const policy: DevicePolicy = {
    categories: settings.categories === undefined
      ? DEFAULT_CATEGORIES
      : strings(settings.categories).filter(c => CATEGORIES.includes(c)),
    whitelisted_domains: [...new Set(allow.map(normalizeDomain).filter(Boolean))],
    blacklisted_domains: [...new Set(strings(settings.blacklisted_domains).map(normalizeDomain).filter(Boolean))],
    blocked_apps: strings(settings.blocked_apps),
    whitelist_only: settings.whitelist_only === true,
    pin_hash: device.pin_hash,
    max_pause_minutes: device.max_pause_minutes ?? 0,
    pin_permissions: strings(JSON.parse(device.pin_permissions || '[]')),
  };

  const last = await queryOne<{ id: string; expires_at: string; cancelled: number }>(
    env.DB,
    'SELECT id, expires_at, cancelled FROM device_pauses WHERE device_id = ? ORDER BY rowid DESC LIMIT 1',
    [device.id]
  );
  const pause = last ? { id: `${last.id}:${last.cancelled}`, expires_at: last.cancelled ? null : last.expires_at } : null;

  return { revision: await sha256Hex(JSON.stringify({ policy, pause })), policy, pause };
}
