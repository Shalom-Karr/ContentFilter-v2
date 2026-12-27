import { Env, Account, Device } from './types';
import { queryAll, queryOne } from './db';
import { sha256Hex } from './middleware';

// Must match FilterCategory in agent/src/config/mod.rs. The agent leaves out a name it does not know.
const CATEGORIES = [
  'Adult', 'Gambling', 'Malware', 'SocialMedia', 'Videos', 'Music', 'Gaming', 'Drugs', 'Violence', 'Proxy', 'Dating', 'Chat',
  'Weapons', 'AlcoholTobacco', 'RemoteControl', 'Piracy', 'Ai', 'Comics', 'Astrology', 'Gossip', 'Sports', 'Forums', 'Webmail',
  'FileSharing', 'Crypto', 'Money', 'Jobs', 'Travel', 'Food', 'Shopping', 'News', 'Health', 'Education', 'Religion', 'ShortLinks', 'Ads',
];
const FILE_KINDS = ['video', 'audio', 'images', 'programs'];
export const DEFAULT_CATEGORIES = ['Adult', 'Gambling', 'Malware', 'Drugs', 'Proxy', 'Dating', 'Violence'];

/** How it is decided whether a site opens. Must match Mode in agent/src/config/mod.rs. */
const MODES = ['sites', 'kinds', 'all'] as const;
export type Mode = typeof MODES[number];

export interface PauseCommand {
  id: string;
  expires_at: string | null;
}

/** What opens during set hours. Must match Opens in agent/src/config/mod.rs. */
const OPENS = ['nothing', 'list'] as const;

/** Hours in which less opens, in minutes after midnight. An end before the start means the next morning. */
export interface Schedule {
  days: number[];
  start: number;
  end: number;
  /** Missing in hours from before 0.5.1: then the list stays open in the mode "all" only. */
  opens?: typeof OPENS[number];
}

/** For how many minutes a site can be asked for and opened. 0 is always. The same in agent/src/blockpage/server.rs and dashboard/app.js. */
export const OPEN_FOR = new Map<unknown, string>([[15, '15 minutes'], [60, '1 hour'], [1440, '1 day'], [10080, '1 week'], [0, 'always']]);
/** True in SQL for an approval that is not over. */
export const STILL_OPEN = "status = 'approved' AND (open_until IS NULL OR datetime(open_until) > datetime('now'))";

/** The sites open on request. A site that was approved more than once is here with the approval that lasts longest. */
export const openedSites = (env: Env, deviceId: string) => queryAll<{ id: string; domain: string; open_until: string | null }>(
  env.DB,
  `SELECT id, domain, open_until FROM (
     SELECT id, domain, open_until, ROW_NUMBER() OVER (PARTITION BY domain ORDER BY open_until IS NULL DESC, open_until DESC, id) AS place
     FROM unblock_requests WHERE device_id = ? AND ${STILL_OPEN}
   ) WHERE place = 1 ORDER BY domain`,
  [deviceId]
);

/** A program that may go online from a folder the person can change. Must match OnlineProgram in agent/src/config/mod.rs. */
export interface OnlineProgram {
  program: string;
  publisher: string;
}

export interface DevicePolicy {
  categories: string[];
  allowed_categories: string[];
  mode: Mode;
  whitelisted_domains: string[];
  /** Which of these close again, and when. A filter before 0.5.2 does not read this: for it the site leaves the list. */
  site_ends: { site: string; until: string }[];
  blacklisted_domains: string[];
  blocked_apps: string[];
  whitelist_only: boolean;
  watch_only: boolean;
  full_block: boolean;
  allowed_programs: string[];
  safe_search: boolean;
  allow_work_tools: boolean;
  strict_udp: boolean;
  only_installed: boolean;
  online_programs: OnlineProgram[];
  update_requested: string | null;
  inspect_https: boolean;
  blocked_pages: string[];
  blocked_files: string[];
  private_sites: string[];
  schedules: Schedule[];
  utc_offset_minutes: number;
  pin_hash: string | null;
  max_pause_minutes: number;
  pin_permissions: string[];
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : [];
}

function schedules(value: unknown): Schedule[] {
  const isMinute = (v: unknown): v is number => Number.isInteger(v) && (v as number) >= 0 && (v as number) < 1440;
  return (Array.isArray(value) ? value : [])
    .filter(s => Array.isArray(s?.days) && isMinute(s.start) && isMinute(s.end) && s.start !== s.end)
    .map(s => ({ days: s.days.filter((d: unknown) => Number.isInteger(d) && (d as number) >= 0 && (d as number) <= 6), start: s.start, end: s.end, ...(OPENS.includes(s.opens) && { opens: s.opens }) }));
}

/** Whether hours name something to open that does not exist. */
export function hoursProblem(settings: Record<string, unknown>): string | null {
  const rows = Array.isArray(settings.schedules) ? settings.schedules : [];
  return rows.some(s => s?.opens !== undefined && !OPENS.includes(s.opens)) ? 'During set hours either nothing opens, or only the sites on the list.' : null;
}

/** The hours in which a PC with this version would not do what was chosen, because it does not know the choice. */
export function hoursNotKept(settings: Record<string, unknown>, version: string | null | undefined): string[] {
  const older = (than: string) => !!version && version.localeCompare(than, undefined, { numeric: true }) < 0;
  if (!older('0.5.1')) return [];
  // Before 0.5.0 the list stayed open in every mode.
  const does = modeOf(settings) === 'all' || older('0.5.0') ? 'list' : 'nothing';
  return schedules(settings.schedules).filter(s => s.opens && s.opens !== does).map(s => JSON.stringify(s));
}

/** Worked out here on every sync, so summer time changes reach the PC. */
export function utcOffsetMinutes(timeZone: unknown, now = new Date()): number {
  try {
    const name = new Intl.DateTimeFormat('en-US', { timeZone: String(timeZone ?? 'UTC'), timeZoneName: 'longOffset' })
      .formatToParts(now).find(p => p.type === 'timeZoneName')?.value;
    const [, sign, hours, minutes] = name?.match(/GMT([+-])(\d\d):(\d\d)/) ?? [];
    return sign ? Number(`${sign}1`) * (Number(hours) * 60 + Number(minutes)) : 0;
  } catch {
    return 0;
  }
}

/** `host/path`, in the one spelling the agent compares with. Empty if there is no path: that is a whole site. */
function normalizePage(input: string): string {
  try {
    const url = new URL(/^[a-z]+:\/\//i.test(input.trim()) ? input.trim() : `https://${input.trim()}`);
    const path = decodeURIComponent(url.pathname).toLowerCase().replace(/\/+/g, '/').replace(/\/$/, '');
    return path ? url.hostname.replace(/^www\./, '') + path + url.search.toLowerCase() : '';
  } catch {
    return '';
  }
}

function appName(input: string): string {
  const name = input.trim().toLowerCase().replace(/^.*[\\/]/, '');
  return !name || name.endsWith('.exe') ? name : `${name}.exe`;
}

const MOST_PROGRAMS = 200;

/** Why Full Internet Block cannot be saved like this, or null. Puts the names of the programs in one spelling. */
export function fullBlockProblem(settings: Record<string, unknown>, watching: boolean): string | null {
  if (settings.full_block !== undefined && typeof settings.full_block !== 'boolean') return 'Full Internet Block is either on or off.';
  if (settings.full_block === true && watching) return 'Watch-only mode and Full Internet Block cannot both be on. Turn one off first.';
  if (settings.allowed_programs === undefined) return null;
  const names = strings(settings.allowed_programs).map(appName);
  if (!Array.isArray(settings.allowed_programs) || names.length !== settings.allowed_programs.length || !names.every(isFileName)) {
    return 'Enter the file name of a program, for example winword.exe.';
  }
  settings.allowed_programs = [...new Set(names)];
  return names.length > MOST_PROGRAMS ? `The list can hold ${MOST_PROGRAMS} programs.` : null;
}

const isOnlineProgram = (p: any): p is OnlineProgram =>
  typeof p?.program === 'string' && /^[^\\/:*?"<>|\x00-\x1f]{1,100}$/.test(p.program) && typeof p.publisher === 'string' && /^[^\x00-\x1f]{1,200}$/.test(p.publisher);

/** The list in one spelling, each program once. The PC compares both parts exactly. */
function onlinePrograms(value: unknown): OnlineProgram[] {
  const found = (Array.isArray(value) ? value : []).filter(isOnlineProgram).map(p => ({ program: p.program.toLowerCase(), publisher: p.publisher }));
  return found.filter((p, i) => found.findIndex(other => other.program === p.program && other.publisher === p.publisher) === i);
}

/** Why the choice of programs that go online cannot be saved like this, or null. */
export function onlineProblem(settings: Record<string, unknown>): string | null {
  if (settings.only_installed !== undefined && typeof settings.only_installed !== 'boolean') return 'Only installed programs can go online: this is either on or off.';
  const list = settings.online_programs;
  if (list === undefined) return null;
  if (!Array.isArray(list) || !list.every(isOnlineProgram)) return 'A program is allowed online by its name and its maker.';
  return list.length > MOST_PROGRAMS ? `The list can hold ${MOST_PROGRAMS} programs.` : null;
}

const isFileName = (name: string): boolean => /^[^\\/:*?"<>|\x00-\x1f]{1,100}\.exe$/.test(name);

export function normalizeDomain(input: string): string {
  return input.trim().toLowerCase()
    .replace(/^[a-z]+:\/\//, '')
    .replace(/[/?#:].*$/, '')
    .replace(/^\*\./, '')
    .replace(/\.$/, '');
}

/** Endings under which anyone gets a site. A short list, not all there are. */
const SHARED_ENDINGS = /^(?:(?:ac|co|com|edu|gov|net|org)\.[a-z]{2}|(?:ltd|me|nhs|plc|sch)\.uk|(?:go|ne|or)\.(?:jp|kr)|(?:k12|muni)\.il)$/;

/** One site. Allowing "com" or "co.uk" would open everything under it, also in the locked categories. */
export const isOneSite = (site: string): boolean =>
  site.length <= 253 && /^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/.test(site) && !SHARED_ENDINGS.test(site);

/** The categories that are really on. A PC without a saved list uses the defaults. */
export function categoriesOf(settings: Record<string, unknown>): string[] {
  if (settings.categories === undefined) return DEFAULT_CATEGORIES;
  // Videos and music were one category before 0.5.0.
  const names = strings(settings.categories).flatMap(c => c === 'Streaming' ? ['Videos', 'Music'] : [c]);
  return [...new Set(names)].filter(c => CATEGORIES.includes(c));
}

/** The kinds of sites that open in the mode "kinds". A kind that is also blocked stays blocked. */
export function allowedCategoriesOf(settings: Record<string, unknown>): string[] {
  const blocked = categoriesOf(settings);
  return [...new Set(strings(settings.allowed_categories))].filter(c => CATEGORIES.includes(c) && !blocked.includes(c));
}

/** Settings from before 0.5.0 have only `whitelist_only`. */
function modeOf(settings: Record<string, unknown>): Mode {
  return MODES.find(mode => mode === settings.mode) ?? (settings.whitelist_only === true ? 'sites' : 'all');
}

/** The categories this account may not turn off or allow. */
export function lockedCategories(account: Account): string[] {
  if (account.role === 'super_admin') return [];
  const unlocked = strings(JSON.parse(account.unlocked_categories));
  return DEFAULT_CATEGORIES.filter(c => !unlocked.includes(c));
}

export async function buildPolicy(env: Env, device: Device): Promise<{ revision: string; policy: DevicePolicy; pause: PauseCommand | null; pauseAskedAt: string | null }> {
  const settings = JSON.parse(device.settings || '{}') as Record<string, unknown>;

  const approved = await openedSites(env, device.id);
  const listed = strings(settings.whitelisted_domains).map(normalizeDomain);

  const policy: DevicePolicy = {
    categories: categoriesOf(settings),
    allowed_categories: allowedCategoriesOf(settings),
    mode: modeOf(settings),
    whitelisted_domains: [...new Set([...listed, ...approved.map(a => normalizeDomain(a.domain))].filter(isOneSite))],
    site_ends: approved.flatMap(a => a.open_until && !listed.includes(a.domain) ? [{ site: a.domain, until: a.open_until }] : []),
    blacklisted_domains: [...new Set(strings(settings.blacklisted_domains).map(normalizeDomain).filter(Boolean))],
    blocked_apps: [...new Set(strings(settings.blocked_apps).map(appName).filter(Boolean))],
    // For a filter that does not know modes: too strict is better than open.
    whitelist_only: modeOf(settings) !== 'all',
    watch_only: settings.watch_only === true && settings.full_block !== true,
    full_block: settings.full_block === true,
    allowed_programs: [...new Set(strings(settings.allowed_programs).map(appName).filter(isFileName))],
    safe_search: settings.safe_search !== false,
    allow_work_tools: settings.allow_work_tools === true,
    strict_udp: settings.strict_udp === true,
    only_installed: settings.only_installed === true,
    online_programs: onlinePrograms(settings.online_programs),
    update_requested: typeof settings.update_requested === 'string' ? settings.update_requested : null,
    inspect_https: settings.inspect_https === true,
    blocked_pages: [...new Set(strings(settings.blocked_pages).map(normalizePage).filter(Boolean))],
    blocked_files: strings(settings.blocked_files).filter(f => FILE_KINDS.includes(f)),
    private_sites: [...new Set(strings(settings.private_sites).map(normalizeDomain).filter(isOneSite))],
    schedules: schedules(settings.schedules),
    utc_offset_minutes: utcOffsetMinutes(settings.timezone),
    pin_hash: device.pin_hash,
    max_pause_minutes: device.max_pause_minutes ?? 0,
    pin_permissions: strings(JSON.parse(device.pin_permissions || '[]')).filter(p => p === 'pause'),
  };

  const last = await queryOne<{ id: string; started_at: string; expires_at: string; cancelled: number }>(
    env.DB,
    'SELECT id, started_at, expires_at, cancelled FROM device_pauses WHERE device_id = ? ORDER BY rowid DESC LIMIT 1',
    [device.id]
  );
  const pause = last ? { id: `${last.id}:${last.cancelled}`, expires_at: last.cancelled ? null : last.expires_at } : null;

  // With the version: an older filter saved this policy without the settings it did not know, and takes over only a new revision.
  return { revision: await sha256Hex(JSON.stringify({ policy, pause, version: device.agent_version })), policy, pause, pauseAskedAt: last?.started_at ?? null };
}
