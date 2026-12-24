import { Env, Account } from './types';
import { queryAll, queryOne } from './db';
import { adminAuth, jsonResponse, pageOf } from './middleware';

/** Longest time one question may cover. It keeps the rows read, and so the cost, within bounds. */
const MAX_DAYS = 31;
const DAY = 86400;
/** Counting stops here. The page then says "more than". */
const MAX_COUNT = 10_000;
const MAX_EXPORT = 5_000;
const TOP_SITES = 10;

const sqlTime = (seconds: number) => new Date(seconds * 1000).toISOString().slice(0, 19).replace('T', ' ');
const tooLong = () => jsonResponse({ error: `Choose at most ${MAX_DAYS} days.` }, 400);

/** The PCs this account may manage. Every query here goes through it. */
function ownPcs(account: Account): { sql: string; params: unknown[] } {
  return account.role === 'super_admin'
    ? { sql: 'SELECT id FROM devices', params: [] }
    : { sql: 'SELECT id FROM devices WHERE managed_by = ?', params: [account.id] };
}

interface PcRow {
  id: string;
  name: string;
  last_heartbeat: string | null;
  applied_revision: string | null;
  unprotected: number;
  watch_only: number;
  reported: string | null;
  update_state: string | null;
}

/** Every PC in the list with what it last said about itself, and how many people wait for an answer. */
export async function overview(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const own = ownPcs(auth.account);

  const waiting = (table: string, open: string, since: string) => queryOne<{ count: number; oldest: string | null }>(
    env.DB, `SELECT COUNT(*) AS count, MIN(${since}) AS oldest FROM ${table} WHERE ${open} AND device_id IN (${own.sql})`, own.params);
  const [pcs, requests, reports] = await Promise.all([
    queryAll<PcRow>(env.DB,
      `SELECT id, name, last_heartbeat, applied_revision, unprotected, reported, update_state,
         json_extract(settings, '$.watch_only') = 1 AS watch_only
       FROM devices WHERE removed_at IS NULL AND id IN (${own.sql}) ORDER BY name, id`, own.params),
    waiting('unblock_requests', "status = 'pending'", 'created_at'),
    waiting('problem_reports', 'done_at IS NULL', 'received_at'),
  ]);

  return jsonResponse({
    pcs: pcs.map(pc => {
      const reported = pc.reported ? JSON.parse(pc.reported) : null;
      return {
        id: pc.id,
        name: pc.name,
        last_seen: pc.last_heartbeat,
        confirmed: !!pc.applied_revision,
        watch_only: pc.watch_only === 1 || pc.unprotected === 1,
        paused_until: reported?.paused_until ?? null,
        problems: reported?.problems ?? [],
        update: pc.update_state ? JSON.parse(pc.update_state).event : null,
      };
    }),
    requests,
    reports,
  });
}

/**
 * Blocked lookups between the given times, in seconds: `edges=t0,t1,t2` gives two numbers for each PC.
 * The page chooses the times, because only it knows where a day starts for the person looking.
 */
export async function blockedStats(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const own = ownPcs(auth.account);

  const edges = (new URL(request.url).searchParams.get('edges') ?? '').split(',').map(Number);
  const inOrder = edges.every((t, i) => Number.isInteger(t) && t > 0 && t < 1e10 && (i === 0 || t > edges[i - 1]));
  if (edges.length < 2 || edges.length > MAX_DAYS + 1 || !inOrder) return jsonResponse({ error: 'Not a valid time range' }, 400);
  // An hour more, for the day summer time ends.
  if (edges[edges.length - 1] - edges[0] > MAX_DAYS * DAY + 3600) return tooLong();
  const times = edges.map(sqlTime);

  const [counts, groups] = await Promise.all([
    queryAll<{ id: string; slot: number; n: number }>(env.DB,
      `SELECT d.id, e.key AS slot, (SELECT COUNT(*) FROM activity_log a INDEXED BY idx_activity_blocked WHERE a.event_type = 'blocked' AND a.device_id = d.id
         AND a.at >= e.value ->> 0 AND a.at < e.value ->> 1) AS n
       FROM devices d CROSS JOIN json_each(?) e WHERE d.id IN (${own.sql})`,
      [JSON.stringify(times.slice(1).map((end, i) => [times[i], end])), ...own.params]),
    // Both lists from one pass over the events.
    queryAll<{ site: string | null; category: string | null; n: number }>(env.DB,
      `WITH found AS MATERIALIZED (
         SELECT site, category, COUNT(*) AS n FROM activity_log INDEXED BY idx_activity_blocked
         WHERE event_type = 'blocked' AND at >= ? AND at < ? AND device_id IN (${own.sql}) GROUP BY site, category
       )
       SELECT * FROM (SELECT site, NULL AS category, SUM(n) AS n FROM found WHERE site IS NOT NULL GROUP BY site ORDER BY n DESC, site LIMIT ${TOP_SITES})
       UNION ALL
       SELECT * FROM (SELECT NULL AS site, category, SUM(n) AS n FROM found GROUP BY category ORDER BY n DESC, category)`,
      [times[0], times[times.length - 1], ...own.params]),
  ]);

  const total = new Array<number>(times.length - 1).fill(0);
  const pcs: Record<string, number[]> = {};
  for (const { id, slot, n } of counts) {
    if (!n) continue;
    total[slot] += n;
    (pcs[id] ??= new Array(total.length).fill(0))[slot] = n;
  }
  return jsonResponse({
    total, pcs,
    sites: groups.filter(g => g.site !== null).map(({ site, n }) => ({ site, n })),
    categories: groups.filter(g => g.site === null).map(({ category, n }) => ({ category, n })),
  });
}

interface Filter { where: string; params: unknown[]; own: string }

/** What `q`, `category`, `event_type`, `device_id`, `from` and `before` ask for. Several values are separated by commas. Without `from` it is the last 30 days. */
function logFilter(url: URL, account: Account): Filter | Response {
  const time = (name: string) => {
    const text = url.searchParams.get(name);
    return text ? Math.floor(Date.parse(text) / 1000) : null;
  };
  const before = time('before'), until = before ?? Math.floor(Date.now() / 1000);
  const from = time('from') ?? until - 30 * DAY;
  if (![from, until].every(t => t > 0 && t < 1e10)) return jsonResponse({ error: 'Not a valid date' }, 400);
  if (until - from > MAX_DAYS * DAY + 3600) return tooLong();

  const own = account.role === 'super_admin' ? null : ownPcs(account);
  let where = 'a.at >= ?';
  const params: unknown[] = [sqlTime(from)];
  if (before !== null) {
    where += ' AND a.at < ?';
    params.push(sqlTime(before));
  }
  const device = url.searchParams.get('device_id');
  if (device) {
    where += ' AND a.device_id = ?';
    params.push(device);
  }
  for (const name of ['event_type', 'category']) {
    const values = url.searchParams.get(name);
    if (!values) continue;
    where += ` AND a.${name} IN (SELECT value FROM json_each(?))`;
    params.push(JSON.stringify(values.split(',')));
  }
  const q = url.searchParams.get('q')?.trim().toLowerCase().slice(0, 253);
  if (q) {
    // Not LIKE: D1 refuses patterns longer than 50 bytes.
    where += ' AND instr(lower(a.site), ?) > 0';
    params.push(q);
  }
  if (own) params.push(...own.params);
  return { where, params, own: own ? own.sql : '' };
}

/**
 * How many entries match, up to MAX_COUNT + 1, and one page of them, newest first. With many
 * matches it is quicker to go back in time and leave out other accounts' PCs than to sort all entries of the own ones.
 */
async function findLogs(env: Env, filter: Filter, details: string, limit: number, offset: number, count = true) {
  const where = (many: boolean) => filter.where + (filter.own && ` AND ${many ? '+' : ''}a.device_id IN (${filter.own})`);
  const total = count ? (await queryOne<{ n: number }>(
    env.DB, `SELECT COUNT(*) AS n FROM (SELECT 1 FROM activity_log a WHERE ${where(false)} LIMIT ${MAX_COUNT + 1})`, filter.params))!.n : null;
  const logs = total !== null && total <= offset ? [] : await queryAll(
    env.DB,
    `SELECT a.id, a.device_id, a.event_type, ${details} AS details, a.created_at, a.category, a.site, d.name AS device_name
     FROM activity_log a LEFT JOIN devices d ON d.id = a.device_id WHERE ${where((total ?? 0) > MAX_COUNT)} ORDER BY a.at DESC, a.id LIMIT ? OFFSET ?`,
    [...filter.params, limit, offset]);
  return { logs, total };
}

/** One page of the activity, newest first. `X-Total-Count` stops at 10,001. */
export async function searchLogs(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const url = new URL(request.url);
  const filter = logFilter(url, auth.account);
  if (filter instanceof Response) return filter;

  const { limit, offset } = pageOf(url);
  // Looking for new entries every few seconds does not count all of them again.
  const { logs, total } = await findLogs(env, filter, 'a.details', limit, offset, url.searchParams.get('count') !== '0');
  return jsonResponse(logs, 200, total === null ? {} : { 'X-Total-Count': String(total) });
}

/** The newest entries of a search, for a file. */
export async function exportLogs(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const filter = logFilter(new URL(request.url), auth.account);
  if (filter instanceof Response) return filter;
  const { logs, total } = await findLogs(env, filter, 'substr(a.details, 1, 1000)', MAX_EXPORT, 0);
  return jsonResponse({ logs, total });
}
