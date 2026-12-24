import { Env, Device } from './types';
import { generateId, queryAll, queryOne, execute } from './db';
import { changedMeanwhile, deviceAuth, jsonResponse, ownDevice, ownNow } from './middleware';
import { getClientIp, logAudit } from './audit';
import { bytesOf, roomFor } from './ratelimit';
import { normalizeDomain } from './policy';

// Must match run() in agent/src/console.rs. A fixed list: a stolen login must not become a shell on every PC.
const COMMANDS = ['status', 'network', 'events', 'programs', 'check', 'restart-filter', 'restart-pc'];
const MAX_WAITING = 10;
const MAX_OUTPUT = 16000;
const FRESH = "created_at > datetime('now', '-10 minutes')";

interface Command {
  id: string;
  command: string;
  argument: string;
}

export async function createCommand(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;

  const body = await request.json<{ line?: unknown }>();
  const [command, ...rest] = String(body.line ?? '').trim().split(/\s+/);
  const name = command.toLowerCase();
  if (!COMMANDS.includes(name)) {
    return jsonResponse({ error: `Unknown command. Use one of: ${COMMANDS.join(', ')}` }, 400);
  }
  const argument = name === 'check' ? normalizeDomain(rest.join('')) : '';
  if (name === 'check' && (argument.length > 253 || !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(argument))) {
    return jsonResponse({ error: 'Add a site to check, for example: check example.com' }, 400);
  }

  const waiting = await queryOne<{ count: number }>(
    env.DB, `SELECT COUNT(*) AS count FROM device_commands WHERE device_id = ? AND sent_at IS NULL AND ${FRESH}`, [deviceId]
  );
  if ((waiting?.count ?? 0) >= MAX_WAITING) {
    return jsonResponse({ error: 'This PC already has commands waiting. Try again when they finish.' }, 429);
  }

  const id = generateId();
  const own = ownNow(owned.account);
  const [saved] = await env.DB.batch([
    env.DB.prepare(`INSERT INTO device_commands (id, device_id, command, argument, created_by) SELECT ?, ?, ?, ?, ? WHERE ? IN (${own.sql})`)
      .bind(id, deviceId, name, argument, owned.account.id, deviceId, ...own.params),
    env.DB.prepare(`DELETE FROM device_commands WHERE device_id = ? AND created_at < datetime('now', '-30 days') AND device_id IN (${own.sql})`).bind(deviceId, ...own.params),
  ]);
  if (!saved.meta.changes) return changedMeanwhile();
  await logAudit(env, 'remote_command', {
    accountId: owned.account.id, targetType: 'device', targetId: deviceId,
    details: `${name} ${argument}`.trim(), ip: getClientIp(request),
  });
  return jsonResponse({ id }, 201);
}

export async function listCommands(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;
  const commands = await queryAll(
    env.DB,
    `SELECT id, command, argument, created_at, output,
       CASE WHEN output IS NOT NULL THEN 'done'
            WHEN sent_at IS NULL THEN CASE WHEN ${FRESH} THEN 'waiting' ELSE 'expired' END
            WHEN sent_at > datetime('now', '-2 minutes') THEN 'running'
            ELSE 'no_answer' END AS state
     FROM device_commands WHERE device_id = ? ORDER BY rowid DESC LIMIT 20`,
    [deviceId]
  );
  return jsonResponse(commands.reverse());
}

/** Hands each command out once, so a lost reply cannot restart a PC twice. */
export async function takeCommands(env: Env, device: Device): Promise<Command[]> {
  const { results } = await env.DB
    // Nothing after a restart: the filter would be gone before it got there. The rest waits for the next sync.
    .prepare(`UPDATE device_commands SET sent_at = datetime('now') WHERE device_id = ?1 AND sent_at IS NULL AND ${FRESH}
      AND rowid <= COALESCE((SELECT MIN(rowid) FROM device_commands
        WHERE device_id = ?1 AND sent_at IS NULL AND ${FRESH} AND command LIKE 'restart-%'), rowid) RETURNING rowid AS place, id, command, argument`)
    .bind(device.id).all<Command & { place: number }>();
  return results.sort((a, b) => a.place - b.place).map(({ id, command, argument }) => ({ id, command, argument }));
}

export async function saveCommandOutput(request: Request, env: Env, commandId: string): Promise<Response> {
  const auth = await deviceAuth(request, env);
  if (auth instanceof Response) return auth;
  const { output } = await request.json<{ output?: unknown }>();
  let text = String(output ?? '').slice(0, MAX_OUTPUT);
  if (await roomFor(env, auth.device, bytesOf(text)) !== 'yes') text = 'This answer is not kept: the limit of the account of this PC for today is reached, or it is suspended.';
  const saved = await execute(
    env.DB,
    'UPDATE device_commands SET output = ? WHERE id = ? AND device_id = ? AND sent_at IS NOT NULL AND output IS NULL',
    [text, commandId, auth.device.id]
  );
  return saved.meta.changes ? jsonResponse({ success: true }) : jsonResponse({ error: 'Command not found' }, 404);
}
