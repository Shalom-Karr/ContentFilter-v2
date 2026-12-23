import { Env, Device } from './types';
import { generateId, queryAll, queryOne, execute } from './db';
import { adminAuth, deviceAuth, jsonResponse } from './middleware';
import { getClientIp, logAudit } from './audit';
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

async function ownDevice(request: Request, env: Env, deviceId: string) {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const device = await queryOne<Device>(env.DB, 'SELECT * FROM devices WHERE id = ?', [deviceId]);
  if (!device) return jsonResponse({ error: 'Device not found' }, 404);
  if (auth.account.role !== 'super_admin' && device.managed_by !== auth.account.id) {
    return jsonResponse({ error: 'Access denied' }, 403);
  }
  return { account: auth.account, device };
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
  if (name === 'check' && !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(argument)) {
    return jsonResponse({ error: 'Add a site to check, for example: check example.com' }, 400);
  }

  const waiting = await queryOne<{ count: number }>(
    env.DB, `SELECT COUNT(*) AS count FROM device_commands WHERE device_id = ? AND sent_at IS NULL AND ${FRESH}`, [deviceId]
  );
  if ((waiting?.count ?? 0) >= MAX_WAITING) {
    return jsonResponse({ error: 'This PC already has commands waiting. Try again when they finish.' }, 429);
  }

  const id = generateId();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM device_commands WHERE device_id = ? AND created_at < datetime('now', '-30 days')").bind(deviceId),
    env.DB.prepare('INSERT INTO device_commands (id, device_id, command, argument, created_by) VALUES (?, ?, ?, ?, ?)')
      .bind(id, deviceId, name, argument, owned.account.id),
  ]);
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
    .prepare(`UPDATE device_commands SET sent_at = datetime('now') WHERE device_id = ? AND sent_at IS NULL AND ${FRESH} RETURNING rowid AS place, id, command, argument`)
    .bind(device.id).all<Command & { place: number }>();
  return results.sort((a, b) => a.place - b.place).map(({ id, command, argument }) => ({ id, command, argument }));
}

export async function saveCommandOutput(request: Request, env: Env, commandId: string): Promise<Response> {
  const auth = await deviceAuth(request, env);
  if (auth instanceof Response) return auth;
  const { output } = await request.json<{ output?: unknown }>();
  const saved = await execute(
    env.DB,
    'UPDATE device_commands SET output = ? WHERE id = ? AND device_id = ? AND sent_at IS NOT NULL AND output IS NULL',
    [String(output ?? '').slice(0, MAX_OUTPUT), commandId, auth.device.id]
  );
  return saved.meta.changes ? jsonResponse({ success: true }) : jsonResponse({ error: 'Command not found' }, 404);
}
