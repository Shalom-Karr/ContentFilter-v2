import { Account, Env } from './types';
import { FROM } from './email';
import { adminAuth, jsonResponse, readUpTo } from './middleware';
import { countAttempt } from './ratelimit';

// Mail to and from the support address, read from Resend when the owner opens the page. Nothing is stored here.
// Everything in a received mail was chosen by a stranger. Sent mail holds other people's sign-in and reset codes,
// so only its list is ever asked for, never GET /emails/{id}, which answers with the body.

const TIMEOUT_MS = 8000;
const MAX_ANSWER = 5_000_000;
const MAX_HTML = 500_000;
const MAX_TEXT = 100_000;
const PAGE = 50;
const PER_HOUR = 300;
const ID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

interface Mail {
  id?: unknown;
  from?: unknown;
  to?: unknown;
  cc?: unknown;
  bcc?: unknown;
  reply_to?: unknown;
  received_for?: unknown;
  created_at?: unknown;
  subject?: unknown;
  last_event?: unknown;
  text?: unknown;
  html?: unknown;
  headers?: { from?: unknown } | null;
  authentication?: { dkim?: unknown; dmarc?: unknown } | null;
  attachments?: unknown;
}

const str = (value: unknown) => (typeof value === 'string' ? value : '');
const all = (value: unknown): unknown[] => (Array.isArray(value) ? value : value ? [value] : []);

/** Not in the middle of a character, which would break encodeURIComponent in the page. */
const cut = (text: string, max: number) => (text.length > max ? `${text.slice(0, max).replace(/[\uD800-\uDBFF]$/, '')}…` : text);

/** Without characters that cannot be seen, some of which turn the reading direction around. */
const visible = (text: string) => text.replace(/[^\P{C}\n\t]/gu, '');
const line = (value: unknown) => visible(str(value).replace(/\s+/g, ' ')).trim();

const MASK = '••••••';
const ENTITY = /&#?\w{1,8};/g;
/** Digits with spaces, dashes or entities between them. */
const DIGITS = /\p{Nd}+(?:(?:[^\S\n]|[\p{Pd}\u2212]|&#?\w{1,8};){1,3}\p{Nd}+)*/gu;
/** Single digits, each with something between, as in a table with one digit in each cell. */
const SINGLE_DIGITS = /(?<!\p{Nd})\p{Nd}(?:[\s.,|/_*\p{Pd}]{1,3}\p{Nd}(?!\p{Nd})){5,}/gu;
const isDate = (text: string) => /^(?:19|20)\d\d-[01]\d-[0-3]\d$/.test(text);

/**
 * Sign-in and reset codes have 6 and 8 digits. Received mail can quote one, when someone answers the mail it came in.
 * Split digits count only when they are 6 or 8 together, so most phone numbers stay. A code next to another number can stay too.
 */
function maskCodes(text: string): string {
  const mask = (found: string) => {
    const count = found.replace(ENTITY, '').match(/\p{Nd}/gu)!.length;
    return (count === 6 || count === 8) && !isDate(found) ? MASK : found.replace(/(?<!\p{Nd})\p{Nd}{6,8}(?!\p{Nd})/gu, MASK);
  };
  return text.replace(SINGLE_DIGITS, mask).replace(DIGITS, mask);
}
/** Masked before it is cut, or the first half of a code could be left at the end. */
const label = (value: unknown, max = 200) => cut(maskCodes(line(value)), max);

/** `"Name" <address>` in its two parts. Only the last <...> is the address: a name may contain another one. */
function person(value: unknown): { name: string; address: string } {
  const text = line(value);
  const start = text.endsWith('>') ? text.lastIndexOf('<') : -1;
  if (start < 0) return { name: '', address: cut(text, 320) };
  return { name: cut(text.slice(0, start).replace(/["\\]/g, '').trim(), 200), address: cut(text.slice(start + 1, -1).trim(), 320) };
}

const SUPPORT = person(FROM).address;
const isSupport = (value: unknown) => person(value).address.toLowerCase() === SUPPORT;

/** Sent mail has times like "2026-04-03 22:13:42.674981+00". */
function time(value: unknown): string {
  const at = new Date(str(value).replace(' ', 'T').replace(/([+-]\d\d)$/, '$1:00'));
  return Number.isNaN(at.getTime()) ? '' : at.toISOString();
}

const ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };

/** The words of an HTML mail. Each pattern also ends at the end of the text, so unclosed tags cannot make it slow. */
function htmlToText(html: string): string {
  return html
    .replace(/<!--[\s\S]*?(?:-->|$)|<(script|style|title|template)\b[\s\S]*?(?:<\/\1\s*>|$)/gi, '')
    .replace(/\s+/g, ' ')
    .replace(/<(?:br|\/p|\/div|\/tr|\/li|\/h[1-6]|\/blockquote)\b[^>]*(?:>|$)/gi, '\n')
    .replace(/<\/t[dh]\b[^>]*(?:>|$)/gi, ' ')
    .replace(/<[a-z/!?][^>]*(?:>|$)/gi, '')
    .replace(/ +/g, ' ')
    .replace(/ ?\n ?/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .replace(/&(?:#(\d{1,7})|#x([0-9a-f]{1,6})|(amp|lt|gt|quot|apos|nbsp));/gi, (whole, dec, hex, name) => {
      if (name) return ENTITIES[name.toLowerCase()];
      const code = dec ? Number(dec) : parseInt(hex, 16);
      return code <= 0x10ffff ? String.fromCodePoint(code) : whole;
    });
}

function bodyOf(mail: Mail): string {
  const plain = str(mail.text);
  const html = str(mail.html);
  const text = plain.trim() ? plain : htmlToText(html.length > MAX_HTML ? `${html.slice(0, MAX_HTML).replace(/[\p{Nd}\p{Pd}\s]{1,30}$/u, '')}…` : html);
  return cut(maskCodes(visible(text)).trim(), MAX_TEXT);
}

async function ownerOnly(request: Request, env: Env): Promise<{ account: Account } | Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  if (auth.account.role !== 'super_admin') return jsonResponse({ error: 'Super admin only' }, 403);
  if (!env.RESEND_READ_KEY) return jsonResponse({ needs_key: true });
  if (await countAttempt(env, `mail:${auth.account.id}`) > PER_HOUR) {
    return jsonResponse({ error: 'Too many requests. Try again in an hour.' }, 429);
  }
  return auth;
}

/** Asks Resend once. What went wrong is said in the answer and never logged, because an error can quote the mail. */
async function askResend<T>(env: Env, path: string): Promise<T | Response> {
  const failed = (error: string, status = 502) => jsonResponse({ error }, status);
  try {
    const answer = await fetch(`https://api.resend.com${path}`, {
      headers: { Authorization: `Bearer ${env.RESEND_READ_KEY}`, 'User-Agent': 'shalomkarr-filter' },
      redirect: 'manual',
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    const text = await readUpTo(answer, MAX_ANSWER);
    if (text === null) return failed('This mail is too large to show here. Open it on resend.com.');
    if (answer.ok) return JSON.parse(text) as T;
    if (answer.status === 429) return failed('Resend is getting too many requests. Try again in a minute.', 503);
    if (answer.status === 404) return failed('Resend no longer has this mail. It keeps mail for 30 days.', 404);
    if (text.includes('email_above_quota')) return failed('Resend holds this mail back, because it came after the mail limit of your plan was used up.');
    if ([400, 401, 403].includes(answer.status)) {
      return failed('Resend refused the key. RESEND_READ_KEY must be a key with "Full access" that still exists.');
    }
    return failed('Resend has a problem right now. Try again later.');
  } catch (e) {
    return (e as Error)?.name === 'TimeoutError'
      ? failed('Resend did not answer in time. Try again later.', 504)
      : failed('Resend could not be reached. Try again later.');
  }
}

/** One page of a list. Resend lists the mail of the whole account, so a page can have fewer rows than it asked for, or none. */
async function listOf(request: Request, env: Env, path: string, ours: (mail: Mail) => boolean, row: (mail: Mail) => object): Promise<Response> {
  const auth = await ownerOnly(request, env);
  if (auth instanceof Response) return auth;
  const after = new URL(request.url).searchParams.get('after');
  if (after && !ID.test(after)) return jsonResponse({ error: 'Not a valid page' }, 400);

  const answer = await askResend<{ data?: unknown; has_more?: unknown }>(env, `${path}?limit=${PAGE}${after ? `&after=${after}` : ''}`);
  if (answer instanceof Response) return answer;
  const mails = all(answer?.data).filter((m): m is Mail => !!m && ID.test(str((m as Mail).id)));
  return jsonResponse({
    mail: mails.filter(ours).map(row),
    next: answer?.has_more === true ? mails.at(-1)?.id ?? null : null,
  });
}

const isReceivedBySupport = (mail: Mail) => [mail.to, mail.cc, mail.bcc, mail.received_for].flatMap(all).some(isSupport);

export const listReceivedMail = (request: Request, env: Env) =>
  listOf(request, env, '/emails/receiving', isReceivedBySupport, mail => ({
    id: mail.id,
    from: person(mail.from),
    subject: label(mail.subject),
    created_at: time(mail.created_at),
    attachments: all(mail.attachments).length,
  }));

export const listSentMail = (request: Request, env: Env) =>
  listOf(request, env, '/emails', mail => isSupport(mail.from), mail => ({
    to: all(mail.to).slice(0, 5).map(to => person(to).address),
    subject: label(mail.subject),
    created_at: time(mail.created_at),
    state: label(mail.last_event, 40),
  }));

export async function getReceivedMail(request: Request, env: Env, id: string): Promise<Response> {
  const auth = await ownerOnly(request, env);
  if (auth instanceof Response) return auth;
  if (!ID.test(id)) return jsonResponse({ error: 'Mail not found' }, 404);

  // `cid` leaves pictures out of the HTML. They would make the answer many times larger.
  const mail = await askResend<Mail | null>(env, `/emails/receiving/${id}?html_format=cid`);
  if (mail instanceof Response) return mail;
  if (!mail || !isReceivedBySupport(mail)) return jsonResponse({ error: 'Mail not found' }, 404);

  const from = person(mail.from);
  const { dkim, dmarc } = mail.authentication ?? {};
  return jsonResponse({
    from: { name: from.name || person(mail.headers?.from).name, address: from.address },
    // Resend's own checks. A pass of either means the domain of the address itself vouches for the mail.
    sender: dmarc === 'fail' ? 'failed' : dmarc === 'pass' || dkim === 'pass' ? 'confirmed' : 'unknown',
    reply_to: all(mail.reply_to).slice(0, 5).map(to => person(to).address).filter(to => to && to !== from.address),
    subject: label(mail.subject),
    created_at: time(mail.created_at),
    text: bodyOf(mail),
    attachments: all(mail.attachments).slice(0, 50).map(file => {
      const { filename, size } = (file ?? {}) as { filename?: unknown; size?: unknown };
      return { name: label(filename) || 'No name', size: typeof size === 'number' && size >= 0 ? size : null };
    }),
  });
}
