import { cleanupExpiredEntries } from './ratelimit';
import { Env } from './types';
import { jsonResponse, fromDashboard, logout, notFromDashboard, readUpTo } from './middleware';
import { login, register, verifyEmail, verifyLoginOtp, resendOtp, forgotPassword, resetPassword, changePassword, getProfile, updateProfile } from './auth';
import { dashboardStats, listDevices, createDevice, getDevice, updateDevice, deleteDevice, restoreDevice, syncConfig, uploadLogs, getDeviceLogs, activateDevice } from './devices';
import { listPartners, listFamilies, approvePartner, denyPartner, suspendPartner, activatePartner, unlockCategories } from './partners';
import { setPin, removePin, pauseDevice, resumeDevice } from './pin';
import { createCommand, listCommands, saveCommandOutput } from './commands';
import { listUpdatable, requestUpdates } from './updates';
import { createReport, listReports, updateReport } from './reports';
import { createUninstallCode, redeemUninstallCode, showRecoveryCode } from './uninstall';
import { createUnblockRequest, getDeviceUnblockRequests, listAllUnblockRequests, reviewUnblockRequest } from './blocklists';
import { listAuditLogs } from './audit';
import { allowPartner, dismissNotice, endLink, givePc, linkPc, listNotices } from './link';
import { getReceivedMail, listReceivedMail, listSentMail } from './mail';
import { blockedStats, exportLogs, overview, searchLogs } from './stats';

type RouteHandler = (request: Request, env: Env, ...args: string[]) => Promise<Response>;

interface Route {
  method: string;
  pattern: RegExp;
  handler: RouteHandler;
}

const routes: Route[] = [
  // Public auth
  { method: 'POST', pattern: /^\/api\/auth\/login$/, handler: login },
  { method: 'POST', pattern: /^\/api\/auth\/register$/, handler: register },
  { method: 'POST', pattern: /^\/api\/auth\/verify-email$/, handler: verifyEmail },
  { method: 'POST', pattern: /^\/api\/auth\/verify-login-otp$/, handler: verifyLoginOtp },
  { method: 'POST', pattern: /^\/api\/auth\/resend-otp$/, handler: resendOtp },
  { method: 'POST', pattern: /^\/api\/auth\/forgot-password$/, handler: forgotPassword },
  { method: 'POST', pattern: /^\/api\/auth\/reset-password$/, handler: resetPassword },
  { method: 'POST', pattern: /^\/api\/auth\/logout$/, handler: logout },

  // Account profile (authenticated)
  { method: 'GET', pattern: /^\/api\/account\/profile$/, handler: getProfile },
  { method: 'PUT', pattern: /^\/api\/account\/profile$/, handler: updateProfile },
  { method: 'POST', pattern: /^\/api\/account\/change-password$/, handler: changePassword },

  // Device activation (public — installer calls this)
  { method: 'POST', pattern: /^\/api\/devices\/activate$/, handler: activateDevice },

  // Device auth endpoints
  { method: 'POST', pattern: /^\/api\/devices\/sync$/, handler: syncConfig },
  { method: 'POST', pattern: /^\/api\/devices\/logs$/, handler: uploadLogs },
  { method: 'POST', pattern: /^\/api\/devices\/commands\/([^/]+)$/, handler: saveCommandOutput },
  { method: 'POST', pattern: /^\/api\/devices\/unblock-request$/, handler: createUnblockRequest },
  { method: 'POST', pattern: /^\/api\/devices\/reports$/, handler: createReport },
  { method: 'POST', pattern: /^\/api\/devices\/uninstall$/, handler: redeemUninstallCode },

  // Dashboard stats
  { method: 'GET', pattern: /^\/api\/dashboard\/stats$/, handler: dashboardStats },
  { method: 'GET', pattern: /^\/api\/dashboard\/overview$/, handler: overview },
  { method: 'GET', pattern: /^\/api\/dashboard\/blocked$/, handler: blockedStats },

  // Global logs (admin)
  { method: 'GET', pattern: /^\/api\/logs$/, handler: searchLogs },
  { method: 'GET', pattern: /^\/api\/logs\/export$/, handler: exportLogs },

  // Audit log (super admin)
  { method: 'GET', pattern: /^\/api\/audit-logs$/, handler: listAuditLogs },

  // Support mail (super admin)
  { method: 'GET', pattern: /^\/api\/mail\/received$/, handler: listReceivedMail },
  { method: 'GET', pattern: /^\/api\/mail\/received\/([^/]+)$/, handler: getReceivedMail },
  { method: 'GET', pattern: /^\/api\/mail\/sent$/, handler: listSentMail },

  // Admin device management
  { method: 'GET', pattern: /^\/api\/devices$/, handler: listDevices },
  { method: 'GET', pattern: /^\/api\/updates$/, handler: listUpdatable },
  { method: 'POST', pattern: /^\/api\/updates$/, handler: requestUpdates },
  { method: 'POST', pattern: /^\/api\/devices$/, handler: createDevice },
  { method: 'POST', pattern: /^\/api\/devices\/link$/, handler: linkPc },
  { method: 'PUT', pattern: /^\/api\/devices\/([^/]+)\/partner$/, handler: givePc },
  { method: 'DELETE', pattern: /^\/api\/devices\/([^/]+)\/partner$/, handler: endLink },
  { method: 'PUT', pattern: /^\/api\/devices\/([^/]+)\/partner\/allow$/, handler: allowPartner },
  { method: 'GET', pattern: /^\/api\/notices$/, handler: listNotices },
  { method: 'PUT', pattern: /^\/api\/notices\/([^/]+)$/, handler: dismissNotice },
  { method: 'GET', pattern: /^\/api\/devices\/([^/]+)$/, handler: getDevice },
  { method: 'PUT', pattern: /^\/api\/devices\/([^/]+)$/, handler: updateDevice },
  { method: 'DELETE', pattern: /^\/api\/devices\/([^/]+)$/, handler: deleteDevice },
  { method: 'POST', pattern: /^\/api\/devices\/([^/]+)\/restore$/, handler: restoreDevice },
  { method: 'PUT', pattern: /^\/api\/devices\/([^/]+)\/pin$/, handler: setPin },
  { method: 'DELETE', pattern: /^\/api\/devices\/([^/]+)\/pin$/, handler: removePin },
  { method: 'POST', pattern: /^\/api\/devices\/([^/]+)\/pause$/, handler: pauseDevice },
  { method: 'DELETE', pattern: /^\/api\/devices\/([^/]+)\/pause$/, handler: resumeDevice },
  { method: 'POST', pattern: /^\/api\/devices\/([^/]+)\/uninstall-code$/, handler: createUninstallCode },
  { method: 'POST', pattern: /^\/api\/devices\/([^/]+)\/recovery-code$/, handler: showRecoveryCode },
  { method: 'GET', pattern: /^\/api\/devices\/([^/]+)\/commands$/, handler: listCommands },
  { method: 'POST', pattern: /^\/api\/devices\/([^/]+)\/commands$/, handler: createCommand },
  { method: 'GET', pattern: /^\/api\/devices\/([^/]+)\/logs$/, handler: getDeviceLogs },
  { method: 'GET', pattern: /^\/api\/devices\/([^/]+)\/unblock-requests$/, handler: getDeviceUnblockRequests },

  // Partner management (super admin)
  { method: 'GET', pattern: /^\/api\/partners$/, handler: listPartners },
  { method: 'GET', pattern: /^\/api\/families$/, handler: listFamilies },
  { method: 'PUT', pattern: /^\/api\/partners\/([^/]+)\/approve$/, handler: approvePartner },
  { method: 'PUT', pattern: /^\/api\/partners\/([^/]+)\/deny$/, handler: denyPartner },
  { method: 'PUT', pattern: /^\/api\/partners\/([^/]+)\/suspend$/, handler: suspendPartner },
  { method: 'PUT', pattern: /^\/api\/partners\/([^/]+)\/activate$/, handler: activatePartner },
  { method: 'PUT', pattern: /^\/api\/partners\/([^/]+)\/categories$/, handler: unlockCategories },

  // Unblock requests
  { method: 'GET', pattern: /^\/api\/unblock-requests$/, handler: listAllUnblockRequests },
  { method: 'PUT', pattern: /^\/api\/unblock-requests\/([^/]+)$/, handler: reviewUnblockRequest },

  // Problem reports
  { method: 'GET', pattern: /^\/api\/reports$/, handler: listReports },
  { method: 'PUT', pattern: /^\/api\/reports\/([^/]+)$/, handler: updateReport },
];

const PAGE_HEADERS: Record<string, string> = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    + "connect-src 'self' https://api.github.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'",
  'Strict-Transport-Security': 'max-age=31536000',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
};

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const answer = await handle(request, env);
    const response = new Response(answer.body, answer);
    for (const [name, value] of Object.entries(PAGE_HEADERS)) response.headers.set(name, value);
    if (new URL(request.url).pathname.startsWith('/api/')) response.headers.set('Cache-Control', 'no-store');
    return response;
  },

  async scheduled(_controller: ScheduledController, env: Env): Promise<void> {
    await cleanupExpiredEntries(env);
  },
};

/** Three times what a PC sends at most: 400 events with the longest names. */
const MAX_BODY = 1_000_000;

/** Shows only the public copy of the block page: no API and no dashboard. */
const BLOCK_PAGE_HOST = 'blockpage.shalomkarr.com';

async function handle(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;

  if (url.hostname === BLOCK_PAGE_HOST) {
    return asset(path === '/admin/index-block.js' ? '/index-block.js' : '/index-block.html', request, env);
  }
  // Where the block page was before.
  if (path === '/' && url.searchParams.has('domain')) return Response.redirect(`https://${BLOCK_PAGE_HOST}/${url.search}`, 302);

  for (const route of routes) {
    if (request.method !== route.method) continue;
    const match = path.match(route.pattern);
    if (!match) continue;
    if (path.startsWith('/api/auth/') && !fromDashboard(request)) return notFromDashboard();

    try {
      if (request.method !== 'GET') {
        // Before the handler asks who may do this: whoever sends the body decides when it arrives, and by then the answer can be another.
        const body = await readUpTo(request, MAX_BODY);
        if (body === null) return jsonResponse({ error: 'Too much at once' }, 413);
        request = new Request(request, { body });
      }
      return await route.handler(request, env, ...match.slice(1));
    } catch (err) {
      console.error(`${request.method} ${path}:`, err);
      return jsonResponse({ error: 'Something went wrong on the server' }, 500);
    }
  }

  // A missing API route must not look like success to the agent.
  if (path.startsWith('/api/')) {
    return jsonResponse({ error: 'Not found' }, 404);
  }

  return page(path, request, env);
}

const FILE_TYPES: Record<string, string> = {
  crx: 'application/x-chrome-extension', xpi: 'application/x-xpinstall', xml: 'application/xml',
};

const asset = (file: string, request: Request, env: Env) => env.ASSETS!.fetch(new Request(new URL(file, request.url), request));

/** The dashboard is under /admin, `/` is the public website, and `.html` may be left out. */
async function page(path: string, request: Request, env: Env): Promise<Response> {
  const dashboard = /^\/admin(\/|$)/.test(path);
  const name = (dashboard ? path.slice('/admin'.length) : path).replace(/\/$/, '') || (dashboard ? '/index' : '/home');

  const found = await asset(/\.\w+$/.test(name) ? name : `${name}.html`, request, env);
  if (found.status === 404) {
    if (dashboard) return Response.redirect(new URL('/admin/login.html', request.url).toString(), 302);
    const home = await asset('/home.html', request, env);
    return new Response(home.body, { status: 404, headers: home.headers });
  }
  const type = FILE_TYPES[name.split('.').pop()!];
  if (!type) return found;
  const typed = new Response(found.body, found);
  typed.headers.set('Content-Type', type);
  return typed;
}
