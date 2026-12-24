import { cleanupExpiredEntries } from './ratelimit';
import { Env } from './types';
import { jsonResponse, fromDashboard, logout, notFromDashboard } from './middleware';
import { login, register, verifyEmail, verifyLoginOtp, resendOtp, forgotPassword, resetPassword, changePassword, getProfile, updateProfile } from './auth';
import { dashboardStats, listDevices, createDevice, getDevice, updateDevice, deleteDevice, syncConfig, uploadLogs, getDeviceLogs, listAllLogs, activateDevice } from './devices';
import { listPartners, approvePartner, denyPartner, suspendPartner, activatePartner } from './partners';
import { setPin, pauseDevice, resumeDevice } from './pin';
import { createCommand, listCommands, saveCommandOutput } from './commands';
import { requestUpdates } from './updates';
import { createReport, listReports, updateReport } from './reports';
import { createUninstallCode, redeemUninstallCode } from './uninstall';
import { listBlocklist, addBlocklistEntry, deleteBlocklistEntry, createUnblockRequest, getDeviceUnblockRequests, listAllUnblockRequests, reviewUnblockRequest } from './blocklists';
import { listAuditLogs } from './audit';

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

  // Global logs (admin)
  { method: 'GET', pattern: /^\/api\/logs$/, handler: listAllLogs },

  // Audit log (super admin)
  { method: 'GET', pattern: /^\/api\/audit-logs$/, handler: listAuditLogs },

  // Admin device management
  { method: 'GET', pattern: /^\/api\/devices$/, handler: listDevices },
  { method: 'POST', pattern: /^\/api\/updates$/, handler: requestUpdates },
  { method: 'POST', pattern: /^\/api\/devices$/, handler: createDevice },
  { method: 'GET', pattern: /^\/api\/devices\/([^/]+)$/, handler: getDevice },
  { method: 'PUT', pattern: /^\/api\/devices\/([^/]+)$/, handler: updateDevice },
  { method: 'DELETE', pattern: /^\/api\/devices\/([^/]+)$/, handler: deleteDevice },
  { method: 'PUT', pattern: /^\/api\/devices\/([^/]+)\/pin$/, handler: setPin },
  { method: 'POST', pattern: /^\/api\/devices\/([^/]+)\/pause$/, handler: pauseDevice },
  { method: 'DELETE', pattern: /^\/api\/devices\/([^/]+)\/pause$/, handler: resumeDevice },
  { method: 'POST', pattern: /^\/api\/devices\/([^/]+)\/uninstall-code$/, handler: createUninstallCode },
  { method: 'GET', pattern: /^\/api\/devices\/([^/]+)\/commands$/, handler: listCommands },
  { method: 'POST', pattern: /^\/api\/devices\/([^/]+)\/commands$/, handler: createCommand },
  { method: 'GET', pattern: /^\/api\/devices\/([^/]+)\/logs$/, handler: getDeviceLogs },
  { method: 'GET', pattern: /^\/api\/devices\/([^/]+)\/unblock-requests$/, handler: getDeviceUnblockRequests },

  // Partner management (super admin)
  { method: 'GET', pattern: /^\/api\/partners$/, handler: listPartners },
  { method: 'PUT', pattern: /^\/api\/partners\/([^/]+)\/approve$/, handler: approvePartner },
  { method: 'PUT', pattern: /^\/api\/partners\/([^/]+)\/deny$/, handler: denyPartner },
  { method: 'PUT', pattern: /^\/api\/partners\/([^/]+)\/suspend$/, handler: suspendPartner },
  { method: 'PUT', pattern: /^\/api\/partners\/([^/]+)\/activate$/, handler: activatePartner },

  // Unblock requests
  { method: 'GET', pattern: /^\/api\/unblock-requests$/, handler: listAllUnblockRequests },
  { method: 'PUT', pattern: /^\/api\/unblock-requests\/([^/]+)$/, handler: reviewUnblockRequest },

  // Problem reports
  { method: 'GET', pattern: /^\/api\/reports$/, handler: listReports },
  { method: 'PUT', pattern: /^\/api\/reports\/([^/]+)$/, handler: updateReport },

  // Blocklist management
  { method: 'GET', pattern: /^\/api\/blocklist$/, handler: listBlocklist },
  { method: 'POST', pattern: /^\/api\/blocklist$/, handler: addBlocklistEntry },
  { method: 'DELETE', pattern: /^\/api\/blocklist\/([^/]+)$/, handler: deleteBlocklistEntry },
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

async function handle(request: Request, env: Env): Promise<Response> {
  const path = new URL(request.url).pathname;

  for (const route of routes) {
    if (request.method !== route.method) continue;
    const match = path.match(route.pattern);
    if (!match) continue;
    if (path.startsWith('/api/auth/') && !fromDashboard(request)) return notFromDashboard();

    try {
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

  // Serve dashboard under /admin/*
  if (path.startsWith('/admin')) {
    const assetPath = path.replace(/^\/admin\/?/, '/') || '/';
    const assetUrl = new URL(assetPath, request.url);
    const assetRequest = new Request(assetUrl.toString(), request);
    if (env.ASSETS) {
      const assetResponse = await env.ASSETS.fetch(assetRequest);
      if (assetResponse.status !== 404) return assetResponse;
    }
    return Response.redirect(new URL('/admin/login.html', request.url).toString(), 302);
  }

  // Serve download page
  if (path === '/download' || path === '/download/') {
    if (env.ASSETS) {
      const dlUrl = new URL('/download.html', request.url);
      const dlResponse = await env.ASSETS.fetch(new Request(dlUrl.toString(), request));
      if (dlResponse.status !== 404) return dlResponse;
    }
  }

  // Serve account page at /account
  if (path === '/account' || path === '/account/') {
    if (env.ASSETS) {
      const accountUrl = new URL('/account.html', request.url);
      const accountResponse = await env.ASSETS.fetch(new Request(accountUrl.toString(), request));
      if (accountResponse.status !== 404) return accountResponse;
    }
  }

  // Serve extension packages and update manifest
  if (path === '/updates.xml' || path === '/shalomkarr-filter.crx' || path === '/shalomkarr-filter.xpi') {
    if (env.ASSETS) {
      const assetUrl = new URL(path, request.url);
      const assetResponse = await env.ASSETS.fetch(new Request(assetUrl.toString(), request));
      if (assetResponse.status !== 404) {
        const headers = new Headers(assetResponse.headers);
        if (path.endsWith('.crx')) {
          headers.set('Content-Type', 'application/x-chrome-extension');
        } else if (path.endsWith('.xpi')) {
          headers.set('Content-Type', 'application/x-xpinstall');
        } else if (path.endsWith('.xml')) {
          headers.set('Content-Type', 'application/xml');
        }
        return new Response(assetResponse.body, { status: assetResponse.status, headers });
      }
    }
  }

  // Everything else (including root /) shows the block page
  if (env.ASSETS) {
    const blockUrl = new URL('/index-block.html', request.url);
    const blockResponse = await env.ASSETS.fetch(new Request(blockUrl.toString(), request));
    if (blockResponse.status !== 404) return blockResponse;
  }
  return jsonResponse({ error: 'Not found' }, 404);
}
