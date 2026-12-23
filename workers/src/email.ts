import { Env } from './types';

const FROM = 'ShalomKarr Filter <support@filter.shalomkarr.com>';

interface EmailOptions {
  to: string;
  subject: string;
  html: string;
}

export async function sendEmail(env: Env, opts: EmailOptions): Promise<boolean> {
  if (!env.RESEND_API_KEY) {
    console.error('sendEmail: RESEND_API_KEY not configured');
    await auditEmailResult(env, opts.to, opts.subject, false, 'RESEND_API_KEY not configured');
    return false;
  }

  try {
    const resp = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${env.RESEND_API_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: FROM,
        to: opts.to,
        subject: opts.subject,
        html: opts.html,
      }),
    });
    if (!resp.ok) {
      const text = await resp.text();
      console.error(`sendEmail failed (${resp.status}): ${text}`);
      if (resp.status === 401 || resp.status === 403) {
        console.error('RESEND_API_KEY is invalid or expired. Generate a new key at https://resend.com/api-keys and run: npx wrangler secret put RESEND_API_KEY');
      }
      await auditEmailResult(env, opts.to, opts.subject, false, `${resp.status}: ${text}`);
    } else {
      await auditEmailResult(env, opts.to, opts.subject, true);
    }
    return resp.ok;
  } catch (e) {
    console.error('sendEmail error:', e);
    await auditEmailResult(env, opts.to, opts.subject, false, String(e));
    return false;
  }
}

async function auditEmailResult(env: Env, to: string, subject: string, success: boolean, error?: string): Promise<void> {
  try {
    const { logAudit } = await import('./audit');
    const details = success ? `sent to ${to}: ${subject}` : `failed to ${to}: ${subject} — ${error}`;
    await logAudit(env, success ? 'email_sent' : 'email_failed', { details });
  } catch {}
}

export function accountApprovedEmail(name: string): EmailOptions & { to: '' } {
  return {
    to: '' as any,
    subject: 'Your ShalomKarr Filter account has been approved',
    html: `
      <div style="font-family: system-ui, sans-serif; max-width: 480px; margin: 0 auto;">
        <h2 style="color: #10b981;">Account Approved</h2>
        <p>Hi ${escHtml(name)},</p>
        <p>Your ShalomKarr Filter account has been approved. You can now log in and set up your devices.</p>
        <p><a href="https://filter.shalomkarr.com/admin/login.html" style="display:inline-block; padding:10px 24px; background:#10b981; color:#fff; border-radius:6px; text-decoration:none;">Log In</a></p>
        <p style="color:#888; font-size:13px;">— ShalomKarr Filter</p>
      </div>`,
  };
}

export function accountDeniedEmail(name: string): Omit<EmailOptions, 'to'> {
  return {
    subject: 'ShalomKarr Filter account update',
    html: `
      <div style="font-family: system-ui, sans-serif; max-width: 480px; margin: 0 auto;">
        <h2>Account Update</h2>
        <p>Hi ${escHtml(name)},</p>
        <p>Your ShalomKarr Filter account application was not approved at this time. If you believe this is an error, please reply to this email.</p>
        <p style="color:#888; font-size:13px;">— ShalomKarr Filter</p>
      </div>`,
  };
}

export function deviceEnrolledEmail(name: string, deviceName: string): Omit<EmailOptions, 'to'> {
  return {
    subject: `Device "${deviceName}" enrolled`,
    html: `
      <div style="font-family: system-ui, sans-serif; max-width: 480px; margin: 0 auto;">
        <h2>Device Enrolled</h2>
        <p>Hi ${escHtml(name)},</p>
        <p>A new device <strong>${escHtml(deviceName)}</strong> has been enrolled on your account and is now being filtered.</p>
        <p><a href="https://filter.shalomkarr.com/admin/" style="display:inline-block; padding:10px 24px; background:#3b82f6; color:#fff; border-radius:6px; text-decoration:none;">View Dashboard</a></p>
        <p style="color:#888; font-size:13px;">— ShalomKarr Filter</p>
      </div>`,
  };
}

export function passwordResetEmail(name: string, resetToken: string): Omit<EmailOptions, 'to'> {
  return {
    subject: 'Reset your ShalomKarr Filter password',
    html: `
      <div style="font-family: system-ui, sans-serif; max-width: 480px; margin: 0 auto;">
        <h2>Password Reset</h2>
        <p>Hi ${escHtml(name)},</p>
        <p>Use this code to reset your password:</p>
        <p style="font-size:28px; font-weight:bold; letter-spacing:4px; text-align:center; padding:16px; background:#f3f4f6; border-radius:8px;">${escHtml(resetToken)}</p>
        <p>This code expires in 15 minutes.</p>
        <p style="color:#888; font-size:13px;">If you didn't request this, you can ignore this email. — ShalomKarr Filter</p>
      </div>`,
  };
}

function escHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
