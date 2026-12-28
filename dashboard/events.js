// Plain words for what a PC reports. Unknown events are shown as they are.
const EVENT_NAMES = {
  blocked: 'Site blocked', page_blocked: 'Tried a blocked page', allowed: 'Site allowed', app_blocked: 'Program closed',
  would_block: 'Would be blocked', would_block_app: 'Program would be closed',
  program_swapped: 'Another program took the place of an allowed one', program_refused: 'Program kept offline', would_block_net: 'Program would be kept offline',
  full_block_on: 'Full Internet Block turned on', full_block_off: 'Full Internet Block turned off',
  watch_only_on: 'Watch-only turned on', watch_only_off: 'Watch-only turned off',
  pause: 'Filter paused', resume: 'Filter resumed', policy_applied: 'Settings received',
  device_activated: 'PC connected', remote_command: 'Command run',
  update_requested: 'Update asked for', updating: 'Update started', updated: 'Updated', update_failed: 'Update failed', update_rejected: 'Update refused',
  update_unconfirmed: 'Update failed, filter not confirmed', update_check: 'Checked for updates', lists_rejected: 'Site lists refused',
  pause_requested: 'Pause sent', resume_requested: 'Resume sent',
  uninstall_authorized: 'Uninstall approved', uninstall_attempt: 'Wrong uninstall code',
  bypass_attempt: 'Bypass attempt stopped', dns_changed: 'DNS setting was changed', dns_port_taken: 'A program took the place of the filter\'s DNS server',
  filter_ended: 'Filter was ended by force', watchdog_ended: 'Watchdog was ended by force',
  settings_changed: 'PC settings changed', pin_changed: 'PIN settings changed', filter_paused: 'Pause asked for', filter_resumed: 'Resume asked for',
  uninstall_code_created: 'Uninstall code made', recovery_code_shown: 'Recovery code shown', partner_categories_changed: 'Partner categories changed', device_added: 'PC added', device_removed: 'PC removed', device_restored: 'PC put back', device_deleted: 'PC deleted for good',
  partner_linked: 'IT partner in charge', partner_ended: 'IT partner ended',
  pc_linked: 'PC linked to a partner', pc_taken_over: 'PC taken over', pc_link_ended: 'Link to a partner ended', pc_link_refused: 'Linking a PC refused', pc_link_allowed: 'Partner allowed again',
  unblock_approved: 'Site request approved', unblock_denied: 'Site request denied', unblock_revoked: 'Approval ended',
  events_dropped: 'Old events deleted before they were sent', settings_restored: 'Damaged settings were restored', settings_unreadable: 'Settings could not be read',
  firewall_changed: 'Firewall was changed', hosts_file_tamper: 'Hosts file was changed',
};

// Reasons a PC gives as one word. Others, such as Adult, already read well.
const REASONS = {
  FullBlock: 'Full Internet Block', BlockedByManager: 'blocked by you', OffHours: 'not open at this hour', NotListed: 'not an allowed site', Unknown: 'a site we do not know', SocialMedia: 'Social media',
  AlcoholTobacco: 'Alcohol and tobacco', RemoteControl: 'Remote control programs', Piracy: 'Illegal downloads', Ai: 'AI chat and pictures',
  Comics: 'Comics and manga', Gossip: 'Celebrities', Forums: 'Forums and blogs', Webmail: 'Web mail', FileSharing: 'File sharing',
  Money: 'Banking and money', ShortLinks: 'Short links', Ads: 'Ads and trackers', Proxy: 'VPNs and proxies', Gaming: 'Games',
};

function eventName(type) {
  return EVENT_NAMES[type] || String(type || '').replace(/_/g, ' ');
}

function eventDetails(details) {
  if (!details) return '';
  try {
    const p = JSON.parse(details);
    if (p === null || typeof p !== 'object') return String(p);
    if (p.type) return [eventName(p.type), p.details].filter(Boolean).join(': ');
    if (p.app) return [p.app, p.reason].filter(Boolean).join(': ');
    if (p.domain && p.reason) return `${p.domain}${p.page || ''}: ${REASONS[p.reason] || p.reason}`;
    return p.domain || p.url || p.hostname || p.message ||
      Object.entries(p).map(([k, v]) => `${k.replace(/_/g, ' ')}: ${typeof v === 'object' ? JSON.stringify(v) : v}`).join(', ');
  } catch { return details || ''; }
}
