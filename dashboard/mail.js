// Received mail is written by strangers. It gets into the page as text only: textContent, or escapeHtml in the lists.
const MAIL_STATES = {
  delivered: ['Delivered', 'badge-green'],
  opened: ['Delivered and opened', 'badge-green'],
  clicked: ['Delivered and opened', 'badge-green'],
  sent: ['Sent, no answer yet', 'badge-muted'],
  queued: ['Waiting to be sent', 'badge-muted'],
  scheduled: ['Waiting to be sent', 'badge-muted'],
  delivery_delayed: ['Delayed', 'badge-yellow'],
  complained: ['Marked as spam', 'badge-red'],
  bounced: ['Not delivered: refused', 'badge-red'],
  failed: ['Not sent', 'badge-red'],
  suppressed: ['Not sent: address blocked at Resend', 'badge-red'],
  canceled: ['Canceled', 'badge-muted'],
};
const SENDERS = {
  confirmed: ['Sender checked', 'badge-green', 'The mail really comes from this address\'s domain.'],
  unknown: ['Sender not checked', 'badge-yellow', 'Nothing proves that this address sent the mail.'],
  failed: ['Sender probably forged', 'badge-red', 'The check of the sender failed. Do not trust the address.'],
};

let mailBox = 'received';
let mailPages = ['']; // where each page up to this one starts
let mailRequest = 0;
let openRequest = 0;

const mailTime = time => (time ? formatDate(time) : 'No time');
/** Letters of other alphabets can look like ours, so such an address can pass for one you know. */
const oddAddress = address => /[^\x21-\x7e]|xn--/i.test(address);
const oddBadge = address => (oddAddress(address) ? ' <span class="badge badge-red">Unusual letters in the address</span>' : '');

function receivedRow(m) {
  return `<button class="mail-row" data-action="openMail" data-arg="${escapeHtml(m.id)}">
    <strong><bdi>${escapeHtml(m.subject || 'No subject')}</bdi></strong><small>${escapeHtml(mailTime(m.created_at))}</small>
    <small><bdi>${escapeHtml(m.from.address || 'No sender')}</bdi>${m.from.name ? ` (<bdi>${escapeHtml(m.from.name)}</bdi>)` : ''}${oddBadge(m.from.address)}</small>
    <small>${m.attachments ? `${m.attachments} file${m.attachments === 1 ? '' : 's'}` : ''}</small>
  </button>`;
}

function sentRow(m) {
  const [state, badge] = Object.hasOwn(MAIL_STATES, m.state) ? MAIL_STATES[m.state] : [m.state || 'Not known', 'badge-muted'];
  return `<div class="mail-row">
    <strong><bdi>${escapeHtml(m.subject || 'No subject')}</bdi></strong><small>${escapeHtml(mailTime(m.created_at))}</small>
    <small>To <bdi>${escapeHtml(m.to.join(', '))}</bdi></small><span><span class="badge ${badge}">${escapeHtml(state)}</span></span>
  </div>`;
}

async function loadMail() {
  const request = ++mailRequest;
  const list = document.getElementById('mail-list');
  const newer = document.getElementById('mail-newer');
  const older = document.getElementById('mail-older');
  newer.hidden = older.hidden = true;
  list.innerHTML = '<div class="empty-state"><span class="spinner"></span></div>';
  const after = mailPages.at(-1);
  try {
    const answer = await API.get(`/mail/${mailBox}${after ? `?after=${after}` : ''}`);
    if (request !== mailRequest) return;
    if (answer.needs_key) {
      document.getElementById('mail-setup').hidden = false;
      document.getElementById('mail-box').hidden = true;
      return;
    }
    older.dataset.next = answer.next || '';
    older.hidden = !answer.next;
    list.innerHTML = answer.mail.map(mailBox === 'received' ? receivedRow : sentRow).join('')
      || `<div class="empty-state">${answer.next ? 'No mail of this address on this page. Older mail may have some.'
        : after ? 'No older mail.' : mailBox === 'received' ? 'No mail in the last 30 days.' : 'Nothing sent in the last 30 days.'}</div>`;
  } catch (e) {
    if (request !== mailRequest) return;
    list.innerHTML = `<div class="empty-state"><p>${escapeHtml(e.message)}</p><br><button class="btn btn-outline" data-action="loadMail">Try again</button></div>`;
  }
  newer.hidden = mailPages.length < 2;
}

function fileSize(bytes) {
  if (bytes === null) return 'size not known';
  if (bytes < 1024) return `${bytes} bytes`;
  return bytes < 1024 * 1024 ? `${Math.round(bytes / 1024)} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

async function openMail(id) {
  const request = ++openRequest;
  const set = (name, text) => { document.getElementById(`mail-${name}`).textContent = text; };
  const box = document.getElementById('mail-open');
  box.hidden = true;
  set('status', 'Loading…');
  openModal('mail-view');
  try {
    const mail = await API.get(`/mail/received/${id}`);
    if (request !== openRequest) return;
    if (mail.needs_key) { closeModal('mail-view'); loadMail(); return; }
    const { address, name } = mail.from;
    set('status', '');
    set('subject', mail.subject || 'No subject');
    set('address', address || 'No sender');
    set('name', name ? `(calls itself "${name}")` : '');
    const [label, badge, meaning] = SENDERS[mail.sender];
    document.getElementById('mail-sender').innerHTML = `<span class="badge ${badge}">${label}</span>${oddBadge(address)} <small>${meaning}</small>`;
    set('reply-to', mail.reply_to.length ? `Asks for answers to another address: ${mail.reply_to.join(', ')}` : '');
    set('time', mailTime(mail.created_at));
    set('text', mail.text || 'This mail has no text.');
    document.getElementById('mail-files').innerHTML = mail.attachments.length
      ? `<p><strong>Files.</strong> They cannot be opened here.</p><ul class="hint">${mail.attachments.map(f => `<li><bdi>${escapeHtml(f.name)}</bdi>, ${fileSize(f.size)}</li>`).join('')}</ul>` : '';
    const reply = document.getElementById('mail-reply');
    reply.hidden = !/^[^\s<>"(),:;@]+@[^\s<>"(),:;@]+$/.test(address);
    const subject = /^re:/i.test(mail.subject) ? mail.subject : `Re: ${mail.subject}`;
    reply.href = `mailto:${encodeURIComponent(address)}?subject=${encodeURIComponent(subject)}`;
    box.hidden = false;
  } catch (e) {
    if (request === openRequest) set('status', e.message);
  }
}

registerActions({
  loadMail,
  openMail,
  showMail(name, button) {
    mailBox = name;
    mailPages = [''];
    document.querySelectorAll('.tab-btn').forEach(tab => {
      tab.classList.toggle('active', tab === button);
      tab.setAttribute('aria-pressed', tab === button);
    });
    loadMail();
  },
  olderMail(_, button) { mailPages.push(button.dataset.next); loadMail(); },
  newerMail() { mailPages.pop(); loadMail(); },
});

(async () => {
  if (!await initPage('Support Mail')) return;
  if (!isSuperAdmin()) { window.location.href = '/admin/index.html'; return; }
  loadMail();
})();
