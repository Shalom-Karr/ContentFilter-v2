const field = id => document.getElementById(id);
let codeFor = null; // What the code form is checking: { email, purpose, challenge }

function showStep(step, message = '') {
  document.querySelectorAll('.auth-card form').forEach(form => { form.hidden = form.id !== `step-${step}`; });
  say(message, 'success');
  field(`step-${step}`).querySelector('input').focus();
}

function say(message, kind = 'error') {
  const el = document.querySelector('.auth-card form:not([hidden]) .auth-message');
  el.textContent = message;
  el.dataset.kind = kind;
}

/** Runs one request for a button, and shows why when it fails. */
async function busy(button, work) {
  setLoading(button, true);
  say('');
  try { await work(); } catch (e) { say(e.message); }
  setLoading(button, false);
}

async function send(path, body) { return (await API.fetch('POST', `/auth/${path}`, body)).data; }

const NOT_SENT = 'The code could not be emailed. Wait a minute, then press Resend code.';

function askForCode(email, purpose, challenge) {
  codeFor = { email, purpose, challenge };
  field('code-title').textContent = purpose === 'login' ? 'Enter your code' : 'Verify your email';
  field('code-email').textContent = email;
  field('code').value = '';
  showStep('code');
}

registerActions({
  showStep: step => showStep(step),

  signIn: (_, form) => busy(form.querySelector('[type=submit]'), async () => {
    const data = await send('login', { email: field('email').value.trim(), password: field('password').value });
    field('password').value = '';
    askForCode(data.email, data.requires_otp ? 'login' : 'verify_email', data.challenge);
    if (data.sent === false) say(NOT_SENT);
  }),

  checkCode: (_, form) => busy(form.querySelector('[type=submit]'), async () => {
    const { email, purpose, challenge } = codeFor;
    const code = field('code').value;
    const { account } = purpose === 'login'
      ? await send('verify-login-otp', { email, code, challenge })
      : await send('verify-email', { email, code, challenge });
    window.location.href = account.status === 'pending' ? '/admin/awaiting.html' : '/admin/index.html';
  }),

  resendCode: (_, button) => busy(button, async () => {
    const { sent } = await send('resend-otp', codeFor);
    // Without a password the server does not say whether anything went out.
    if (sent === undefined) say('If this address is waiting for a code, a new one is on its way.', 'success');
    else sent ? say('A new code was sent.', 'success') : say(NOT_SENT);
  }),

  sendResetCode: (_, form) => busy(form.querySelector('[type=submit]'), async () => {
    await send('forgot-password', { email: field('forgot-email').value.trim() });
    showStep('reset');
  }),

  resetPassword: (_, form) => busy(form.querySelector('[type=submit]'), async () => {
    const email = field('forgot-email').value.trim();
    await send('reset-password', { email, code: field('reset-code').value, password: field('reset-password').value });
    form.reset();
    field('email').value = email;
    showStep('login', 'Password changed. Sign in with the new one.');
  }),
});

// Signing up ends here, with the code that was just sent. After # the address stays out of server logs.
const signedUp = new URLSearchParams(window.location.hash.slice(1)), toVerify = signedUp.get('verify');
if (toVerify) {
  history.replaceState(null, '', window.location.pathname);
  askForCode(toVerify, 'verify_email', signedUp.get('challenge') ?? undefined);
}
