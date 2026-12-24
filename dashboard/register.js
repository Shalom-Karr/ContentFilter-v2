const partner = document.getElementById('partner-fields');

function chooseType(type) {
  partner.hidden = partner.disabled = type !== 'partner';
  document.getElementById('submit-btn').textContent = type === 'partner' ? 'Submit Application' : 'Create Account';
}

async function register() {
  const value = id => document.getElementById(id).value;
  const btn = document.getElementById('submit-btn');
  const error = document.getElementById('error');
  error.textContent = '';
  setLoading(btn, true);
  try {
    const { data } = await API.fetch('POST', '/auth/register', {
      name: value('name'),
      email: value('email'),
      password: value('password'),
      ...(partner.disabled ? { account_type: 'family' } : { account_type: 'partner', organization: value('org'), application_reason: value('reason') }),
    });
    window.location.href = '/admin/login.html' + (data.requires_verification ? `#${new URLSearchParams({ verify: data.email, challenge: data.challenge })}` : '');
  } catch (e) {
    error.textContent = e.message;
    setLoading(btn, false);
  }
}
registerActions({ register, chooseType });
