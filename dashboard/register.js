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
      organization: value('org'),
      application_reason: value('reason'),
    });
    window.location.href = '/admin/login.html' + (data.requires_verification ? `#verify=${encodeURIComponent(data.email)}` : '');
  } catch (e) {
    error.textContent = e.message;
    setLoading(btn, false);
  }
}
registerActions({ register });
