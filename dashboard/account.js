const ROLES = { super_admin: 'Admin', it_partner: 'IT Partner' };

function showMessage(id, text, kind) {
  const el = document.getElementById(id);
  el.textContent = text;
  el.dataset.kind = kind;
}

async function saveProfile() {
  try {
    const profile = { name: document.getElementById('prof-name').value, organization: document.getElementById('prof-org').value };
    await API.put('/account/profile', profile);
    Object.assign(API.user, profile);
    showUser();
    showMessage('profile-msg', 'Profile updated', 'success');
  } catch (e) {
    showMessage('profile-msg', e.message, 'error');
  }
}

async function changePassword(_, form) {
  const password = document.getElementById('pw-new').value;
  if (password !== document.getElementById('pw-confirm').value) return showMessage('password-msg', 'Passwords do not match', 'error');
  try {
    // Not API.post: 401 here can mean that the current password is wrong, which must not end on the sign-in page.
    await API.fetch('POST', '/account/change-password', {
      current_password: document.getElementById('pw-current').value,
      new_password: password,
    });
    form.reset();
    showMessage('password-msg', 'Password updated', 'success');
  } catch (e) {
    showMessage('password-msg', e.message, 'error');
  }
}

registerActions({ saveProfile, changePassword });

(async () => {
  if (!await initPage('My Account')) return;
  document.getElementById('prof-email').value = API.user.email;
  document.getElementById('prof-name').value = API.user.name;
  document.getElementById('prof-org').value = API.user.organization || '';
  document.getElementById('prof-role').textContent = ROLES[API.user.role] || API.user.role;
  document.getElementById('prof-created').textContent = parseDate(API.user.created_at).toLocaleDateString('en-US', { dateStyle: 'long' });
})();
