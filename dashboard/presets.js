// Starting points for a PC, and the form that shows every setting before it is saved.
const CATEGORY_GROUPS = {
  Safety: {
    Adult: 'Adult', Malware: 'Malware', Gambling: 'Gambling', Drugs: 'Drugs', AlcoholTobacco: 'Alcohol and tobacco', Violence: 'Violence',
    Weapons: 'Weapons', Dating: 'Dating', Proxy: 'VPNs and proxies', RemoteControl: 'Remote control programs', Piracy: 'Illegal downloads',
  },
  'Social and fun': {
    SocialMedia: 'Social media', Chat: 'Chat', Forums: 'Forums and blogs', Ai: 'AI chat and pictures', Videos: 'Videos', Music: 'Music',
    Gaming: 'Games', Comics: 'Comics and manga', Sports: 'Sports', Gossip: 'Celebrities', Astrology: 'Astrology',
  },
  'Shopping and money': {
    Shopping: 'Shopping', Money: 'Banking and money', Crypto: 'Crypto', Jobs: 'Jobs', Travel: 'Travel', Food: 'Food',
  },
  'News and knowledge': { News: 'News', Education: 'Education', Health: 'Health', Religion: 'Religion' },
  Technical: { Webmail: 'Web mail', FileSharing: 'File sharing', ShortLinks: 'Short links', Ads: 'Ads and trackers' },
};
const CATEGORIES = Object.assign({}, ...Object.values(CATEGORY_GROUPS));
/** Only where the name does not say it. */
const CATEGORY_NOTES = {
  Malware: 'Viruses and fake sites.', RemoteControl: 'Lets someone else use this PC.', Piracy: 'Films, games and books copied without permission.',
  Videos: 'Also closes YouTube Music, which is part of YouTube.', Music: 'YouTube itself stays open.',
  Money: 'Also closes PayPal.', Food: 'Recipes, restaurants and delivery.', Education: 'Also closes learning sites and most universities.',
  Religion: 'Sites of many religions.', Webmail: 'Email in the browser, such as Gmail.', ShortLinks: 'Addresses such as bit.ly that hide where they go.',
};
const ALWAYS = ['Adult', 'Gambling', 'Malware', 'Drugs', 'Proxy', 'Dating', 'Violence'];
const LOCKED = 'Locked. Only the owner can turn this off.';

/** One category and its switch. The server says which ones are locked, and refuses to turn those off. */
function categorySwitch(id, on, locked, attributes) {
  const note = CATEGORY_NOTES[id] ? `<small class="note">${CATEGORY_NOTES[id]}</small>` : '';
  return `<div class="cat-item"><span>${CATEGORIES[id]}${note}${locked ? `<small class="locked">${Icons.lock} ${LOCKED}</small>` : ''}</span>
    <label class="toggle"><input type="checkbox" ${attributes} ${on ? 'checked' : ''} ${locked ? 'disabled' : ''} aria-label="Block ${CATEGORIES[id]}${locked ? `. ${LOCKED}` : ''}"><span class="toggle-track"></span></label></div>`;
}

/** Every category under the heading of its group, for inside a `.cat-grid`. */
function categoryGroups(draw) {
  return `<p class="hint cat-wide">Demo lists: they miss sites and can block wrong ones.</p>${Object.entries(CATEGORY_GROUPS).map(([title, group]) =>
    `<h5 class="cat-wide">${title}</h5>${Object.keys(group).map(draw).join('')}`).join('')}`;
}

/** Learning sites, and the addresses they load their own pictures and scripts from. */
const LEARNING_SITES = [
  'khanacademy.org', 'kastatic.org', 'kasandbox.org', 'pbskids.org', 'pbs.org', 'wikipedia.org', 'wikimedia.org', 'britannica.com',
  'kids.nationalgeographic.com', 'natgeofe.com', 'nasa.gov', 'starfall.com', 'ixl.com', 'code.org', 'getepic.com', 'scholastic.com',
  'ck12.org', 'mathsisfun.com', 'merriam-webster.com', 'typing.com', 'duolingo.com', 'seesaw.me',
  'classroom.google.com', 'docs.google.com', 'accounts.google.com', 'apis.google.com', 'fonts.googleapis.com', 'gstatic.com',
  'msftconnecttest.com',
];
const EVERY_DAY = [0, 1, 2, 3, 4, 5, 6];
const PRESETS = {
  child: {
    name: 'Child', about: 'Only learning sites, and sites you allowed yourself, open. Shopping, games, videos and everything else are blocked. No internet 8 PM to 7 AM.',
    settings: {
      categories: [...ALWAYS, 'SocialMedia', 'Videos', 'Music', 'Gaming', 'Chat'],
      safe_search: true, whitelist_only: true, schedules: [{ days: EVERY_DAY, start: 20 * 60, end: 7 * 60 }],
    },
  },
  teen: {
    name: 'Teen', about: 'The basic protection. No internet 11 PM to 6 AM.',
    settings: { categories: ALWAYS, safe_search: true, schedules: [{ days: EVERY_DAY, start: 23 * 60, end: 6 * 60 }] },
  },
  adult: {
    name: 'Adult', about: 'The basic protection, all day.',
    settings: { categories: ALWAYS, safe_search: true, schedules: [] },
  },
  work: {
    name: 'Work', about: 'The basic protection, plus social media, videos, music and games, all day.',
    settings: { categories: [...ALWAYS, 'SocialMedia', 'Videos', 'Music', 'Gaming'], safe_search: true, schedules: [] },
  },
};
const PRESET_ZONE = Intl.DateTimeFormat().resolvedOptions().timeZone;

const toTime = minutes => `${String(Math.floor(minutes / 60)).padStart(2, '0')}:${String(minutes % 60).padStart(2, '0')}`;
const toMinutes = time => { const [h, m] = time.split(':').map(Number); return h * 60 + m; };

/** Draws the preset buttons and every setting they fill in. Nothing is saved: read() gives what is on screen. */
function presetForm(box, current, locked = []) {
  box.innerHTML = `
    <div class="preset-buttons" role="group" aria-label="Presets">${Object.entries(PRESETS).map(([id, p]) => `
      <button type="button" class="preset" data-preset="${id}" aria-pressed="false">${Icons.users}<span><strong>${p.name}</strong><small>${p.about}</small></span></button>`).join('')}
    </div>
    <h4>Blocked categories</h4>
    <div class="cat-grid">${categoryGroups(id => categorySwitch(id, false, locked.includes(id), `data-category="${id}"`))}
    </div>
    <h4>Browsing</h4>
    <label class="toggle rule"><input type="checkbox" data-safe-search><span class="toggle-track"></span>
      <span><strong>Safe search</strong><small>Hides explicit results on Google, Bing, DuckDuckGo and YouTube.</small></span></label>
    <label class="toggle rule"><input type="checkbox" data-allowed-only><span class="toggle-track"></span>
      <span><strong>Allowed sites only</strong><small>Blocks every site that is not in the list below.</small></span></label>
    <label class="preset-sites">Allowed sites, one on each line<textarea class="form-input" data-allowed rows="6" spellcheck="false" autocapitalize="none"></textarea></label>
    <p class="hint" data-sites-note role="status"></p>
    <h4>No-internet hours</h4>
    <div class="preset-hours"></div>
    <button type="button" class="btn btn-outline btn-sm" data-add-hours>${Icons.plus} Add hours</button>
    <p class="hint">Times use your time zone: ${escapeHtml((current.timezone || PRESET_ZONE).replace(/_/g, ' '))}.</p>`;

  // Sites a preset filled in. Settings saved before this was recorded have all of them, or the person's own choice.
  const listed = current.whitelisted_domains || [];
  let fromPreset = current.preset_sites || (LEARNING_SITES.every(site => listed.includes(site)) ? LEARNING_SITES : []);
  const own = listed.filter(site => !fromPreset.includes(site));

  const hours = box.querySelector('.preset-hours');
  function addHours(s) {
    const row = document.createElement('div');
    row.className = 'preset-hours-row';
    row.innerHTML = `
      <fieldset><legend>Starting on</legend>${['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].map((day, i) => `<label><input type="checkbox" value="${i}" ${s.days.includes(i) ? 'checked' : ''}> ${day}</label>`).join('')}</fieldset>
      <label>From <input type="time" class="form-input" data-start value="${toTime(s.start)}" required></label>
      <label>Until <input type="time" class="form-input" data-end value="${toTime(s.end)}" required></label>
      <button type="button" class="btn btn-outline btn-sm">Remove</button>`;
    row.querySelector('button').onclick = () => row.remove();
    hours.append(row);
  }
  function fill(settings) {
    box.querySelectorAll('[data-category]').forEach(input => { input.checked = input.disabled || settings.categories.includes(input.dataset.category); });
    box.querySelector('[data-safe-search]').checked = settings.safe_search !== false;
    box.querySelector('[data-allowed-only]').checked = settings.whitelist_only === true;
    box.querySelector('[data-allowed]').value = (settings.whitelisted_domains || []).join('\n');
    hours.replaceChildren();
    (settings.schedules || []).forEach(addHours);
  }
  function press(id) {
    box.querySelectorAll('.preset').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.preset === id)));
  }
  box.querySelectorAll('.preset').forEach(button => {
    button.onclick = () => {
      const { settings } = PRESETS[button.dataset.preset];
      const removed = settings.whitelist_only ? [] : listed.filter(site => fromPreset.includes(site) && !own.includes(site));
      if (settings.whitelist_only) fromPreset = LEARNING_SITES.filter(site => !own.includes(site));
      fill({ ...settings, whitelisted_domains: settings.whitelist_only ? [...own, ...fromPreset] : own });
      box.querySelector('[data-sites-note]').textContent = [
        own.length && `You allowed these yourself, so they stay: ${own.join(', ')}.`,
        settings.whitelist_only && `The preset adds ${fromPreset.length} learning sites.`,
        removed.length && `The ${removed.length} learning sites from the Child preset are taken out.`,
      ].filter(Boolean).join(' ');
      press(button.dataset.preset);
    };
  });
  box.querySelector('[data-add-hours]').onclick = () => addHours({ days: EVERY_DAY, start: 22 * 60, end: 6 * 60 });
  fill({ categories: ALWAYS, ...current });

  return {
    /** Throws with a plain message when the hours do not make sense. */
    read() {
      const schedules = [...hours.children].map(row => {
        const days = [...row.querySelectorAll('fieldset input:checked')].map(input => Number(input.value));
        const [start, end] = ['start', 'end'].map(name => row.querySelector(`[data-${name}]`).value);
        if (!days.length) throw new Error('Pick at least one day for the no-internet hours.');
        if (!start || !end || start === end) throw new Error('The no-internet hours need two different times.');
        return { days, start: toMinutes(start), end: toMinutes(end) };
      });
      const sites = [...new Set(box.querySelector('[data-allowed]').value.split(/[\s,]+/).filter(Boolean).map(siteOf))];
      return {
        categories: [...box.querySelectorAll('[data-category]:checked')].map(input => input.dataset.category),
        safe_search: box.querySelector('[data-safe-search]').checked,
        whitelist_only: box.querySelector('[data-allowed-only]').checked,
        whitelisted_domains: sites,
        preset_sites: sites.filter(site => fromPreset.includes(site)),
        schedules,
        timezone: current.timezone || PRESET_ZONE,
      };
    },
  };
}
