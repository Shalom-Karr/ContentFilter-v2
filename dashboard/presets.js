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
  Food: 'Recipes, restaurants and delivery.', Religion: 'Sites of many religions.', Webmail: 'Email in the browser, such as Gmail.',
  ShortLinks: 'Addresses such as bit.ly that hide where they go.',
};
/** What blocking it does besides. */
const BLOCKING_NOTES = {
  Videos: 'Also closes YouTube Music, which is part of YouTube.', Music: 'YouTube itself stays open.',
  Money: 'Also closes PayPal.', Education: 'Also closes learning sites and most universities.',
};
/** Our lists of these hold few of the sites there are. Measured in PROOF.md. */
const SMALL_LISTS = ['Drugs', 'Violence', 'Chat', 'Weapons', 'AlcoholTobacco', 'Comics', 'Astrology', 'News', 'Forums', 'Travel', 'Food'];
const SMALL_LIST = 'Small list: many sites are missing.';
const ALWAYS = ['Adult', 'Gambling', 'Malware', 'Drugs', 'Proxy', 'Dating', 'Violence'];
const LOCKED = 'Locked. Only the owner can turn this off.';

function categoryLabel(id, note, locked) {
  return `<span>${CATEGORIES[id]}${SMALL_LISTS.includes(id) ? `<small class="note">${SMALL_LIST}</small>` : ''}${note ? `<small class="note">${note}</small>` : ''}${locked ? `<small class="locked">${Icons.lock} ${LOCKED}</small>` : ''}</span>`;
}

/** One category and its switch. The server says which ones are locked, and refuses to turn those off. */
function categorySwitch(id, on, locked, attributes) {
  return `<div class="cat-item">${categoryLabel(id, CATEGORY_NOTES[id] || BLOCKING_NOTES[id], locked)}
    <label class="toggle"><input type="checkbox" ${attributes} ${on ? 'checked' : ''} ${locked ? 'disabled' : ''} aria-label="Block ${CATEGORIES[id]}${locked ? `. ${LOCKED}` : ''}"><span class="toggle-track"></span></label></div>`;
}

/** One kind of site where only some kinds open: `state` is 'allow', 'block' or ''. */
function kindChoice(id, state, locked, attributes) {
  const mayAllow = state === 'allow' || !API.user?.locked_categories?.includes(id);
  const option = (value, name) => `<option value="${value}" ${state === value ? 'selected' : ''}>${name}</option>`;
  return `<div class="cat-item kind-${state || 'none'}">${categoryLabel(id, CATEGORY_NOTES[id], locked)}
    <select class="form-input" ${attributes} ${locked ? 'disabled' : ''} aria-label="${CATEGORIES[id]}${locked ? `. ${LOCKED}` : ''}">${option('', 'Not chosen')}${mayAllow ? option('allow', 'Allowed') : ''}${option('block', 'Blocked')}</select></div>`;
}

/** Every category as the chosen mode needs it. `attributes(id)` goes on each switch or choice. */
function categoryGrid(mode, blocked, allowed, locked, attributes) {
  if (mode !== 'kinds') return categoryGroups(id => categorySwitch(id, blocked.includes(id), locked.includes(id), attributes(id)));
  return `<div class="hint cat-wide"><strong>Allowed</strong>: these sites open. <strong>Blocked</strong>: these sites stay closed, even if they are also of an allowed kind.
    <strong>Not chosen</strong>: closed, unless a site is also of an allowed kind.</div>
    <p class="hint cat-wide">The lists know only some sites of each kind. A good site can stay closed until you add it to your list, and some pages can miss pictures.</p>` +
    categoryGroups(id => kindChoice(id, blocked.includes(id) ? 'block' : allowed.includes(id) ? 'allow' : '', locked.includes(id), attributes(id)));
}

/** How it is decided whether a site opens. */
const MODES = {
  sites: { name: 'Only sites on my list', about: 'Everything else is closed, always or only at certain hours. For a young child.' },
  kinds: { name: 'Only kinds of sites I allow', about: 'You pick kinds, such as News. A site we do not know is blocked. For a teen.' },
  all: { name: 'Everything except what I block', about: 'Every site opens unless you block it or its kind. For an adult or for work.' },
};
const modeOf = settings => MODES[settings.mode] ? settings.mode : settings.whitelist_only === true ? 'sites' : 'all';

const ONLY_INSTALLED_SINCE = '0.5.2';
const HOURS = { nothing: 'Nothing opens', list: 'Only the sites on your list open' };
/** What opens in hours that were saved without a choice, and on a PC that does not know the choice. The same as in workers/src/policy.ts. */
const opensByMode = (mode, version) => mode === 'all' || isOlder(version, '0.5.0') ? 'list' : 'nothing';
/** What the PC really does in these hours. */
const opensIn = (row, mode, version) => !row.opens || isOlder(version, '0.5.1') ? opensByMode(mode, version) : row.opens;

function modeCards(chosen, attributes) {
  return `<fieldset class="modes"><legend class="sr-only">How sites open</legend>${Object.entries(MODES).map(([id, mode]) => `
    <label class="mode"><input type="radio" name="mode" value="${id}" ${attributes} ${id === chosen ? 'checked' : ''}><span><strong>${mode.name}</strong><small>${mode.about}</small></span></label>`).join('')}
  </fieldset>`;
}

/** What a mode means with these settings, in one sentence. */
function modeEffect(mode, kinds, sites) {
  const list = sites ? `the ${sites} ${sites === 1 ? 'site' : 'sites'} on your list` : '';
  if (mode === 'all') return 'Every site will open, except the sites and kinds you block.';
  if (mode === 'sites') return sites ? `Only ${list} will open, and every other site will be blocked.` : 'Your list is empty, so no site will open until you add one.';
  if (!kinds) return `You have not allowed any kind yet, so ${list ? `only ${list}` : 'no site'} will open until you do.`;
  return `Only sites of the ${kinds} ${kinds === 1 ? 'kind' : 'kinds'} you allow${list && ` and ${list}`} will open, and every site we do not know will be blocked.`;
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
/** Search and school work, for where only some kinds of sites open. */
const SEARCH_SITES = [
  'www.google.com', 'www.bing.com', 'duckduckgo.com', 'gstatic.com', 'wikipedia.org', 'wikimedia.org',
  'classroom.google.com', 'docs.google.com', 'accounts.google.com', 'apis.google.com', 'msftconnecttest.com',
];
/** Work sites that a list of social media, chat, videos, games or dating names, or may name later. */
const WORK_SITES = [
  'linkedin.com', 'licdn.com', 'lnkd.in', 'slack.com', 'slack-edge.com', 'teams.microsoft.com', 'teams.live.com', 'zoom.us', 'webex.com',
  'whatsapp.com', 'whatsapp.net', 'youtube.com', 'youtu.be', 'ytimg.com', 'googlevideo.com', 'youtube-nocookie.com',
  'vimeo.com', 'vimeocdn.com', 'loom.com', 'eventbrite.com', 'meetup.com', 'gravatar.com',
];
const EVERY_DAY = [0, 1, 2, 3, 4, 5, 6];
const PRESETS = {
  child: {
    name: 'Child', about: 'Only learning sites, and sites you allowed yourself, open. Shopping, games, videos and everything else are blocked. Only installed programs go online. No internet 8 PM to 7 AM.',
    sites: LEARNING_SITES, adds: 'learning sites',
    settings: {
      categories: [...ALWAYS, 'SocialMedia', 'Videos', 'Music', 'Gaming', 'Chat'],
      allowed_categories: [], mode: 'sites', safe_search: true, schedules: [{ days: EVERY_DAY, start: 20 * 60, end: 7 * 60 }],
      strict_udp: true, only_installed: true,
    },
  },
  teen: {
    name: 'Teen', about: 'Only the kinds of sites you allow open, such as learning, news and music. A site we do not know is blocked. No internet 11 PM to 6 AM.',
    sites: SEARCH_SITES, adds: 'sites for search and school work',
    settings: { categories: ALWAYS, allowed_categories: ['Education', 'News', 'Music', 'Sports', 'Shopping', 'Health', 'Travel', 'Food'], mode: 'kinds', safe_search: true, schedules: [{ days: EVERY_DAY, start: 23 * 60, end: 6 * 60 }] },
  },
  adult: {
    name: 'Adult', about: 'Every site opens except the unsafe kinds, such as adult sites and gambling, all day.',
    settings: { categories: ALWAYS, allowed_categories: [], mode: 'all', safe_search: true, schedules: [] },
  },
  work: {
    name: 'Work', about: 'Anything that may be work opens, such as LinkedIn, YouTube, web mail, video meetings and AI. Social media, films, music, games and unsafe kinds are blocked.',
    sites: WORK_SITES, adds: 'work sites',
    settings: { categories: [...ALWAYS, 'SocialMedia', 'Videos', 'Music', 'Gaming'], allowed_categories: [], mode: 'all', safe_search: true, schedules: [] },
  },
};
const PRESET_ZONE = Intl.DateTimeFormat().resolvedOptions().timeZone;

const toTime = minutes => `${String(Math.floor(minutes / 60)).padStart(2, '0')}:${String(minutes % 60).padStart(2, '0')}`;
const toMinutes = time => { const [h, m] = time.split(':').map(Number); return h * 60 + m; };

/** A PC with an older filter does not know the switch, so it cannot be turned on there. */
function programSwitch(id, name, about, since, version) {
  const tooOld = isOlder(version, since);
  return `<label class="toggle rule"><input type="checkbox" data-switch="${id}" data-since="${since}"><span class="toggle-track"></span>
      <span><strong>${name}</strong><small>${about}${tooOld ? ` Needs filter version ${since} on this PC.` : ''}</small></span></label>`;
}

/** Draws the preset buttons and every setting they fill in. Nothing is saved: read() gives what is on screen. */
function presetForm(box, current, locked = [], version) {
  box.innerHTML = `
    <div class="preset-buttons" role="group" aria-label="Presets">${Object.entries(PRESETS).map(([id, p]) => `
      <button type="button" class="preset" data-preset="${id}" aria-pressed="false">${Icons.users}<span><strong>${p.name}</strong><small>${p.about}</small></span></button>`).join('')}
    </div>
    <h4>How sites open</h4>
    <div data-modes></div>
    <p class="hint" data-mode-effect role="status"></p>
    <div data-kinds><h4></h4><div class="cat-grid"></div></div>
    <h4>Browsing</h4>
    <label class="toggle rule"><input type="checkbox" data-safe-search><span class="toggle-track"></span>
      <span><strong>Safe search</strong><small>Hides explicit results on Google, Bing, DuckDuckGo and YouTube.</small></span></label>
    <label class="preset-sites">Your list: sites that open, one on each line<textarea class="form-input" data-allowed rows="6" spellcheck="false" autocapitalize="none"></textarea></label>
    <p class="hint" data-sites-note role="status"></p>
    <h4>Programs</h4>
    ${programSwitch('strict_udp', 'Block unknown calls', 'Also blocks apps that connect without looking up a name first. Video calls and some games stop working.', '0.5.0', version)}
    ${programSwitch('only_installed', 'Only installed programs can go online', 'Programs saved on this PC without an administrator, and script tools, stay offline. Discord, Spotify and some games stop until you allow them on the page of the PC.', ONLY_INSTALLED_SINCE, version)}
    <h4>Set hours</h4>
    <div class="preset-hours"></div>
    <button type="button" class="btn btn-outline btn-sm" data-add-hours>${Icons.plus} Add hours</button>
    <p class="hint">Times use your time zone: ${escapeHtml((current.timezone || PRESET_ZONE).replace(/_/g, ' '))}.</p>`;

  // Sites a preset filled in. Settings saved before this was recorded have all of them, or the person's own choice.
  const listed = current.whitelisted_domains || [];
  let fromPreset = current.preset_sites || (LEARNING_SITES.every(site => listed.includes(site)) ? LEARNING_SITES : []);
  const own = listed.filter(site => !fromPreset.includes(site));

  let mode, blocked, allowed;
  const hours = box.querySelector('.preset-hours');
  function addHours(s) {
    const row = document.createElement('div');
    row.className = 'preset-hours-row';
    row.innerHTML = `
      <fieldset><legend>Starting on</legend>${['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].map((day, i) => `<label><input type="checkbox" value="${i}" ${s.days.includes(i) ? 'checked' : ''}> ${day}</label>`).join('')}</fieldset>
      <label>From <input type="time" class="form-input" data-start value="${toTime(s.start)}" required></label>
      <label>Until <input type="time" class="form-input" data-end value="${toTime(s.end)}" required></label>
      <label>In these hours <select class="form-input" data-opens>${Object.entries(HOURS).map(([id, name]) => `<option value="${id}">${name}</option>`).join('')}</select></label>
      <button type="button" class="btn btn-outline btn-sm">Remove</button>`;
    const opens = row.querySelector('[data-opens]');
    row.chosen = s.opens;
    opens.value = s.opens || opensByMode(mode, version);
    opens.onchange = () => { row.chosen = opens.value; };
    row.querySelector('button').onclick = () => row.remove();
    hours.append(row);
  }
  function fill(settings) {
    mode = modeOf(settings);
    blocked = [...new Set([...settings.categories, ...locked])];
    allowed = (settings.allowed_categories || []).filter(id => !blocked.includes(id));
    box.querySelector('[data-modes]').innerHTML = modeCards(mode, '');
    box.querySelector('[data-safe-search]').checked = settings.safe_search !== false;
    // Only the preset for a child says something about these. The others leave them as they are.
    box.querySelectorAll('[data-switch]').forEach(input => {
      const id = input.dataset.switch, now = current[id] === true;
      const tooOld = isOlder(version, input.dataset.since);
      input.checked = now || settings[id] === true && !tooOld;
      input.disabled = tooOld && !now;
    });
    box.querySelector('[data-allowed]').value = (settings.whitelisted_domains || []).join('\n');
    hours.replaceChildren();
    (settings.schedules || []).forEach(addHours);
    drawMode();
  }
  function drawMode() {
    // Hours saved without a choice follow the mode, on the PC too.
    [...hours.children].filter(row => !row.chosen).forEach(row => { row.querySelector('[data-opens]').value = opensByMode(mode, version); });
    const kinds = box.querySelector('[data-kinds]');
    kinds.hidden = mode === 'sites';
    kinds.querySelector('h4').textContent = mode === 'kinds' ? 'Kinds of sites' : 'Blocked categories';
    kinds.querySelector('.cat-grid').classList.toggle('kinds', mode === 'kinds');
    kinds.querySelector('.cat-grid').innerHTML = categoryGrid(mode, blocked, allowed, locked, id => `data-category="${id}"`);
    showEffect();
  }
  function showEffect() {
    box.querySelector('[data-mode-effect]').textContent = modeEffect(mode, allowed.length, sitesTyped().length);
  }
  const sitesTyped = () => [...new Set(box.querySelector('[data-allowed]').value.split(/[\s,]+/).filter(Boolean))];
  box.onchange = ({ target }) => {
    const id = target.dataset.category;
    if (target.name === 'mode') {
      mode = target.value;
      drawMode();
    } else if (id) {
      const state = target.matches('select') ? target.value : target.checked ? 'block' : '';
      blocked = blocked.filter(c => c !== id).concat(state === 'block' ? id : []);
      allowed = allowed.filter(c => c !== id).concat(state === 'allow' ? id : []);
      if (target.matches('select')) target.closest('.cat-item').className = `cat-item kind-${state || 'none'}`;
      showEffect();
    } else if (target.matches('[data-allowed]')) showEffect();
  };
  function press(id) {
    box.querySelectorAll('.preset').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.preset === id)));
  }
  box.querySelectorAll('.preset').forEach(button => {
    button.onclick = () => {
      const { settings, sites = [], adds } = PRESETS[button.dataset.preset];
      const removed = listed.filter(site => !own.includes(site) && !sites.includes(site));
      fromPreset = sites.filter(site => !own.includes(site));
      fill({ ...settings, whitelisted_domains: [...own, ...fromPreset] });
      box.querySelector('[data-sites-note]').textContent = [
        own.length && `You allowed these yourself, so they stay: ${own.join(', ')}.`,
        fromPreset.length && `The preset fills in ${fromPreset.length} ${adds}. You can change them.`,
        removed.length && `${removed.length} ${removed.length === 1 ? 'site' : 'sites'} from the earlier preset are taken out.`,
      ].filter(Boolean).join(' ');
      press(button.dataset.preset);
    };
  });
  box.querySelector('[data-add-hours]').onclick = () => addHours({ days: EVERY_DAY, start: 22 * 60, end: 6 * 60, opens: opensByMode(mode, version) });
  fill({ categories: ALWAYS, ...current });

  return {
    /** Throws with a plain message when the hours do not make sense. */
    read() {
      const schedules = [...hours.children].map(row => {
        const days = [...row.querySelectorAll('fieldset input:checked')].map(input => Number(input.value));
        const [start, end] = ['start', 'end'].map(name => row.querySelector(`[data-${name}]`).value);
        if (!days.length) throw new Error('Pick at least one day for the hours.');
        if (!start || !end || start === end) throw new Error('The hours need two different times.');
        return { days, start: toMinutes(start), end: toMinutes(end), ...(row.chosen && { opens: row.chosen }) };
      });
      const sites = [...new Set(sitesTyped().map(siteOf))];
      return {
        mode,
        whitelist_only: undefined, // What `mode` was before 0.5.0.
        categories: Object.keys(CATEGORIES).filter(id => blocked.includes(id)),
        allowed_categories: Object.keys(CATEGORIES).filter(id => allowed.includes(id)),
        safe_search: box.querySelector('[data-safe-search]').checked,
        ...Object.fromEntries([...box.querySelectorAll('[data-switch]')].map(input => [input.dataset.switch, input.checked || undefined])),
        whitelisted_domains: sites,
        preset_sites: sites.filter(site => fromPreset.includes(site)),
        schedules,
        timezone: current.timezone || PRESET_ZONE,
      };
    },
  };
}
