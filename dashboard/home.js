// The house on the front page. What opens is what the presets in presets.js do; a test compares the two.
const HOUSE = {
  child: { opens: ['Education'], closed: [20, 7], says: 'Only learning sites and the sites on your list open.' },
  teen: { opens: ['Education', 'News', 'Sports', 'Music', 'Shopping', 'Health'], closed: [23, 6], says: 'Only kinds you allow open. A site the filter does not know stays closed.' },
  adult: { opens: ['Education', 'News', 'Sports', 'Music', 'Shopping', 'Health', 'Webmail', 'SocialMedia', 'Videos', 'Gaming'], says: 'Everything opens except the unsafe kinds.' },
  work: { opens: ['Education', 'News', 'Sports', 'Shopping', 'Health', 'Webmail'], says: 'No social media, films or games. LinkedIn, YouTube and video meetings still open.' },
};
const SKY = [[0, 0x1b2a5e], [5, 0x4a5c9a], [6, 0xf0bfa0], [8, 0xa9d6f2], [17, 0xa9d6f2], [19, 0xf0b08e], [20, 0x5a5f9e], [21, 0x2b3f7d], [24, 0x1b2a5e]];
const WALL = [[0, 0xaab6dc], [5, 0xaab6dc], [8, 0xffffff], [18, 0xffffff], [21, 0xaab6dc], [24, 0xaab6dc]];

const clockText = hour => `${hour % 12 || 12} ${hour < 12 ? 'AM' : 'PM'}`;
const isClosed = (preset, hour) => !!preset.closed && (hour >= preset.closed[0] || hour < preset.closed[1]);

/** The color at an hour, between the two nearest ones. */
function colorAt(stops, hour) {
  const next = stops.findIndex(([at]) => at > hour), [from, a] = stops[next - 1], [to, b] = stops[next];
  const part = shift => Math.round((a >> shift & 255) + ((b >> shift & 255) - (a >> shift & 255)) * (hour - from) / (to - from));
  return `rgb(${part(16)}, ${part(8)}, ${part(0)})`;
}

function drawHouse() {
  const preset = HOUSE[document.querySelector('.who input:checked').value], slider = document.getElementById('hour');
  const hour = Number(slider.value), closed = isClosed(preset, hour);
  for (const one of document.querySelectorAll('#windows li')) {
    const opens = !closed && preset.opens.includes(one.dataset.kind);
    one.classList.toggle('shut', !opens);
    one.querySelector('.sr').textContent = opens ? 'opens' : 'stays closed';
  }
  document.getElementById('clock').textContent = clockText(hour);
  slider.setAttribute('aria-valuetext', clockText(hour));
  document.getElementById('result').textContent = closed ? `No internet from ${clockText(preset.closed[0])} to ${clockText(preset.closed[1])}. You can change these hours.` : preset.says;

  const scene = document.getElementById('scene').style, sun = document.getElementById('sun').style, day = hour >= 6 && hour < 20;
  scene.setProperty('--sky-now', colorAt(SKY, hour));
  scene.setProperty('--wall', colorAt(WALL, hour));
  const across = day ? (hour - 6) / 13 : (hour + 4) % 24 / 9;
  sun.left = `${3 + across * 84}%`;
  sun.top = `${14 + (across * 2 - 1) ** 2 * 64}px`;
  sun.backgroundColor = day ? '#ffcf4d' : '#f2f5ff';
}

document.querySelector('.who').addEventListener('change', drawHouse);
document.getElementById('hour').addEventListener('input', drawHouse);
drawHouse();
