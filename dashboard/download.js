// Asked from GitHub, so the page cannot show an old version. Without an answer it says "Newest version".
fetch('https://api.github.com/repos/Shalom-Karr/ContentFilter-v2/releases/latest')
  .then(res => res.ok ? res.json() : Promise.reject(res.status))
  .then(release => {
    const date = new Date(release.published_at).toLocaleDateString('en-US', { dateStyle: 'medium' });
    document.getElementById('version').textContent = `Version ${release.tag_name.replace(/^v/, '')}, ${date}`;
  })
  .catch(() => {});
