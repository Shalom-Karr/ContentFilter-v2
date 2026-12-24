(function() {
  var params = new URLSearchParams(location.search);
  var domain = params.get('domain') || location.hostname;
  var category = params.get('category') || 'Restricted';
  document.getElementById('blocked-domain').textContent = domain;
  document.getElementById('blocked-category').textContent = category;
  document.getElementById('blocked-time').textContent = new Date().toLocaleString();
})();
