// FileSentinel small progressive enhancements.
// Works without JS; this only adds convenience.
(function () {
  // Confirm destructive actions
  document.addEventListener('submit', function (e) {
    var form = e.target;
    if (form && form.dataset && form.dataset.confirm) {
      if (!window.confirm(form.dataset.confirm)) {
        e.preventDefault();
      }
    }
  });

  // Scan mode toggle on profile page
  var modeInputs = document.querySelectorAll('input[name="mode"]');
  function syncScanMode() {
    var selected = document.querySelector('input[name="mode"]:checked');
    if (!selected) return;
    var isBaseline = selected.value === 'baseline';
    var baselineSelect = document.getElementById('baseline-select-field');
    var baselineName = document.getElementById('baseline-name-field');
    var makeCurrent = document.getElementById('make-current-field');
    if (baselineSelect) baselineSelect.style.display = isBaseline ? 'none' : '';
    if (baselineName) baselineName.style.display = isBaseline ? '' : 'none';
    if (makeCurrent) makeCurrent.style.display = isBaseline ? '' : 'none';
  }
  if (modeInputs.length) {
    modeInputs.forEach(function (input) { input.addEventListener('change', syncScanMode); });
    syncScanMode();
  }

  // Live scan progress polling
  var panel = document.getElementById('scan-status-panel');
  if (panel && panel.dataset.scanRunning === 'true') {
    var statusUrl = panel.dataset.statusUrl;
    var timer = null;

    function setText(id, value) {
      var el = document.getElementById(id);
      if (el) el.textContent = value;
    }

    function poll() {
      fetch(statusUrl, { headers: { 'Accept': 'application/json' }, credentials: 'same-origin' })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (data) {
          if (!data) return;
          var bar = document.getElementById('scan-progress-bar');
          if (bar) bar.style.width = (data.progress_percent || 0) + '%';
          setText('scan-progress-text', (data.processed_files || 0) + ' / ' + (data.total_files || 0) + ' files processed');
          setText('scan-progress-percent', (data.progress_percent || 0) + '%');
          setText('scan-progress-message', data.progress_message || '');
          setText('count-added', data.added_count);
          setText('count-modified', data.modified_count);
          setText('count-missing', data.missing_count);
          setText('count-unchanged', data.unchanged_count);
          setText('count-unreadable', data.unreadable_count);

          var badge = document.getElementById('scan-status-badge');
          if (badge) {
            var labels = {
              pending: 'Pending', running: 'Running', completed: 'Completed',
              completed_with_errors: 'Completed with errors', failed: 'Failed', cancelled: 'Cancelled'
            };
            badge.textContent = labels[data.status] || data.status;
            badge.className = 'badge ' + ({
              pending: 'badge-pending', running: 'badge-running', completed: 'badge-completed',
              completed_with_errors: 'badge-warning', failed: 'badge-failed', cancelled: 'badge-cancelled'
            }[data.status] || 'badge-neutral');
          }

          var err = document.getElementById('scan-error-message');
          if (err) {
            err.textContent = data.error_message || '';
            err.style.display = data.error_message ? '' : 'none';
          }

          if (data.finished) {
            clearInterval(timer);
            // Reload once to show final rows and timestamps.
            window.setTimeout(function () { window.location.reload(); }, 600);
          }
        })
        .catch(function () { /* ignore transient errors; next poll will retry */ });
    }

    timer = setInterval(poll, 1500);
    poll();
  }
})();
