//! Static inline CSS and vanilla JavaScript assets for the standalone HTML report.
//!
//! Kept in their own module so `html.rs` stays focused on structured rendering
//! and tests. Both constants are strictly static strings: zero runtime
//! interpolation happens inside `STYLE` or `SCRIPT`, which eliminates script
//! breakout and style injection by construction (ADR-046).

/// Content Security Policy emitted in `<head>`.
///
/// Blocks every network request (scripts, stylesheets, fonts, frames, XHR/fetch)
/// while allowing the document's own inline `<style>` and `<script>`.
pub(crate) const CSP: &str =
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:;";

/// Design system and print stylesheet, embedded inline in `<style>`.
///
/// Screen rendering uses the dark project palette; `@media print` switches to
/// high-contrast ink on white with clean pagination for audit / COMEX PDFs.
pub(crate) const STYLE: &str = r#"
:root {
  --bg: #0a0e1a; --panel: #111827; --raised: #1a2332; --border: #1e293b;
  --text: #e2e8f0; --muted: #94a3b8;
  --cyan: #00d4ff; --green: #10b981; --amber: #f59e0b; --red: #ef4444;
  --purple: #a78bfa; --bar: #2b4a63;
}
* { box-sizing: border-box; }
body {
  margin: 0; padding: 2rem;
  background: var(--bg); color: var(--text);
  font-family: Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  line-height: 1.5;
}
code, .mono {
  font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
}
.report-header {
  display: flex; flex-wrap: wrap; justify-content: space-between;
  align-items: flex-start; gap: 1rem; margin-bottom: 1.5rem;
  padding-bottom: 1rem; border-bottom: 1px solid var(--border);
}
h1 { font-size: 1.6rem; margin: 0 0 0.25rem; }
h2 {
  font-size: 1.05rem; margin: 2rem 0 0.75rem; color: var(--muted);
  text-transform: uppercase; letter-spacing: 0.05em;
}
.provenance { color: var(--muted); margin: 0; font-size: 0.9rem; }
.counts {
  display: flex; flex-wrap: wrap; gap: 0.5rem; padding: 0; margin: 0.5rem 0 0;
  list-style: none;
}
.counts li {
  background: var(--panel); border: 1px solid var(--border);
  border-radius: 6px; padding: 0.5rem 0.75rem;
}
.counts .value { font-size: 1.25rem; font-weight: 600; font-variant-numeric: tabular-nums; }
.counts .label { color: var(--muted); font-size: 0.85rem; }
.headline {
  display: flex; flex-wrap: wrap; gap: 0.75rem; padding: 0; margin: 0;
  list-style: none;
}
.headline li {
  background: var(--panel); border: 1px solid var(--border);
  border-radius: 6px; padding: 0.75rem 1rem; min-width: 10rem;
}
.headline .value {
  display: block; font-size: 1.65rem; font-weight: 600;
  line-height: 1.2; font-variant-numeric: tabular-nums;
}
.headline .label { color: var(--muted); font-size: 0.85rem; }
.headline .note { display: block; color: var(--muted); font-size: 0.8rem; margin-top: 0.15rem; }
.btn {
  background: var(--raised); color: var(--text); border: 1px solid var(--border);
  border-radius: 6px; padding: 0.45rem 0.85rem; font-size: 0.85rem;
  font-weight: 500; cursor: pointer; font-family: inherit;
}
.btn:hover, .btn:focus-visible { border-color: var(--cyan); color: var(--cyan); outline: none; }
.btn-print { border-color: var(--cyan); color: var(--cyan); }
.toolbar {
  display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center;
  background: var(--panel); border: 1px solid var(--border);
  border-radius: 6px; padding: 0.75rem; margin-bottom: 0.75rem;
}
.toolbar input[type="search"], .toolbar select {
  background: var(--raised); color: var(--text); border: 1px solid var(--border);
  border-radius: 5px; padding: 0.4rem 0.6rem; font-size: 0.85rem; font-family: inherit;
}
.toolbar input[type="search"] { flex: 1 1 14rem; min-width: 12rem; }
.toolbar input[type="search"]:focus, .toolbar select:focus {
  border-color: var(--cyan); outline: none;
}
.count-badge {
  margin-left: auto; padding: 0.25rem 0.6rem; border-radius: 999px;
  background: var(--raised); border: 1px solid var(--border);
  font-size: 0.8rem; color: var(--muted); font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.chips {
  display: flex; flex-wrap: wrap; gap: 0.4rem; margin-bottom: 0.75rem;
}
.chip {
  background: var(--panel); color: var(--muted); border: 1px solid var(--border);
  border-radius: 999px; padding: 0.2rem 0.65rem; font-size: 0.78rem;
  cursor: pointer; font-family: inherit;
}
.chip:hover { border-color: var(--cyan); color: var(--text); }
.chip[aria-pressed="true"] {
  background: var(--raised); border-color: var(--cyan); color: var(--cyan);
  font-weight: 600;
}
table { width: 100%; border-collapse: collapse; }
th, td {
  text-align: left; padding: 0.55rem 0.5rem; border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th {
  color: var(--muted); font-weight: 600; font-size: 0.8rem;
  text-transform: uppercase; letter-spacing: 0.04em;
}
th.sortable { cursor: pointer; user-select: none; white-space: nowrap; }
th.sortable:hover, th.sortable:focus-visible { color: var(--cyan); outline: none; }
th.sortable::after { content: " \2195"; opacity: 0.45; font-size: 0.75rem; }
th.sortable[aria-sort="ascending"]::after { content: " \2191"; opacity: 1; color: var(--cyan); }
th.sortable[aria-sort="descending"]::after { content: " \2193"; opacity: 1; color: var(--cyan); }
tbody tr:nth-child(even) { background: var(--panel); }
tr.hidden-row { display: none; }
.location { word-break: break-all; }
.evidence {
  display: block; margin-top: 0.35rem; padding: 0.35rem 0.5rem;
  background: var(--raised); border-radius: 4px; color: var(--muted);
  white-space: pre-wrap; word-break: break-all; font-size: 0.82rem;
}
.badge {
  display: inline-block; padding: 0.1rem 0.45rem; border-radius: 4px;
  font-size: 0.78rem; border: 1px solid currentColor; white-space: nowrap;
  font-weight: 500;
}
.badge-subtle {
  display: inline-block; padding: 0.08rem 0.4rem; border-radius: 4px;
  font-size: 0.75rem; background: var(--raised); color: var(--muted);
  border: 1px solid var(--border); white-space: nowrap;
}
.critical, .high, .non-compliant, .p1, .broken { color: var(--red); }
.medium, .undetermined, .p2, .weakened { color: var(--amber); }
.low, .recommendation-not-met, .transitional, .p3 { color: var(--cyan); }
.informational, .not-applicable, .p4, .not-evaluated { color: var(--muted); }
.compliant, .resistant { color: var(--green); }
.empty { color: var(--muted); font-style: italic; }
.label { color: var(--muted); font-size: 0.85rem; }
.meta-line { display: block; margin-top: 0.25rem; color: var(--muted); font-size: 0.82rem; }
details.finding-details { margin-top: 0.4rem; }
details.finding-details > summary {
  cursor: pointer; color: var(--cyan); font-size: 0.82rem;
  list-style-position: outside;
}
.details-body {
  margin-top: 0.4rem; padding: 0.5rem 0.65rem;
  background: var(--raised); border: 1px solid var(--border);
  border-radius: 5px; font-size: 0.84rem;
}
.details-body dl { margin: 0; display: grid; grid-template-columns: auto 1fr; gap: 0.25rem 0.75rem; }
.details-body dt { color: var(--muted); font-weight: 600; white-space: nowrap; }
.details-body dd { margin: 0; word-break: break-word; }
.collapsible-section details > summary.section-toggle {
  display: flex; align-items: center; gap: 0.6rem; cursor: pointer;
  margin: 2rem 0 0.75rem;
}
.collapsible-section details > summary.section-toggle h2 { margin: 0; }
.lib-toolbar { margin-bottom: 0.6rem; }
.lib-toolbar input[type="search"] {
  background: var(--raised); color: var(--text); border: 1px solid var(--border);
  border-radius: 5px; padding: 0.35rem 0.6rem; font-size: 0.85rem;
  min-width: 16rem; font-family: inherit;
}
/* Horizontal bars. One hue for the whole series: the primitive is named in the
   row, so colour carries no identity here and must not be read as a status. */
.plan {
  display: grid; grid-template-columns: auto 1fr auto; gap: 2px 0.75rem;
  align-items: center;
}
.plan .name { font-size: 0.9rem; white-space: nowrap; }
.plan .track { min-width: 4rem; }
.plan .bar {
  display: block; height: 18px; background: var(--bar);
  border-radius: 0 4px 4px 0;
}
.plan .count { font-variant-numeric: tabular-nums; }
.no-matches {
  display: none; padding: 1rem; text-align: center;
  color: var(--muted); font-style: italic;
  background: var(--panel); border: 1px solid var(--border); border-radius: 6px;
}
footer {
  margin-top: 2rem; padding-top: 1rem; border-top: 1px solid var(--border);
  color: var(--muted); font-size: 0.85rem;
}
@media print {
  @page { margin: 14mm 12mm; }
  /* Ink on white. The screen palette is dark, which most printers render as
     an unreadable page and an empty cartridge. */
  :root {
    --bg: #ffffff; --panel: #f8fafc; --raised: #f1f5f9;
    --border: #cbd5e1; --text: #111827; --muted: #475569;
    --cyan: #0369a1; --green: #047857; --amber: #b45309; --red: #b91c1c;
    --bar: #64748b;
  }
  body { padding: 0; font-size: 9.5pt; background: #ffffff; color: #111827; }
  .no-print, .toolbar, .chips, .btn, .lib-toolbar, .no-matches { display: none !important; }
  .report-header { border-bottom: 1.5pt solid #111827; padding-bottom: 0.5rem; margin-bottom: 1rem; }
  h1 { font-size: 15pt; }
  h2 { margin-top: 1.25rem; font-size: 10pt; break-after: avoid; page-break-after: avoid; }
  thead { display: table-header-group; }
  tr, .headline li, .counts li, .finding-details, footer {
    break-inside: avoid; page-break-inside: avoid;
  }
  th.sortable::after { content: ""; }
  tr.hidden-row { display: table-row; }
  details.finding-details > summary { color: #334155; font-weight: 600; }
  .details-body { border: 1px solid #cbd5e1; background: #f8fafc; }
  .badge, .plan .bar { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
}
"#;

/// Pure vanilla JavaScript for client-side filtering, sorting, details toggle,
/// and print preparation. Contains zero interpolated data and makes zero
/// network requests.
pub(crate) const SCRIPT: &str = r#"
(function () {
  'use strict';

  var printBtn = document.getElementById('pqc-print-btn');
  var closedBeforePrint = [];

  function openAllDetailsForPrint() {
    closedBeforePrint = [];
    var all = document.querySelectorAll('details');
    for (var i = 0; i < all.length; i++) {
      if (!all[i].open) {
        closedBeforePrint.push(all[i]);
        all[i].open = true;
      }
    }
  }

  function restoreDetailsAfterPrint() {
    for (var i = 0; i < closedBeforePrint.length; i++) {
      closedBeforePrint[i].open = false;
    }
    closedBeforePrint = [];
  }

  window.addEventListener('beforeprint', openAllDetailsForPrint);
  window.addEventListener('afterprint', restoreDetailsAfterPrint);

  if (printBtn) {
    printBtn.addEventListener('click', function () {
      openAllDetailsForPrint();
      window.print();
    });
  }

  // Library inventory filter (when present).
  var libSearch = document.getElementById('pqc-lib-search');
  var libTable = document.getElementById('pqc-components-table');
  if (libSearch && libTable && libTable.tBodies.length > 0) {
    libSearch.addEventListener('input', function () {
      var q = libSearch.value.trim().toLowerCase();
      var rows = libTable.tBodies[0].rows;
      for (var i = 0; i < rows.length; i++) {
        var text = (rows[i].getAttribute('data-search') || '').toLowerCase();
        rows[i].classList.toggle('hidden-row', q !== '' && text.indexOf(q) === -1);
      }
    });
  }

  // Findings table controls.
  var table = document.getElementById('pqc-findings-table');
  if (!table || table.tBodies.length === 0) {
    return;
  }

  var tbody = table.tBodies[0];
  var searchEl = document.getElementById('pqc-search');
  var verdictEl = document.getElementById('pqc-filter-verdict');
  var priorityEl = document.getElementById('pqc-filter-priority');
  var severityEl = document.getElementById('pqc-filter-severity');
  var quantumEl = document.getElementById('pqc-filter-quantum');
  var categoryEl = document.getElementById('pqc-filter-category');
  var countEl = document.getElementById('pqc-count');
  var resetEl = document.getElementById('pqc-reset');
  var toggleDetailsEl = document.getElementById('pqc-toggle-details');
  var emptyEl = document.getElementById('pqc-no-matches');
  var chips = document.querySelectorAll('#pqc-chips .chip');

  function syncChips() {
    for (var i = 0; i < chips.length; i++) {
      var chip = chips[i];
      var kind = chip.getAttribute('data-chip-kind');
      var val = chip.getAttribute('data-chip-value');
      var active = false;
      if (kind === 'verdict' && verdictEl) {
        active = verdictEl.value === val;
      } else if (kind === 'priority' && priorityEl) {
        active = priorityEl.value === val;
      }
      chip.setAttribute('aria-pressed', active ? 'true' : 'false');
    }
  }

  function applyFilters() {
    var q = searchEl ? searchEl.value.trim().toLowerCase() : '';
    var verdict = verdictEl ? verdictEl.value : '';
    var priority = priorityEl ? priorityEl.value : '';
    var severity = severityEl ? severityEl.value : '';
    var quantum = quantumEl ? quantumEl.value : '';
    var category = categoryEl ? categoryEl.value : '';

    var rows = tbody.rows;
    var total = rows.length;
    var visible = 0;

    for (var i = 0; i < total; i++) {
      var row = rows[i];
      var ok = true;
      if (verdict && row.getAttribute('data-verdict') !== verdict) ok = false;
      if (ok && priority && row.getAttribute('data-priority') !== priority) ok = false;
      if (ok && severity && row.getAttribute('data-severity') !== severity) ok = false;
      if (ok && quantum && row.getAttribute('data-quantum') !== quantum) ok = false;
      if (ok && category && row.getAttribute('data-category') !== category) ok = false;
      if (ok && q) {
        var hay = row.getAttribute('data-search') || '';
        if (hay.indexOf(q) === -1) ok = false;
      }
      row.classList.toggle('hidden-row', !ok);
      if (ok) visible++;
    }

    if (countEl) {
      countEl.textContent = visible + ' / ' + total + ' findings';
    }
    if (emptyEl) {
      emptyEl.style.display = visible === 0 && total > 0 ? 'block' : 'none';
    }
    syncChips();
  }

  var filterInputs = [searchEl, verdictEl, priorityEl, severityEl, quantumEl, categoryEl];
  for (var i = 0; i < filterInputs.length; i++) {
    if (filterInputs[i]) {
      filterInputs[i].addEventListener('input', applyFilters);
      filterInputs[i].addEventListener('change', applyFilters);
    }
  }

  for (var c = 0; c < chips.length; c++) {
    chips[c].addEventListener('click', function () {
      var kind = this.getAttribute('data-chip-kind');
      var val = this.getAttribute('data-chip-value');
      if (kind === 'verdict' && verdictEl) {
        verdictEl.value = verdictEl.value === val ? '' : val;
      } else if (kind === 'priority' && priorityEl) {
        priorityEl.value = priorityEl.value === val ? '' : val;
      }
      applyFilters();
    });
  }

  if (resetEl) {
    resetEl.addEventListener('click', function () {
      if (searchEl) searchEl.value = '';
      if (verdictEl) verdictEl.value = '';
      if (priorityEl) priorityEl.value = '';
      if (severityEl) severityEl.value = '';
      if (quantumEl) quantumEl.value = '';
      if (categoryEl) categoryEl.value = '';
      applyFilters();
    });
  }

  var detailsExpanded = false;
  if (toggleDetailsEl) {
    toggleDetailsEl.addEventListener('click', function () {
      detailsExpanded = !detailsExpanded;
      var nodes = tbody.querySelectorAll('details.finding-details');
      for (var j = 0; j < nodes.length; j++) {
        nodes[j].open = detailsExpanded;
      }
      toggleDetailsEl.textContent = detailsExpanded ? 'Collapse all' : 'Expand all';
    });
  }

  // Sortable columns.
  var headers = table.querySelectorAll('th.sortable');
  var currentSortKey = '';
  var currentSortDir = 'asc';

  function sortKeyValue(row, key) {
    switch (key) {
      case 'severity':
        return Number(row.getAttribute('data-score') || '0');
      case 'verdict':
        return Number(row.getAttribute('data-verdict-rank') || '99');
      case 'priority':
        return Number(row.getAttribute('data-priority-rank') || '99');
      default:
        return row.getAttribute('data-' + key) || '';
    }
  }

  function sortBy(th) {
    var key = th.getAttribute('data-sort');
    if (!key) return;
    if (currentSortKey === key) {
      currentSortDir = currentSortDir === 'asc' ? 'desc' : 'asc';
    } else {
      currentSortKey = key;
      currentSortDir = key === 'severity' ? 'desc' : 'asc';
    }

    for (var h = 0; h < headers.length; h++) {
      headers[h].setAttribute(
        'aria-sort',
        headers[h] === th ? (currentSortDir === 'asc' ? 'ascending' : 'descending') : 'none'
      );
    }

    var rows = Array.prototype.slice.call(tbody.rows);
    rows.sort(function (a, b) {
      var va = sortKeyValue(a, key);
      var vb = sortKeyValue(b, key);
      var cmp = 0;
      if (typeof va === 'number' && typeof vb === 'number') {
        cmp = va - vb;
      } else {
        cmp = String(va).localeCompare(String(vb));
      }
      return currentSortDir === 'asc' ? cmp : -cmp;
    });

    for (var r = 0; r < rows.length; r++) {
      tbody.appendChild(rows[r]);
    }
  }

  for (var h = 0; h < headers.length; h++) {
    headers[h].addEventListener('click', function () {
      sortBy(this);
    });
    headers[h].addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        sortBy(this);
      }
    });
  }
})();
"#;
