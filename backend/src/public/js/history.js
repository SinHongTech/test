const ALL_SCANS     = window.ALL_SCANS     || [];
const SELECTED_SCAN = window.SELECTED_SCAN || null;

// ── Filtering & pagination ────────────────────────────────────────────────────
let currentFilter = 'all';
let currentPage   = 1;
const PER_PAGE    = 10;

function filterTable() {
  const q = (document.getElementById('search-input')?.value || '').toLowerCase().trim();
  const rows = Array.from(document.querySelectorAll('#table-body tr'));

  let visible = 0;
  rows.forEach(row => {
    const verdict = row.dataset.verdict;
    const fname   = row.dataset.fname;
    const id      = row.dataset.id.toLowerCase();
    const fmatch  = currentFilter === 'all' || verdict === currentFilter;
    const smatch  = !q || fname.includes(q) || id.includes(q);
    const show    = fmatch && smatch;
    row.style.display = show ? '' : 'none';
    if (show) visible++;
  });

  document.getElementById('no-results').style.display = visible === 0 ? 'flex' : 'none';
  document.getElementById('pg-info').textContent =
    visible === ALL_SCANS.length
      ? `Showing all ${ALL_SCANS.length} scan${ALL_SCANS.length !== 1 ? 's' : ''}`
      : `Showing ${visible} of ${ALL_SCANS.length} scan${ALL_SCANS.length !== 1 ? 's' : ''}`;
}

function setFilter(f, el) {
  currentFilter = f;
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  el.classList.add('active');
  filterTable();
}

// ── Row selection → drawer ────────────────────────────────────────────────────
function selectRow(rowEl, scanId) {
  // Update URL without full page reload
  history.pushState({}, '', '/history/' + scanId);

  document.querySelectorAll('#table-body tr').forEach(r => r.classList.remove('selected'));
  rowEl.classList.add('selected');

  const scan = ALL_SCANS.find(s => String(s.id) === String(scanId));
  if (scan) openDrawer(scan);
}

// ── Drawer ────────────────────────────────────────────────────────────────────
function openDrawer(s) {
  const verdict  = s.verdict || 'clean';
  const score    = s.threat_score || 0;
  const fname    = s.filename || s.file_name || 'unknown';
  const fsize    = s.file_size
    ? (s.file_size > 1048576 ? (s.file_size/1048576).toFixed(1)+' MB' : Math.round(s.file_size/1024)+' KB')
    : '—';
  const dateStr  = new Date(s.created_at).toLocaleString('en-US',{month:'short',day:'numeric',year:'numeric',hour:'2-digit',minute:'2-digit'});

  document.getElementById('d-scan-id').textContent  = '#' + s.id;
  document.getElementById('d-fname').textContent    = fname;
  document.getElementById('d-detail-link').href     = '/history/' + s.id;

  // Verdict block colors
  const cfg = {
    danger:     {border:'rgba(245,96,96,0.3)',  color:'var(--danger-text)', label:'High Risk',  badge:'badge-danger', btext:'Threat Detected'},
    suspicious: {border:'rgba(245,200,66,0.3)', color:'var(--warn-text)',   label:'Suspicious', badge:'badge-warn',   btext:'Suspicious'},
    clean:      {border:'rgba(110,224,138,0.3)',color:'var(--safe-text)',   label:'Clean',      badge:'badge-clean',  btext:'Clean'},
  }[verdict] || {border:'var(--border)',color:'var(--muted)',label:'Unknown',badge:'',btext:'Unknown'};

  document.getElementById('d-verdict-block').style.borderColor = cfg.border;
  const scoreEl = document.getElementById('d-score');
  scoreEl.textContent = score;
  scoreEl.style.color = cfg.color;
  const lblEl = document.getElementById('d-verdict-lbl');
  lblEl.textContent = cfg.label;
  lblEl.style.color  = cfg.color;
  document.getElementById('d-badge').innerHTML = `<span class="badge ${cfg.badge}" style="font-size:0.62rem">${cfg.btext}</span>`;

  // Threats — stored as JSON array or comma string in DB
  const threatsEl = document.getElementById('d-threats');
  let threats = [];
  try { threats = Array.isArray(s.threats) ? s.threats : JSON.parse(s.threats || '[]'); } catch(e){}
  threatsEl.innerHTML = threats.length
    ? `<div class="threat-tags">${threats.map(t=>`<span class="threat-tag">${t}</span>`).join('')}</div>`
    : `<span class="no-threats">✓ No threats detected</span>`;

  // Engine results — stored as JSON array [{name, result, type}]
  const enginesEl = document.getElementById('d-engines');
  let engines = [];
  try { engines = Array.isArray(s.engine_results) ? s.engine_results : JSON.parse(s.engine_results || '[]'); } catch(e){}
  const ecls = {clean:'er-clean', threat:'er-threat', warn:'er-warn'};
  enginesEl.innerHTML = engines.length
    ? engines.map(e=>`<div class="engine-row"><span class="engine-name">${e.name||e.n}</span><span class="engine-result ${ecls[e.type||e.t]||'er-clean'}">${e.result||e.r}</span></div>`).join('')
    : `<div class="engine-row" style="color:var(--muted);font-size:0.71rem">No engine data available</div>`;

  // Meta info
  const metaEl = document.getElementById('d-meta');
  const ext = fname.split('.').pop();
  metaEl.innerHTML = [
    ['Scan ID',    '#' + s.id],
    ['File Type',  ext.toUpperCase()],
    ['File Size',  fsize],
    ['Scanned',    dateStr],
    ['MIME',       s.mime_type || '—'],
    ['SHA-256',    s.sha256 || s.hash || '—'],
  ].map(([k,v]) => `
    <div class="meta-row">
      <span class="meta-key">${k}</span>
      <span class="meta-val ${k==='SHA-256'?'mono':''}">${v}</span>
    </div>`).join('');

  // Delete button
  document.getElementById('d-delete-btn').onclick = () => {
    if (confirm('Delete this scan record? This cannot be undone.')) {
      window.location.href = '/history/' + s.id + '/delete';
    }
  };

  document.getElementById('overlay').classList.add('open');
  document.getElementById('drawer').classList.add('open');
  document.body.style.overflow = 'hidden';
}

function closeDrawer() {
  document.getElementById('overlay').classList.remove('open');
  document.getElementById('drawer').classList.remove('open');
  document.body.style.overflow = '';
  // Restore URL to /history when drawer is closed
  history.pushState({}, '', '/history');
  document.querySelectorAll('#table-body tr').forEach(r => r.classList.remove('selected'));
}

// ── Auto-open drawer if navigated to /history/:id ─────────────────────────────
if (SELECTED_SCAN) {
  openDrawer(SELECTED_SCAN);
}

// Back/forward button support
window.addEventListener('popstate', () => {
  const path = location.pathname;
  if (path === '/history') {
    document.getElementById('overlay').classList.remove('open');
    document.getElementById('drawer').classList.remove('open');
    document.body.style.overflow = '';
    document.querySelectorAll('#table-body tr').forEach(r => r.classList.remove('selected'));
  }
});