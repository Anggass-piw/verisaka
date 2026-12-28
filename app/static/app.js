/* ==========================================================================
   VERISAKA — Frontend application
   Vanilla JS SPA: Audit AI, Merkle Inspector, Verifier Publik, Eksperimen
   ========================================================================== */
(function () {
  'use strict';

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  const PAGE_SIZE = 12;
  const BULAN = ['Jan', 'Feb', 'Mar', 'Apr', 'Mei', 'Jun', 'Jul', 'Agu', 'Sep', 'Okt', 'Nov', 'Des'];
  const BULAN_PANJANG = ['Januari', 'Februari', 'Maret', 'April', 'Mei', 'Juni', 'Juli', 'Agustus', 'September', 'Oktober', 'November', 'Desember'];
  const TABS = {
    audit: { title: 'Audit AI', eyebrow: 'Lapisan 1 · Pra-commit' },
    merkle: { title: 'Merkle Inspector', eyebrow: 'Lapisan 2 · Post-commit' },
    verify: { title: 'Verifier Publik', eyebrow: 'Lapisan 3 · Akses publik' },
    experiments: { title: 'Bukti & Eksperimen', eyebrow: 'Validasi · Pengukuran' },
  };
  const RISK_KEYS = { Kritis: 'kritis', Sedang: 'sedang', Rendah: 'rendah' };
  const RULE_LABELS = {
    markup: ['Mark-up nominal', 'Nominal di atas batas wajar kategori'],
    tengah_malam: ['Input tengah malam', 'Di luar jam kerja layanan'],
    duplikasi: ['Duplikasi penerima', 'Penerima, kategori, nominal identik'],
    nominal_bulat: ['Nominal bulat besar', 'Kelipatan Rp 100 juta'],
    __all__: ['Aturan audit', 'Gabungan seluruh aturan'],
  };
  const REVIEW_LABELS = {
    baru: 'Baru', ditinjau: 'Ditinjau', tindak_lanjut: 'Tindak lanjut', false_positive: 'False positive',
  };
  const FIELD_LABELS = {
    id: 'ID record', village: 'Desa', district: 'Kecamatan', category: 'Kategori',
    recipient: 'Penerima', channel: 'Metode', amount: 'Nominal', submitted_at: 'Waktu input',
  };
  const EXP_DEFAULT = () => ({ loaded: false, loading: false, summary: null, latency: null, latencyLoading: false, error: null, latencyError: null });

  const state = {
    overview: null,
    activeTab: 'audit',
    config: { demo_mode: true, admin_token_required: false },
    tx: { page: 1, risk: 'all', search: '', category: '', review: 'all', sort: 'ledger', pageSize: PAGE_SIZE, data: null, loading: false, expanded: null, seq: 0 },
    sim: { critical: 75, medium: 50, data: null, loading: false, error: null, seq: 0 },
    diagnosis: null,
    proof: null,
    proofLoading: false,
    proofError: null,
    tamperMode: 'silent',
    tamperResult: null,
    proofSeq: 0,
    verify: { loading: false, result: null, error: null, version: null },
    calibration: null,
    calibrationLoading: false,
    patterns: null,
    patternsLoading: false,
    versions: null,
    versionsLoading: false,
    monitor: null,
    batch: { loading: false, data: null, error: null },
    exp: EXP_DEFAULT(),
    history: loadHistory(),
    pendingFile: null,
    pendingText: '',
    pendingPreview: null,
    tour: { active: false, index: 0, timer: null },
  };

  /* ------------------------------------------------------------------------
     Formatters & tiny helpers
     ------------------------------------------------------------------------ */
  const ESC_MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  function esc(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, (c) => ESC_MAP[c]);
  }
  function icon(name, cls = '') {
    return `<svg class="icon ${cls}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
  }
  function fmtRp(value) {
    return 'Rp ' + Math.round(Number(value) || 0).toLocaleString('id-ID');
  }
  function fmtRpShort(value) {
    const v = Number(value) || 0;
    const dec = (n, d) => n.toLocaleString('id-ID', { minimumFractionDigits: d, maximumFractionDigits: d });
    if (v >= 1e12) return `Rp ${dec(v / 1e12, 2)} triliun`;
    if (v >= 1e9) return `Rp ${dec(v / 1e9, 2)} miliar`;
    if (v >= 1e6) return `Rp ${dec(v / 1e6, 1)} juta`;
    return fmtRp(v);
  }
  function fmtNum(value) {
    return (Number(value) || 0).toLocaleString('id-ID');
  }
  function fmtDec(value, digits = 2) {
    return (Number(value) || 0).toLocaleString('id-ID', { minimumFractionDigits: digits, maximumFractionDigits: digits });
  }
  function fmtP(p) {
    if (p == null || Number.isNaN(Number(p))) return '—';
    if (p < 0.0001) return '< 0,0001';
    return fmtDec(p, 4);
  }
  function fmtMs(ms) {
    const v = Number(ms) || 0;
    if (v >= 100) return fmtDec(v, 1);
    if (v >= 10) return fmtDec(v, 2);
    if (v >= 1) return fmtDec(v, 3);
    return fmtDec(v, 3);
  }
  function shortHash(hash, front = 10, back = 6) {
    const h = String(hash || '');
    if (h.length <= front + back + 1) return h;
    return `${h.slice(0, front)}…${h.slice(-back)}`;
  }
  function parseLocal(iso) {
    const m = String(iso || '').match(/^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2}))?)?/);
    if (!m) return null;
    return new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4] || 0), Number(m[5] || 0), Number(m[6] || 0));
  }
  function fmtDate(iso) {
    const d = parseLocal(iso);
    if (!d) return '—';
    return `${String(d.getDate()).padStart(2, '0')} ${BULAN[d.getMonth()]} ${d.getFullYear()}`;
  }
  function fmtTime(iso) {
    const d = parseLocal(iso);
    if (!d) return '—';
    return `${String(d.getHours()).padStart(2, '0')}.${String(d.getMinutes()).padStart(2, '0')}`;
  }
  function fmtDateTime(iso) {
    const d = parseLocal(iso);
    if (!d) return '—';
    return `${fmtDate(iso)} · ${fmtTime(iso)}`;
  }
  function fmtUtcToWib(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    const parts = new Intl.DateTimeFormat('id-ID', {
      timeZone: 'Asia/Jakarta', day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false,
    }).formatToParts(d);
    const map = {};
    parts.forEach((p) => { map[p.type] = p.value; });
    return `${map.day} ${map.month} ${map.year}, ${map.hour}.${map.minute} WIB`;
  }
  function fmtNow() {
    const d = new Date();
    return `${d.getDate()} ${BULAN_PANJANG[d.getMonth()]} ${d.getFullYear()}, ${String(d.getHours()).padStart(2, '0')}.${String(d.getMinutes()).padStart(2, '0')}`;
  }
  function debounce(fn, wait = 300) {
    let t;
    return (...args) => { clearTimeout(t); t = setTimeout(() => fn(...args), wait); };
  }
  function pctClass(p) { return p >= 0.75 ? 'bad' : p >= 0.5 ? 'warn' : 'ok'; }

  /* Scroll-triggered chart reveals: charts draw themselves when they enter the viewport. */
  const revealObserver = (typeof IntersectionObserver !== 'undefined')
    ? new IntersectionObserver((entries, observer) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          entry.target.classList.add('in-view');
          observer.unobserve(entry.target);
        });
      }, { threshold: 0.12, rootMargin: '0px 0px -6% 0px' })
    : null;

  function observeCharts(root = document) {
    const targets = $$('.chart-reveal:not(.in-view)', root);
    if (!targets.length) return;
    if (!revealObserver) {
      targets.forEach((el) => el.classList.add('in-view'));
      return;
    }
    targets.forEach((el) => revealObserver.observe(el));
  }

  async function api(path, options = {}) {
    const opts = { ...options, headers: { ...(options.headers || {}) } };
    if (opts.body && typeof opts.body !== 'string') {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    let res;
    try {
      res = await fetch(path, opts);
    } catch (err) {
      throw new Error('Tidak dapat terhubung ke server VERISAKA. Pastikan backend berjalan.');
    }
    let data = null;
    const text = await res.text();
    try { data = text ? JSON.parse(text) : null; } catch (err) { data = null; }
    if (!res.ok) {
      const detail = data && data.detail;
      const msg = Array.isArray(detail) ? detail.map((d) => d.msg || JSON.stringify(d)).join('; ') : (detail || `Permintaan gagal (HTTP ${res.status}).`);
      throw new Error(msg);
    }
    return data;
  }

  function toast(message, type = 'success', timeout = 4600) {
    const stack = $('#toastStack');
    if (!stack) return;
    const ic = type === 'error' ? 'alert' : type === 'info' ? 'info' : 'check';
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.setAttribute('role', type === 'error' ? 'alert' : 'status');
    el.innerHTML = `<span class="toast-icon">${icon(ic)}</span><div class="toast-text">${esc(message)}</div><button class="toast-close" aria-label="Tutup">${icon('x')}</button>`;
    const close = () => { el.classList.add('out'); setTimeout(() => el.remove(), 230); };
    el.querySelector('.toast-close').addEventListener('click', close);
    stack.appendChild(el);
    setTimeout(close, timeout);
  }

  async function copyText(text, okMessage = 'Disalin ke papan klip.') {
    const value = String(text == null ? '' : text);
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(value);
      } else {
        const ta = document.createElement('textarea');
        ta.value = value;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      toast(okMessage, 'success', 2600);
    } catch (err) {
      toast('Gagal menyalin. Salin teks secara manual.', 'error');
    }
  }

  function setBtnLoading(btn, loading, labelHtml = null) {
    if (!btn) return;
    if (loading) {
      if (!btn.dataset.originalHtml) btn.dataset.originalHtml = btn.innerHTML;
      const html = labelHtml || btn.dataset.originalHtml;
      btn.innerHTML = `<span class="btn-label">${html}</span>`;
      btn.classList.add('is-loading');
      btn.disabled = true;
    } else {
      if (btn.dataset.originalHtml) {
        btn.innerHTML = btn.dataset.originalHtml;
        delete btn.dataset.originalHtml;
      }
      btn.classList.remove('is-loading');
      btn.disabled = false;
    }
  }

  /* ------------------------------------------------------------------------
     Sidebar & navigation
     ------------------------------------------------------------------------ */
  function openSidebar() {
    $('#sidebar').classList.add('open');
    $('#sidebarOverlay').classList.add('show');
  }
  function closeSidebar() {
    $('#sidebar').classList.remove('open');
    $('#sidebarOverlay').classList.remove('show');
  }

  function switchTab(tab, opts = {}) {
    if (!TABS[tab]) tab = 'audit';
    state.activeTab = tab;
    $$('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
    $$('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === `tab-${tab}`));
    $('#pageTitle').textContent = TABS[tab].title;
    $('#pageEyebrow').textContent = TABS[tab].eyebrow;
    try { history.replaceState(null, '', `#${tab}`); } catch (err) { /* ignore */ }
    closeSidebar();
    if (!opts.keepScroll) window.scrollTo({ top: 0, behavior: opts.initial ? 'auto' : 'smooth' });

    if (!opts.skipLoad) {
      if (tab === 'audit' && !state.tx.data && !state.tx.loading) loadTransactions();
      if (tab === 'audit' && !state.sim.data && !state.sim.loading && !state.sim.error) loadSimulator();
      if (tab === 'audit' && !state.calibration && !state.calibrationLoading) loadCalibration();
      if (tab === 'audit' && !state.patterns && !state.patternsLoading) loadPatterns();
      if (tab === 'merkle' && !state.proof && !state.proofLoading) loadProof();
      if (tab === 'merkle' && !state.versions && !state.versionsLoading) loadVersions();
      if (tab === 'merkle') loadMonitor();
      if (tab === 'experiments' && !state.exp.loaded && !state.exp.loading) loadExperiments();
    }
    if (tab === 'verify') {
      if (!state.verify.result) renderVerifyHistory();
      if (state.overview && state.overview.integrity && !state.overview.integrity.intact && !$('#verifyRecordId').value) {
        prefillTamperedIntoVerifier();
      }
    }
    const tip = $('#chartTooltip');
    if (tip) tip.hidden = true;
    requestAnimationFrame(() => observeCharts($('#tab-' + tab)));
  }

  /* ------------------------------------------------------------------------
     Overview: sidebar anchor, global alert, metrics, charts, filters
     ------------------------------------------------------------------------ */
  function applyOverview(ov) {
    state.overview = ov;
    const ds = ov.dataset || {};
    const audit = ov.audit || {};
    $('#pillName').textContent = ds.name || 'Dataset';
    $('#pillName').title = [ds.name, ds.source, ds.period].filter(Boolean).join(' · ');
    $('#pillCount').textContent = fmtNum(ds.size || (ov.integrity && ov.integrity.checked_rows) || 0);
    $('#navFlagBadge').textContent = fmtNum(audit.flagged || 0);
    renderSideAnchor(ov);
    renderGlobalAlert(ov);
    renderMetrics(ov);
    renderBenfordPanel(ov);
    renderRiskPanel(ov);
    renderFilterOptions(ov);
  }

  function renderSideAnchor(ov) {
    const el = $('#sideAnchor');
    const integ = ov.integrity || {};
    const anchor = ov.anchor || {};
    const ok = !!integ.intact;
    el.className = 'side-anchor' + (ok ? '' : ' bad');
    const rows = ok
      ? `<div class="anchor-row"><span>Record</span><strong>${fmtNum(integ.checked_rows)}</strong></div>
         <div class="anchor-row"><span>Tree height</span><strong>${fmtNum(ov.ledger && ov.ledger.tree_height)}</strong></div>
         <div class="anchor-row"><span>Anchored</span><strong>${esc(fmtUtcToWib(anchor.anchored_at))}</strong></div>`
      : `<div class="anchor-row"><span>Record</span><strong>${fmtNum(integ.checked_rows)}</strong></div>
         <div class="anchor-row"><span>Temuan</span><strong>${fmtNum(integ.mismatch_count || 0)} record</strong></div>
         <div class="anchor-row"><span>Status</span><strong>Perlu pemulihan</strong></div>`;
    el.innerHTML = `
      <div class="anchor-top"><span class="dot"></span>${ok ? 'Ledger Utuh' : 'Tampering Terdeteksi'}<small>${ok ? 'Anchored' : 'Alert'}</small></div>
      <div class="anchor-label-row">
        <div class="anchor-label">${ok ? 'Merkle Root' : 'Anchor Root'}</div>
        <button type="button" class="copy-mini anchor-copy" data-copy-root aria-label="Salin Merkle Root">${icon('copy')} Salin</button>
      </div>
      <div class="anchor-hash">${esc(anchor.root || '—')}</div>
      <div class="anchor-rows">${rows}</div>
      <button type="button" class="anchor-link" data-goto="merkle">${ok ? 'Buka Merkle Inspector' : 'Lihat temuan di Inspector'} ${icon('arrow-right')}</button>`;
  }

  function renderGlobalAlert(ov) {
    const el = $('#globalAlert');
    const integ = ov.integrity || {};
    if (integ.intact) {
      el.hidden = true;
      el.innerHTML = '';
      return;
    }
    const mismatches = integ.mismatches || [];
    const ids = (integ.tampered_ids || []).slice(0, 3).join(', ');
    let text;
    if (mismatches.length) {
      text = `Record ${ids}${mismatches.length > 3 ? ` +${mismatches.length - 3} lainnya` : ''} berbeda dari versi yang di-anchor. Merkle Root hasil hitung ulang tidak cocok dengan anchor.`;
    } else {
      text = integ.note || 'Merkle Root tidak cocok dengan anchor. Data hash atau leaf kemungkinan diubah tanpa memperbarui anchor.';
    }
    el.hidden = false;
    el.innerHTML = `
      <span class="alert-icon">${icon('alert')}</span>
      <div class="alert-text"><strong>Tampering terdeteksi pada ledger</strong><span>${esc(text)}</span></div>
      <div class="alert-actions">
        <button type="button" class="btn btn-sm btn-danger" data-action="goto-tamper">${icon('eye')} Buka Inspector</button>
        <button type="button" class="btn btn-sm btn-ghost" data-action="goto-verify">${icon('verify')} Verifikasi Publik</button>
        <button type="button" class="btn btn-sm btn-ghost" data-action="restore" ${integ._restoring ? 'disabled' : ''} ${state.config.demo_mode === false ? 'disabled title="Mode demo nonaktif"' : ''}>${icon('reset')} Pulihkan Data</button>
      </div>`;
  }

  function renderMetrics(ov) {
    const grid = $('#metricGrid');
    const audit = ov.audit || {};
    const benford = ov.benford || {};
    const cats = (ov.categories || []).length;
    const counts = audit.risk_counts || {};
    const total = audit.total || 0;
    const kritis = counts.Kritis || 0;
    const sedang = counts.Sedang || 0;
    const pKritis = total ? (kritis / total) * 100 : 0;
    const pSedang = total ? (sedang / total) * 100 : 0;
    const konform = !!benford.conforms;
    grid.innerHTML = `
      <article class="metric-card">
        <div class="metric-top"><span class="metric-label">Total Penyaluran</span><span class="metric-icon green">${icon('database')}</span></div>
        <div class="metric-value">${esc(fmtRpShort(audit.total_amount || 0))}</div>
        <div class="metric-sub"><strong>${fmtNum(total)}</strong> transaksi · ${fmtNum(cats)} kategori</div>
      </article>
      <article class="metric-card">
        <div class="metric-top"><span class="metric-label">Risiko Kritis</span><span class="metric-icon red">${icon('alert')}</span></div>
        <div class="metric-value">${fmtNum(kritis)}<span class="unit">record</span></div>
        <div class="metric-sub"><strong>${fmtDec(pKritis, 1)}%</strong> dari total · skor ≥ 75</div>
        <div class="metric-foot"><div class="mini-bar"><span style="width:${Math.min(100, pKritis).toFixed(2)}%;background:linear-gradient(90deg,#D4665C,#B43F38)"></span></div></div>
      </article>
      <article class="metric-card">
        <div class="metric-top"><span class="metric-label">Perlu Ditinjau</span><span class="metric-icon amber">${icon('eye')}</span></div>
        <div class="metric-value">${fmtNum(sedang)}<span class="unit">record</span></div>
        <div class="metric-sub"><strong>${fmtDec(pSedang, 1)}%</strong> dari total · skor 50–74</div>
        <div class="metric-foot"><div class="mini-bar"><span style="width:${Math.min(100, pSedang).toFixed(2)}%;background:linear-gradient(90deg,#E3B45F,#C08A2E)"></span></div></div>
      </article>
      <article class="metric-card">
        <div class="metric-top"><span class="metric-label">Uji Benford</span><span class="metric-icon gold">${icon('activity')}</span></div>
        <div class="metric-value">p = ${benford.p_value == null ? '—' : fmtP(benford.p_value)}</div>
        <div class="metric-sub">
          <span class="pill ${konform ? 'ok' : 'bad'}">${icon(konform ? 'check' : 'alert')}${konform ? 'Konform' : 'Menyimpang'}</span>
          <span>χ² = ${benford.chi_square == null ? '—' : fmtDec(benford.chi_square, 2)}</span>
        </div>
      </article>`;
  }

  function benfordBarsHTML(digits, top, series = 'single') {
    const grid = Array.from({ length: 5 }, () => '<i></i>').join('');
    const labels = [top, top * 0.75, top * 0.5, top * 0.25, 0];
    const bars = digits.map((d, i) => {
      const h = (v) => `${Math.max(0, Math.min(100, (Number(v) / top) * 100)).toFixed(2)}%`;
      if (series === 'single') {
        const rows = [`Observasi|${fmtDec(d.observed_pct, 1)}%`, `Ekspektasi Benford|${fmtDec(d.expected_pct, 1)}%`].join('||');
        return `<div class="bf-group" style="--d:${i}" data-tip-title="Digit ${d.digit}" data-tip-rows="${esc(rows)}" role="img" aria-label="Digit ${d.digit}: aktual ${fmtDec(d.observed_pct, 1)} persen, Benford ${fmtDec(d.expected_pct, 1)} persen">
          <div class="bf-pair"><span class="bf-bar observed" style="height:${h(d.observed_pct)}"></span><span class="bf-bar expected" style="height:${h(d.expected_pct)}"></span></div>
          <span class="bf-digit">${d.digit}</span></div>`;
      }
      const rows = [`Normal|${fmtDec(d.normal_pct || 0, 1)}%`, `Manipulasi|${fmtDec(d.manip_pct || 0, 1)}%`, `Ekspektasi Benford|${fmtDec(d.expected_pct, 1)}%`].join('||');
      return `<div class="bf-group" style="--d:${i}" data-tip-title="Digit ${d.digit}" data-tip-rows="${esc(rows)}" role="img" aria-label="Digit ${d.digit}: normal ${fmtDec(d.normal_pct || 0, 1)} persen, manipulasi ${fmtDec(d.manip_pct || 0, 1)} persen, Benford ${fmtDec(d.expected_pct, 1)} persen">
        <div class="bf-pair three"><span class="bf-bar normal" style="height:${h(d.normal_pct || 0)}"></span><span class="bf-bar manip" style="height:${h(d.manip_pct || 0)}"></span><span class="bf-bar expected" style="height:${h(d.expected_pct)}"></span></div>
        <span class="bf-digit">${d.digit}</span></div>`;
    }).join('');
    return `<div class="bf-yaxis">${labels.map((v) => `<span>${fmtDec(v, 0)}%</span>`).join('')}</div>
      <div class="bf-plot"><div class="bf-grid">${grid}</div><div class="bf-groups">${bars}</div></div>`;
  }

  function renderBenfordPanel(ov) {
    const el = $('#benfordPanel');
    const b = ov.benford;
    if (!b || !b.digits) {
      el.innerHTML = '<div class="panel-loading">Data Benford belum tersedia.</div>';
      return;
    }
    const maxPct = Math.max(...b.digits.map((d) => Math.max(d.observed_pct, d.expected_pct)), 1);
    const top = maxPct <= 32 ? 32 : Math.ceil(maxPct / 10) * 10;
    el.innerHTML = `
      <div class="panel-title-row">
        <div><h3>Distribusi Digit Pertama</h3><p>Hukum Benford: digit 1 muncul ±30,1%, makin besar digit makin jarang. Penyimpangan ekstrem bisa menandakan data yang direkayasa.</p></div>
        <div class="panel-tags"><span class="pill ${b.conforms ? 'ok' : 'bad'}">${icon(b.conforms ? 'check' : 'alert')}${b.conforms ? 'Konform' : 'Menyimpang'}</span><span class="pill neutral">χ² = ${fmtDec(b.chi_square, 2)}</span></div>
      </div>
      <div class="bf-chart chart-reveal">${benfordBarsHTML(b.digits, top, 'single')}</div>
      <div class="bf-legend"><span><i class="bf-swatch observed"></i>Observasi (${fmtNum(b.n)} nominal)</span><span><i class="bf-swatch expected"></i>Ekspektasi Benford</span></div>
      <div class="bf-foot"><strong>p-value = ${fmtP(b.p_value)}</strong> (α = 0,05) · χ² = ${fmtDec(b.chi_square, 2)} dengan df = ${b.dof || 8}. ${b.conforms ? 'Digit awal data masih konsisten dengan pola alami.' : 'Distribusi digit awal menyimpang dari pola alami — perbesar sampel atau periksa pola mark-up.'}</div>`;
    observeCharts(el);
  }

  function renderRiskPanel(ov) {
    const el = $('#riskPanel');
    const breakdown = ov.risk_breakdown || [];
    const total = breakdown.reduce((s, r) => s + r.count, 0);
    const flagged = breakdown.filter((r) => r.level !== 'Rendah').reduce((s, r) => s + r.count, 0);
    const flaggedPct = total ? (flagged / total) * 100 : 0;
    const colors = { Kritis: '#D9574D', Sedang: '#E0A33C', Rendah: '#159B78' };
    const subs = { Kritis: 'Skor ≥ 75', Sedang: 'Skor 50–74', Rendah: 'Skor < 50' };
    const r = 58;
    const circ = 2 * Math.PI * r;
    let acc = 0;
    const segs = breakdown.map((item) => {
      if (!item.count) return '';
      const len = (item.count / total) * circ;
      const seg = `<circle class="donut-seg" cx="86" cy="86" r="${r}" stroke="${colors[item.level]}" stroke-dasharray="${len.toFixed(2)} ${(circ - len).toFixed(2)}" stroke-dashoffset="${(-acc).toFixed(2)}"><title>${esc(item.level)}: ${fmtNum(item.count)} record (${fmtDec(item.percentage, 1)}%)</title></circle>`;
      acc += len;
      return seg;
    }).join('');
    const legend = breakdown.map((item, i) => `
      <div class="risk-legend-row" style="--d:${i}">
        <span class="rdot" style="background:${colors[item.level]}"></span>
        <span class="rname">${esc(item.level)}<small>${subs[item.level]} · ${fmtRpShort(item.amount)}</small></span>
        <span class="rval">${fmtNum(item.count)}<small>${fmtDec(item.percentage, 1)}%</small></span>
      </div>`).join('');
    const cats = ov.categories || [];
    const maxAmt = Math.max(...cats.map((c) => c.amount), 1);
    const catRows = cats.map((c, i) => {
      const tipRows = [`Nilai|${fmtRpShort(c.amount)}`, `Record|${fmtNum(c.count)}`, `Ditandai AI|${fmtNum(c.flagged || 0)}`].join('||');
      return `
      <div class="cat-row" style="--d:${i}" data-tip-title="${esc(c.category)}" data-tip-rows="${esc(tipRows)}">
        <span class="cat-name">${esc(c.category)}</span>
        <span class="cat-val">${esc(fmtRpShort(c.amount))}${c.flagged ? `<b>${fmtNum(c.flagged)} tanda</b>` : ''}</span>
        <div class="cat-track"><span style="width:${Math.max(2, (c.amount / maxAmt) * 100).toFixed(1)}%"></span></div>
      </div>`;
    }).join('');
    el.innerHTML = `
      <div class="panel-title-row">
        <div><h3>Komposisi Risiko</h3><p>Gabungan sinyal Benford, Isolation Forest, dan aturan audit untuk setiap record.</p></div>
        <div class="panel-tags"><span class="pill ${flagged ? 'gold' : 'ok'}">${fmtNum(flagged)} ditandai</span></div>
      </div>
      <div class="risk-body chart-reveal">
        <div class="donut-wrap">
          <svg viewBox="0 0 172 172" role="img" aria-label="Komposisi risiko: ${fmtDec(flaggedPct, 1)} persen ditandai">
            <circle class="donut-bg" cx="86" cy="86" r="${r}"/>${segs}
          </svg>
          <div class="donut-center"><strong>${fmtDec(flaggedPct, 1)}%</strong><span>ditandai AI</span></div>
        </div>
        <div class="risk-legend">${legend}</div>
      </div>
      <div class="cat-block chart-reveal">
        <div class="cat-title"><strong>Distribusi per kategori</strong><span>nilai · jumlah record ditandai</span></div>
        <div class="cat-list">${catRows}</div>
      </div>`;
    observeCharts(el);
  }

  function renderFilterOptions(ov) {
    const audit = ov.audit || {};
    const counts = audit.risk_counts || {};
    const cats = (ov.categories || []).map((c) => c.category);
    if (state.tx.category && !cats.includes(state.tx.category)) state.tx.category = '';
    const sel = $('#categoryFilter');
    sel.innerHTML = `<option value="">Semua kategori</option>` + (ov.categories || []).map((c) => `<option value="${esc(c.category)}">${esc(c.category)} (${fmtNum(c.count)})</option>`).join('');
    sel.value = state.tx.category;
    renderRiskFilter();
  }

  function renderRiskFilter() {
    const ov = state.overview;
    if (!ov) return;
    const counts = (ov.audit && ov.audit.risk_counts) || {};
    const total = ov.audit ? ov.audit.total : 0;
    const options = [
      ['all', 'Semua', total],
      ['Kritis', 'Kritis', counts.Kritis || 0],
      ['Sedang', 'Sedang', counts.Sedang || 0],
      ['Rendah', 'Rendah', counts.Rendah || 0],
    ];
    $('#riskFilter').innerHTML = options.map(([key, label, count]) =>
      `<button type="button" class="seg-btn ${state.tx.risk === key ? 'active' : ''}" data-risk="${key}" aria-pressed="${state.tx.risk === key}">${label}<span class="seg-count">${fmtNum(count)}</span></button>`
    ).join('');
  }

  /* ------------------------------------------------------------------------
     Audit table
     ------------------------------------------------------------------------ */
  function riskBadge(item) {
    const key = RISK_KEYS[item.risk_level] || 'rendah';
    return `<span class="risk-badge ${key}"><span class="rdot"></span>${esc(item.risk_level)}<span class="rscore">${fmtDec(item.risk_score, 1)}</span></span>`;
  }

  function pageList(current, pages) {
    if (pages <= 7) return Array.from({ length: pages }, (_, i) => i + 1);
    const out = [1];
    const start = Math.max(2, current - 1);
    const end = Math.min(pages - 1, current + 1);
    if (start > 2) out.push('gap');
    for (let i = start; i <= end; i++) out.push(i);
    if (end < pages - 1) out.push('gap');
    out.push(pages);
    return out;
  }

  async function loadTransactions() {
    if (!state.overview) return;
    const seq = ++state.tx.seq;
    state.tx.loading = true;
    const params = new URLSearchParams({
      page: String(state.tx.page), page_size: String(state.tx.pageSize), risk: state.tx.risk, search: state.tx.search,
      category: state.tx.category, review: state.tx.review, sort: state.tx.sort,
    });
    $('#txBody').classList.add('is-fetching');
    try {
      const data = await api(`/api/transactions?${params.toString()}`);
      if (seq !== state.tx.seq) return;
      state.tx.data = data;
      state.tx.page = data.page;
      state.tx.loading = false;
      if (state.tx.expanded && !data.items.some((it) => it.id === state.tx.expanded)) state.tx.expanded = null;
      renderTransactions();
    } catch (err) {
      if (seq !== state.tx.seq) return;
      state.tx.loading = false;
      $('#txBody').classList.remove('is-fetching');
      $('#txBody').innerHTML = `<tr><td colspan="7"><div class="empty-state"><strong>Gagal memuat transaksi</strong>${esc(err.message)}</div></td></tr>`;
      $('#txFooter').innerHTML = '';
    }
  }

  function detailRowHTML(item) {
    const comp = item.components || {};
    const rulesHit = comp.rules || [];
    const reasonItems = (item.reasons || []).map((r) => `<div class="reason-item ${item.risk_level === 'Rendah' ? 'neutral' : ''}">${icon(item.risk_level === 'Rendah' ? 'check' : 'alert')}<span>${esc(r)}</span></div>`).join('');
    const scoreRow = (cls, label, value) => `<div class="score-row"><span class="score-label">${label}</span><div class="score-track"><span class="score-fill ${cls}" style="width:${Math.max(2, Math.round(value * 100))}%"></span></div><span class="score-val">${Math.round(value * 100)}</span></div>`;
    const chips = Object.keys(RULE_LABELS).filter((k) => k !== '__all__').map((key) => {
      const [label, desc] = RULE_LABELS[key];
      const hit = rulesHit.includes(key);
      return `<span class="rule-chip ${hit ? 'hit' : ''}" title="${esc(desc)}">${hit ? '● ' : '○ '}${esc(label)}</span>`;
    }).join('');
    const reviewStatus = item.review_status || 'baru';
    const reviewOptions = Object.entries(REVIEW_LABELS).map(([key, label]) =>
      `<option value="${key}" ${reviewStatus === key ? 'selected' : ''}>${label}</option>`
    ).join('');
    return `
      <tr class="tx-detail-row"><td colspan="7">
        <div class="tx-detail">
          <div class="tx-detail-grid">
            <div>
              <div class="detail-title">Mengapa ditandai AI</div>
              <div class="reason-list">${reasonItems}</div>
            </div>
            <div>
              <div class="detail-title">Komponen skor risiko</div>
              <div class="score-bars">
                ${scoreRow('if', 'Isolation Forest', Number(comp.if_score) || 0)}
                ${scoreRow('bf', `Benford · digit ${comp.benford_digit || '—'}`, Number(comp.benford_score) || 0)}
                ${scoreRow('if', 'Skor hibrida', Math.min(1, item.risk_score / 100))}
              </div>
              <div class="rule-chips">${chips}</div>
            </div>
            <div>
              <div class="detail-title">Tindakan</div>
              <div class="detail-actions">
                <button type="button" class="btn btn-primary btn-sm" data-action="open-proof" data-id="${esc(item.id)}">${icon('tree')} Bukti Merkle</button>
                <button type="button" class="btn btn-ghost btn-sm" data-action="verify-record" data-id="${esc(item.id)}">${icon('verify')} Verifikasi Publik</button>
                <button type="button" class="btn btn-ghost btn-sm" data-action="copy-id" data-id="${esc(item.id)}">${icon('copy')} Salin ID</button>
              </div>
            </div>
          </div>
          <div class="review-box">
            <div class="detail-title">Tindak lanjut temuan</div>
            <div class="review-form">
              <select data-review-status="${esc(item.id)}" aria-label="Status tindak lanjut ${esc(item.id)}">${reviewOptions}</select>
              <textarea data-review-note="${esc(item.id)}" rows="2" placeholder="Catatan auditor (opsional)…" aria-label="Catatan tindak lanjut ${esc(item.id)}">${esc(item.review_note || '')}</textarea>
              <button type="button" class="btn btn-ghost btn-sm" data-action="save-review" data-id="${esc(item.id)}">${icon('check')} Simpan tindak lanjut</button>
            </div>
          </div>
        </div>
      </td></tr>`;
  }

  function reviewChip(item) {
    const key = item.review_status || 'baru';
    if (key === 'baru' && !item.review_note) return '';
    const label = REVIEW_LABELS[key] || key;
    return `<span class="review-chip ${esc(key)}">${esc(label)}</span>`;
  }

  function renderTransactions() {
    const data = state.tx.data;
    const tbody = $('#txBody');
    tbody.classList.remove('is-fetching');
    if (!data) return;
    const activeFilter = state.tx.risk !== 'all' || state.tx.category || state.tx.search || state.tx.review !== 'all';
    const clearBtn = $('#clearFiltersBtn');
    if (clearBtn) clearBtn.hidden = !activeFilter;
    $('#tableSubtitle').textContent = activeFilter
      ? `${fmtNum(data.total)} transaksi cocok dengan filter aktif · klik baris untuk melihat alasan lengkap`
      : `Seluruh transaksi beserta skor dan alasan dari AI Watchdog · klik baris untuk detail`;
    if (!data.items.length) {
      tbody.innerHTML = `<tr><td colspan="7"><div class="empty-state"><strong>Tidak ada transaksi yang cocok</strong>Coba ubah filter risiko, kategori, tindak lanjut, atau kata kunci pencarian.</div></td></tr>`;
      $('#txFooter').innerHTML = '';
      return;
    }
    tbody.innerHTML = data.items.map((item) => {
      const expanded = state.tx.expanded === item.id;
      return `
        <tr class="tx-row ${expanded ? 'expanded' : ''}" data-id="${esc(item.id)}" tabindex="0" aria-expanded="${expanded}">
          <td>
            <div class="tx-recipient" title="${esc(item.recipient)}">${esc(item.recipient)}</div>
            <div class="tx-id-line"><span class="mono">${esc(item.id)}</span><span class="tx-village">· ${esc(item.village)}</span>${reviewChip(item)}</div>
          </td>
          <td><span class="chip">${esc(item.category)}</span></td>
          <td class="amount">${fmtRp(item.amount)}</td>
          <td><div class="date-main">${fmtDate(item.submitted_at)}</div><div class="date-sub">${fmtTime(item.submitted_at)} WIB</div></td>
          <td>${riskBadge(item)}</td>
          <td><div class="reason-snippet ${item.risk_level !== 'Rendah' ? 'strong' : ''}" title="${esc(item.reasons.join(' '))}">${esc((item.reasons && item.reasons[0]) || '—')}</div></td>
          <td class="col-action"><button type="button" class="row-toggle" data-action="toggle-row" aria-label="Lihat detail ${esc(item.id)}">${icon('chevron-down')}</button></td>
        </tr>
        ${expanded ? detailRowHTML(item) : ''}`;
    }).join('');

    const from = (data.page - 1) * data.page_size + 1;
    const to = Math.min(data.page * data.page_size, data.total);
    const pagesHTML = pageList(data.page, data.pages).map((p) => p === 'gap'
      ? '<span class="pager-gap">…</span>'
      : `<button type="button" class="pager-btn ${p === data.page ? 'active' : ''}" data-page="${p}" ${p === data.page ? 'aria-current="page"' : ''}>${p}</button>`).join('');
    $('#txFooter').innerHTML = `
      <div class="pager-info">Menampilkan <strong>${fmtNum(from)}–${fmtNum(to)}</strong> dari <strong>${fmtNum(data.total)}</strong> transaksi</div>
      <div class="pager">
        <button type="button" class="pager-btn" data-page="${data.page - 1}" ${data.page <= 1 ? 'disabled' : ''} aria-label="Halaman sebelumnya">${icon('chevron-left')}</button>
        ${pagesHTML}
        <button type="button" class="pager-btn" data-page="${data.page + 1}" ${data.page >= data.pages ? 'disabled' : ''} aria-label="Halaman berikutnya">${icon('chevron-right')}</button>
      </div>`;
  }

  function toggleTxRow(id) {
    state.tx.expanded = state.tx.expanded === id ? null : id;
    renderTransactions();
  }

  function clearTxFilters() {
    state.tx.risk = 'all';
    state.tx.category = '';
    state.tx.search = '';
    state.tx.review = 'all';
    state.tx.page = 1;
    state.tx.expanded = null;
    const search = $('#txSearch');
    if (search) search.value = '';
    const cat = $('#categoryFilter');
    if (cat) cat.value = '';
    const rev = $('#reviewFilter');
    if (rev) rev.value = 'all';
    renderRiskFilter();
    loadTransactions();
  }

  function exportAuditCsv() {
    const params = new URLSearchParams({
      risk: state.tx.risk, search: state.tx.search, category: state.tx.category, review: state.tx.review, sort: state.tx.sort,
    });
    const link = document.createElement('a');
    link.href = `/api/transactions/export.csv?${params.toString()}`;
    link.download = 'verisaka_audit.csv';
    link.rel = 'noopener';
    link.style.display = 'none';
    document.body.appendChild(link);
    link.click();
    setTimeout(() => link.remove(), 1000);
    toast('Menyiapkan unduhan CSV audit…', 'info', 2600);
  }

  async function openProofById(id) {
    closeSidebar();
    state.tamperResult = null;
    state.proof = null;
    state.proofError = null;
    switchTab('merkle', { skipLoad: true, keepScroll: true });
    await loadProof(id);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  /* ------------------------------------------------------------------------
     Merkle Inspector
     ------------------------------------------------------------------------ */
  function renderMerkleLoading() {
    $('#merkleView').innerHTML = `<div class="panel panel-loading tall"><span class="spinner"></span> Memuat pohon Merkle &amp; bukti inklusi…</div>`;
  }

  async function loadProof(recordId) {
    const seq = ++state.proofSeq;
    state.proofLoading = true;
    state.proofError = null;
    if (!state.proof) renderMerkleLoading();
    if (!state.versions && !state.versionsLoading) loadVersions();
    loadMonitor();
    let url;
    if (recordId) {
      url = `/api/ledger/proof?record_id=${encodeURIComponent(recordId)}`;
    } else if (state.proof && state.proof.record) {
      url = `/api/ledger/proof?record_id=${encodeURIComponent(state.proof.record.id)}`;
    } else {
      const n = (state.overview && state.overview.integrity && state.overview.integrity.checked_rows) || 1;
      url = `/api/ledger/proof?index=${Math.max(0, Math.floor((n - 1) / 2))}`;
    }
    try {
      const p = await api(url);
      if (seq !== state.proofSeq) return;
      state.proof = p;
      state.diagnosis = null;
      if (p.integrity && !p.integrity.intact) {
        try { state.diagnosis = await api('/api/ledger/diagnose'); } catch (err) { state.diagnosis = null; }
      }
      if (seq !== state.proofSeq) return;
      state.proofLoading = false;
      renderMerkle();
    } catch (err) {
      if (seq !== state.proofSeq) return;
      state.proofLoading = false;
      state.proofError = err.message;
      if (!state.proof) renderMerkle();
      else toast(err.message, 'error', 5500);
    }
  }

  function renderMerkle() {
    const view = $('#merkleView');
    const p = state.proof;
    if (!p) {
      if (state.proofLoading) { renderMerkleLoading(); return; }
      view.innerHTML = `<div class="panel"><div class="empty-state"><strong>Bukti Merkle belum bisa dimuat</strong>${esc(state.proofError || 'Terjadi kesalahan.')}<div style="margin-top:14px"><button type="button" class="btn btn-primary" data-action="retry-proof">${icon('reset')} Coba lagi</button></div></div></div>`;
      return;
    }
    const integ = p.integrity || {};
    const okLedger = !!integ.intact;
    const valid = !!p.proof_valid;
    const leafOk = !!p.leaf_matches_committed;
    const nb = p.neighbors || {};
    const rec = p.record || {};
    const firstReason = (rec.reasons && rec.reasons[0]) || '—';
    const computedRoot = p.trace && p.trace.length ? p.trace[p.trace.length - 1].parent : p.current_leaf;
    const demoOn = state.config.demo_mode !== false;

    const mismatchHtml = !okLedger ? `
      <div class="mismatch-box">
        <strong>${icon('alert')} Temuan integritas</strong>
        ${(integ.mismatches && integ.mismatches.length)
          ? `<ul>${integ.mismatches.map((m) => `<li><span class="mono">${esc(m.id)}</span><span>${esc(m.reason)}</span></li>`).join('')}</ul>`
          : `<div>${esc(integ.note || 'Merkle Root tidak cocok dengan anchor.')}</div>`}
      </div>` : '';
    const diag = state.diagnosis;
    const diagChanges = diag && diag.available && diag.dataset_matches !== false ? (diag.changes || []) : [];
    const diagMissing = diag && diag.available && diag.dataset_matches !== false ? (diag.missing || []) : [];
    const diagExtra = diag && diag.available && diag.dataset_matches !== false ? (diag.extra || []) : [];
    let diagnosisHtml = '';
    if (!okLedger && diagChanges.length) {
      const changeValue = (field, value) => {
        if (field === 'amount') return fmtRp(value);
        if (field === 'submitted_at') return fmtDateTime(value);
        return value == null ? '—' : String(value);
      };
      const rows = diagChanges.map((ch) => `
        <div class="diag-row">
          <div class="diag-id"><span class="mono">${esc(ch.id)}</span><small>baris #${fmtNum(ch.index + 1)}</small></div>
          <div class="diag-changes">${ch.changes.map((c) => `<span class="diag-change"><b>${esc(c.label)}</b><s>${esc(changeValue(c.field, c.before))}</s>${icon('arrow-right')}<strong>${esc(changeValue(c.field, c.after))}</strong></span>`).join('')}</div>
        </div>`).join('');
      diagnosisHtml = `
        <div class="diag-box">
          <strong>${icon('target')} Diagnosis kerusakan vs salinan bersih</strong>
          <p>Perubahan field ditemukan pada ${fmtNum(diagChanges.length)} record${diagMissing.length || diagExtra.length ? ` · ${fmtNum(diagMissing.length)} hilang · ${fmtNum(diagExtra.length)} tambahan` : ''}.</p>
          <div class="diag-list">${rows}</div>
          ${diagMissing.length ? `<div class="diag-extra">Record hilang: ${diagMissing.map((id) => `<span class="mono">${esc(id)}</span>`).join(', ')}</div>` : ''}
          ${diagExtra.length ? `<div class="diag-extra">Record tambahan: ${diagExtra.map((id) => `<span class="mono">${esc(id)}</span>`).join(', ')}</div>` : ''}
        </div>`;
    }

    const statusCard = `
      <article class="status-card ${okLedger ? 'valid' : 'invalid'}">
        <div class="status-head">
          <span class="status-icon">${icon(okLedger ? 'shield' : 'alert')}</span>
          <div class="status-copy">
            <small>Integritas ledger</small>
            <h3>${okLedger ? 'Ledger Utuh' : 'Tampering Terdeteksi'}</h3>
            <p>${okLedger ? 'Merkle Root hasil hitung ulang cocok dengan anchor publik.' : 'Merkle Root hasil hitung ulang tidak cocok dengan anchor publik.'}</p>
          </div>
        </div>
        <div class="root-block">
          <div class="root-block-head"><span>Anchor Root · SHA-256</span><button type="button" class="copy-mini" data-action="copy-root">${icon('copy')} Salin</button></div>
          <div class="root-hash">${esc(p.anchor_root)}</div>
        </div>
        <div class="integrity-grid">
          <div class="integrity-cell"><span>Record</span><strong>${fmtNum(p.row_count)}</strong></div>
          <div class="integrity-cell"><span>Tree height</span><strong>${fmtNum(p.tree_height)} level</strong></div>
          <div class="integrity-cell"><span>Proof steps</span><strong>${fmtNum(p.proof_length)} langkah</strong></div>
          <div class="integrity-cell"><span>Ukuran root</span><strong>32 byte</strong></div>
        </div>
                  ${mismatchHtml}
        ${diagnosisHtml}
        <div class="status-timestamp">Di-anchor ${esc(fmtUtcToWib(p.anchored_at))} · ${okLedger ? 'pemeriksaan ulang' : 'terakhir diperiksa'} ${fmtNum(integ.checked_rows || p.row_count)} record dalam ${fmtMs(integ.elapsed_ms || 0)} ms.</div>
      </article>`;

    const hist = (state.overview && state.overview.anchor_history) || [];
    const historyHtml = hist.slice(0, 5).map((h) => `
      <li class="anchor-hist-row">
        <span class="anchor-hist-dot"></span>
        <div>
          <strong class="mono">${esc(shortHash(h.root, 12, 6))}</strong>
          <small>${esc(fmtUtcToWib(h.anchored_at))} · ${fmtNum(h.row_count || 0)} record</small>
          <span class="anchor-hist-reason">${esc(h.reason || 'Anchor')}</span>
        </div>
      </li>`).join('');
    const mon = state.monitor;
    const monitorHtml = mon ? `
        <div class="monitor-box ${mon.last_check && mon.last_check.intact === false ? 'bad' : 'ok'}">
          <strong>${icon('activity')} Monitor integritas berkala</strong>
          <p>${mon.running ? `Aktif · cek setiap ${fmtNum(mon.interval_seconds)} detik` : 'Nonaktif di server ini'}${mon.webhook_configured ? ' · webhook peringatan terpasang' : ' · webhook belum diatur'}</p>
          <p>${mon.last_check ? `Terakhir diperiksa ${esc(fmtUtcToWib(mon.last_check.checked_at))}: ${mon.last_check.intact ? 'utuh' : `${fmtNum(mon.last_check.mismatch_count)} temuan`}${mon.last_check.alert_sent ? ' · peringatan terkirim' : ''}` : 'Belum ada pemeriksaan tercatat.'}${mon.events && mon.events.length ? ` · ${fmtNum(mon.events.length)} event tercatat` : ''}</p>
        </div>` : '';
    const anchorCard = `
      <article class="panel anchor-card">
        <div class="anchor-card-head">
          <div><h3>Bukti Anchor &amp; Riwayat</h3><p>Simpan receipt root di luar server. Verifikasi luring memakai root ini agar perubahan data dan anchor di server yang sama tetap terdeteksi.</p></div>
          <span class="anchor-card-icon">${icon('shield')}</span>
        </div>
        <div class="anchor-sign-meta">
          <span>Versi <strong>${esc(p.version || '—')}</strong></span>
          <span>Tanda tangan <strong>${p.anchor_signature ? esc(shortHash(p.anchor_signature.key_id || '', 18, 8)) : '—'}</strong></span>
          <span>Witness <strong>${p.anchor_witness ? esc(p.anchor_witness.source || 'cosign') : '—'}</strong></span>
          <span>Buletin <strong>#${p.bulletin_seq == null ? '—' : fmtNum(p.bulletin_seq)}</strong></span>
        </div>
        <div class="anchor-card-actions">
          <button type="button" class="btn btn-ghost btn-sm" data-action="download-receipt">${icon('download')} Unduh receipt anchor</button>
          <button type="button" class="btn btn-ghost btn-sm" data-action="download-bulletin">${icon('download')} Unduh buletin</button>
          <button type="button" class="btn btn-ghost btn-sm" data-action="verify-bulletin">${icon('check')} Verifikasi buletin</button>
          <button type="button" class="btn btn-ghost btn-sm" data-action="offline-verify">${icon('lock')} Verifikasi luring</button>
          <button type="button" class="btn btn-ghost btn-sm" data-action="monitor-check">${icon('rotate')} Periksa integritas sekarang</button>
        </div>
        ${monitorHtml}
        <div class="anchor-history-title">Riwayat anchor <span>${fmtNum(hist.length)} terbaru</span></div>
        ${historyHtml ? `<ol class="anchor-history">${historyHtml}</ol>` : '<div class="exp-note">Belum ada riwayat anchor.</div>'}
      </article>`;

    const pickerCard = `
      <article class="panel picker">
        <div class="picker-top">
          <h3>Jelajahi Record</h3>
          <div class="picker-nav">
            <button type="button" class="icon-btn" data-action="prev-record" ${nb.prev_id ? '' : 'disabled'} aria-label="Record sebelumnya">${icon('chevron-left')}</button>
            <span class="picker-pos">${fmtNum(p.index + 1)} / ${fmtNum(p.row_count)}</span>
            <button type="button" class="icon-btn" data-action="next-record" ${nb.next_id ? '' : 'disabled'} aria-label="Record berikutnya">${icon('chevron-right')}</button>
          </div>
        </div>
        <form class="picker-form" id="recordLookupForm" novalidate>
          <input type="text" id="recordLookupInput" value="${esc(rec.id)}" placeholder="DD-2026-000001" aria-label="Cari ID record" spellcheck="false" autocomplete="off">
          <button type="submit" class="btn btn-ghost btn-sm">Buka</button>
        </form>
        <div class="record-brief">
          <div class="brief-top"><div class="brief-amount">${fmtRp(rec.amount)}</div>${riskBadge(rec)}</div>
          <div class="brief-recipient">${esc(rec.recipient)}</div>
          <div class="brief-meta"><span>${esc(rec.category)}</span><span>${esc(rec.village)}</span><span>${fmtDateTime(rec.submitted_at)} WIB</span></div>
          <div class="brief-reason ${rec.risk_level === 'Rendah' ? 'neutral' : ''}">${icon(rec.risk_level === 'Rendah' ? 'check' : 'alert')}<span>${esc(firstReason)}</span></div>
        </div>
      </article>`;

    let tamperCard;
    const demoNote = demoOn ? '' : `<div class="notice-box info">${icon('lock')}<div><strong>Mode demo nonaktif.</strong> Aksi ubah data (tamper, generate, impor, reset) dikunci di server ini. Set <span class="mono">VERISAKA_DEMO_MODE=1</span> untuk mengaktifkannya.</div></div>`;
    if (okLedger && !state.tamperResult) {
      tamperCard = `
        <article class="panel tamper-card">
          <div class="tamper-head">
            <span class="tamper-icon">${icon('zap')}</span>
            <div><h3>Simulasi Tampering</h3><p>Ubah data langsung di SQLite tanpa memperbarui anchor. Sistem harus mendeteksinya.</p></div>
          </div>
          ${demoNote}
          <div class="mode-options">
            <label class="mode-option"><input type="radio" name="tamperMode" value="silent" ${state.tamperMode === 'silent' ? 'checked' : ''}><span class="mode-radio"></span><div><strong>Ubah nominal (senyap)</strong><small>Hanya nominal di database yang berubah.</small></div></label>
            <label class="mode-option"><input type="radio" name="tamperMode" value="rehash" ${state.tamperMode === 'rehash' ? 'checked' : ''}><span class="mode-radio"></span><div><strong>Ubah nominal + hash ulang lokal</strong><small>Hash baris diperbarui; anchor tetap lama.</small></div></label>
          </div>
          <div class="tamper-btn-row">
            <button type="button" class="btn btn-danger" data-action="tamper" ${demoOn ? '' : 'disabled'}>${icon('zap')} <span>Simulasikan Tampering</span></button>
          </div>
        </article>`;
    } else {
      const tr = state.tamperResult;
      tamperCard = `
        <article class="panel tamper-card">
          <div class="tamper-head">
            <span class="tamper-icon">${icon(okLedger ? 'zap' : 'alert')}</span>
            <div><h3>${okLedger ? 'Simulasi Tampering' : 'Ledger sedang termanipulasi'}</h3><p>${okLedger ? 'Ubah data langsung di SQLite tanpa memperbarui anchor.' : 'Pulihkan salinan bersih untuk mengembalikan ledger dan melakukan simulasi baru.'}</p></div>
          </div>
          ${demoNote}
          ${tr ? `<div class="tamper-result">
            <strong>Perubahan berhasil diterapkan di SQLite</strong>
            Record <span class="mono">${esc(tr.record_id)}</span> · mode ${tr.mode === 'silent' ? 'senyap' : 'hash ulang lokal'}.
            <div class="amount-diff"><span class="old">${fmtRp(tr.old_amount)}</span><span class="arrow">→</span><span class="new">${fmtRp(tr.new_amount)}</span></div>
            <div class="digit-change">Digit ke-${tr.changed_digit.position_from_left} diubah: ${tr.changed_digit.old} → ${tr.changed_digit.new}. Anchor tidak diperbarui.</div>
          </div>` : ''}
          <div class="tamper-btn-row">
            ${okLedger ? `<button type="button" class="btn btn-danger" data-action="tamper" ${demoOn ? '' : 'disabled'}>${icon('zap')} <span>Simulasikan Tampering</span></button>` : `<button type="button" class="btn btn-primary" data-action="restore" ${demoOn ? '' : 'disabled'}>${icon('reset')} <span>Pulihkan Data Bersih</span></button>`}
          </div>
        </article>`;
    }

    let contextHtml = '';
    if (!valid) {
      contextHtml = `<div class="proof-context bad">${icon('x-circle')}<div><strong>Bukti tidak cocok dengan anchor.</strong> Leaf yang dihitung dari data saat ini tidak menghasilkan Merkle Root yang di-anchor. Record ini berbeda dari versi yang dikomit.</div></div>`;
    } else if (!okLedger) {
      contextHtml = `<div class="proof-context warn">${icon('alert')}<div><strong>Record ini sendiri cocok dengan anchor.</strong> Namun ledger memiliki temuan di record lain. Lihat kartu status di samping dan perbaiki sebelum publikasi.</div></div>`;
    } else {
      contextHtml = `<div class="proof-context ok">${icon('check')}<div><strong>Record ini utuh.</strong> ${fmtNum(p.proof_length)} hash sibling berhasil digabung dan menghasilkan root yang sama dengan anchor.</div></div>`;
    }

    const leafItem = `
      <div class="trace-item leaf ${leafOk ? 'ok' : 'bad'}">
        <div class="trace-rail"><span class="trace-dot">0</span><span class="trace-line"></span></div>
        <div class="trace-card">
          <div class="trace-card-head"><span class="trace-kicker">Leaf saat ini · dihitung dari isi record</span><span class="pill ${leafOk ? 'ok' : 'bad'}">${icon(leafOk ? 'check' : 'x-circle')}${leafOk ? 'Cocok dengan komitmen' : 'Berbeda dari komitmen'}</span></div>
          <p class="trace-desc"><strong>record_hash</strong> = SHA-256(canonical JSON) → <span class="mono">${esc(shortHash(p.current_record_hash, 16, 8))}</span> · <strong>leaf</strong> = SHA-256(prev_chain | record_hash).</p>
          <div class="trace-formula">prev_chain <b>${p.prev_chain ? esc(shortHash(p.prev_chain, 22, 8)) : (p.index === 0 ? 'GENESIS' : '—')}</b> <span>|</span> record_hash <b>${esc(shortHash(p.current_record_hash, 22, 8))}</b></div>
          <div class="hash-pair">
            <div><span class="hash-pair-label">Leaf saat ini (data aktual)</span><code class="trace-hash current">${esc(p.current_leaf)}</code></div>
            <div><span class="hash-pair-label">Leaf yang dikomit</span><code class="trace-hash ${leafOk ? 'match' : 'mismatch'}">${esc(p.committed_leaf)}</code></div>
          </div>
          <details class="canonical-details"><summary>Lihat canonical payload</summary><pre class="canonical-pre">${esc(p.canonical)}</pre></details>
        </div>
      </div>`;

    const stepsHtml = (p.trace || []).map((step, i) => {
      const left = step.position === 'left';
      return `
        <div class="trace-item step">
          <div class="trace-rail"><span class="trace-dot">${i + 1}</span><span class="trace-line"></span></div>
          <div class="trace-card">
            <div class="trace-card-head">
              <div class="trace-step-title">Langkah ${i + 1}<span class="side-tag ${left ? 'left' : 'right'}">Sibling di ${left ? 'kiri' : 'kanan'}</span></div>
              <span class="trace-kicker">Sibling ${esc(shortHash(step.sibling, 10, 6))}</span>
            </div>
            <div class="trace-formula">${left ? '<b>sibling</b> ‖ <b>hash</b>' : '<b>hash</b> ‖ <b>sibling</b>'} <span>→</span> SHA-256</div>
            <div class="hash-pair">
              <div><span class="hash-pair-label">Sibling hash</span><code class="trace-hash">${esc(step.sibling)}</code></div>
              <div><span class="hash-pair-label">Hash induk (hasil langkah ${i + 1})</span><code class="trace-hash">${esc(step.parent)}</code></div>
            </div>
          </div>
        </div>`;
    }).join('');

    const finalItem = `
      <div class="trace-item final ${valid ? 'ok' : 'bad'}">
        <div class="trace-rail"><span class="trace-dot">${icon(valid ? 'check' : 'x')}</span></div>
        <div class="trace-final-card ${valid ? 'ok' : 'bad'}">
          <div class="trace-final-title"><strong>Root hasil hitung ulang vs anchor</strong><span class="pill ${valid ? 'ok' : 'bad'}">${icon(valid ? 'check' : 'x-circle')}${valid ? 'Cocok' : 'Tidak cocok'}</span></div>
          <div class="compare-grid">
            <div class="compare-box ${valid ? 'ok' : 'bad'}"><span class="compare-label">Root hasil hitung ulang</span><code class="compare-hash">${esc(computedRoot)}</code></div>
            <div class="compare-vs">${icon('arrow-right')}</div>
            <div class="compare-box ${valid ? 'ok' : 'bad'}"><span class="compare-label">Root yang di-anchor</span><code class="compare-hash">${esc(p.anchor_root)}</code></div>
          </div>
          <p class="final-explain">${valid ? '<strong>Bukti valid.</strong> Jalur sibling menghasilkan root yang identik dengan anchor — isi record ini sama dengan versi yang dikomit.' : '<strong>Bukti gagal.</strong> Root hasil hitung ulang berbeda dari anchor. Perubahan sekecil satu digit pada record ini sudah cukup untuk memutus bukti.'}</p>
        </div>
      </div>`;

    view.innerHTML = `
      <div class="merkle-layout">
        <aside class="merkle-side">
          ${statusCard}
          ${anchorCard}
          ${pickerCard}
          ${tamperCard}
        </aside>
        <section class="panel merkle-main">
          <div class="proof-head">
            <div>
              <span class="kicker">${icon('hash')} Bukti inklusi Merkle</span>
              <h2>Jalur bukti <em>${esc(rec.id)}</em></h2>
              <p>Leaf dihitung ulang dari isi record saat ini, lalu digabung dengan ${fmtNum(p.proof_length)} sibling hash sampai ke Merkle Root. Hasil akhirnya harus sama persis dengan root yang di-anchor.</p>
            </div>
            <div class="proof-badge ${valid ? 'valid' : 'invalid'}">${icon(valid ? 'check' : 'x-circle')}${valid ? 'Proof Valid' : 'Proof Tidak Valid'}</div>
          </div>
          ${contextHtml}
          <div class="trace">${leafItem}${stepsHtml}${finalItem}</div>
          <div class="proof-tools">
            <button type="button" class="btn btn-ghost btn-sm" data-action="copy-proof">${icon('copy')} Salin bukti JSON</button>
            <button type="button" class="btn btn-ghost btn-sm" data-action="download-proof">${icon('download')} Unduh bukti JSON</button>
            <button type="button" class="btn btn-ghost btn-sm" data-action="copy-leaf">${icon('copy')} Salin leaf saat ini</button>
            <button type="button" class="btn btn-ghost btn-sm" data-action="offline-verify">${icon('lock')} Verifikasi luring</button>
            <button type="button" class="btn btn-ghost btn-sm" data-action="verify-proof">${icon('verify')} Buka di Verifier Publik</button>
          </div>
        </section>
      </div>`;
  }

  async function simulateTamper(btn) {
    const p = state.proof;
    if (!p) return;
    setBtnLoading(btn, true, 'Mengubah SQLite…');
    try {
      const res = await api('/api/ledger/tamper', { method: 'POST', body: { record_id: p.record.id, mode: state.tamperMode } });
      state.tamperResult = res.result;
      applyOverview(res.overview);
      toast('Tampering disimulasikan. Anchor tidak berubah.', 'info', 4200);
      await loadProof(p.record.id);
    } catch (err) {
      setBtnLoading(btn, false);
      toast(err.message, 'error', 6000);
    }
  }

  async function restoreData(btn) {
    const targetTab = state.activeTab;
    const currentId = state.proof && state.proof.record ? state.proof.record.id : null;
    setBtnLoading(btn, true, 'Memulihkan data…');
    try {
      const res = await api('/api/dataset/reset', { method: 'POST' });
      resetAfterReplace(res.overview, { tab: targetTab, proofId: currentId });
      toast(res.message || 'Ledger dipulihkan dari salinan bersih.', 'success');
    } catch (err) {
      setBtnLoading(btn, false);
      toast(err.message, 'error', 6500);
    }
  }

  /* ------------------------------------------------------------------------
     Dataset replacement helper
     ------------------------------------------------------------------------ */
  function resetAfterReplace(ov, opts = {}) {
    state.tx.seq += 1;
    state.proofSeq += 1;
    state.tx = { page: 1, risk: 'all', search: '', category: '', review: 'all', sort: 'ledger', pageSize: PAGE_SIZE, data: null, loading: false, expanded: null, seq: state.tx.seq };
    state.sim = { critical: 75, medium: 50, data: null, loading: false, error: null, seq: state.sim.seq + 1 };
    state.diagnosis = null;
    state.proof = null;
    state.proofLoading = false;
    state.proofError = null;
    state.tamperResult = null;
    state.tamperMode = 'silent';
    state.exp = EXP_DEFAULT();
    state.calibration = null;
    state.calibrationLoading = false;
    state.patterns = null;
    state.patternsLoading = false;
    state.versions = null;
    state.versionsLoading = false;
    state.monitor = null;
    state.batch = { loading: false, data: null, error: null };
    state.verify = { loading: false, result: null, error: null, version: null };

    const search = $('#txSearch');
    if (search) search.value = '';
    const cat = $('#categoryFilter');
    if (cat) cat.value = '';
    const revSel = $('#reviewFilter');
    if (revSel) revSel.value = 'all';
    const sortSel = $('#sortSelect');
    if (sortSel) sortSel.value = 'ledger';
    const pageSel = $('#pageSizeSelect');
    if (pageSel) pageSel.value = String(PAGE_SIZE);
    const simC = $('#simCritical');
    if (simC) simC.value = '75';
    const simM = $('#simMedium');
    if (simM) simM.value = '50';
    const simCv = $('#simCriticalVal');
    if (simCv) simCv.textContent = '75';
    const simMv = $('#simMediumVal');
    if (simMv) simMv.textContent = '50';
    const clearBtn = $('#clearFiltersBtn');
    if (clearBtn) clearBtn.hidden = true;
    const vid = $('#verifyRecordId');
    if (vid) vid.value = '';
    const vh = $('#verifyHash');
    if (vh) vh.value = '';
    hideVerifyError();
    renderVerifyResult();
    renderVerifyHistory();

    applyOverview(ov);
    loadSimulator(true);
    loadCalibration();
    loadPatterns();
    const tab = opts.tab || 'audit';
    switchTab(tab, { skipLoad: true, keepScroll: true });
    if (tab === 'audit') loadTransactions();
    else if (tab === 'merkle') loadProof(opts.proofId || undefined);
    else if (tab === 'experiments') loadExperiments();
    if (!opts.keepScroll) window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  /* ------------------------------------------------------------------------
     Verifier Publik
     ------------------------------------------------------------------------ */
  function loadHistory() {
    try {
      const raw = localStorage.getItem('verisaka_verify_history');
      const arr = raw ? JSON.parse(raw) : [];
      return Array.isArray(arr) ? arr.slice(0, 8) : [];
    } catch (err) { return []; }
  }
  function saveHistory() {
    try { localStorage.setItem('verisaka_verify_history', JSON.stringify(state.history.slice(0, 8))); } catch (err) { /* ignore */ }
  }
  function addHistory(entry) {
    state.history = [entry, ...state.history.filter((h) => h.id !== entry.id)].slice(0, 8);
    saveHistory();
    renderVerifyHistory();
  }
  function renderVerifyHistory() {
    const el = $('#verifyHistory');
    if (!el) return;
    if (!state.history.length) {
      el.innerHTML = '<span class="history-empty">Belum ada verifikasi di perangkat ini.</span>';
      return;
    }
    el.innerHTML = state.history.map((h) => {
      const valid = h.status === 'VALID';
      const when = h.at ? new Date(h.at).toLocaleString('id-ID', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' }) : '';
      return `<button type="button" class="history-item" data-history-id="${esc(h.id)}" title="Verifikasi ulang ${esc(h.id)} · ${esc(when)}">
        <span class="history-status ${valid ? 'valid' : 'invalid'}">${valid ? 'VALID' : 'DIMANIPULASI'}</span>
        <span class="hid">${esc(h.id)}</span>
        <span class="hms">${fmtMs(h.ms || 0)} ms</span>
      </button>`;
    }).join('');
  }

  function showVerifyError(msg) {
    const el = $('#verifyError');
    el.textContent = msg;
    el.hidden = false;
  }
  function hideVerifyError() {
    const el = $('#verifyError');
    if (!el) return;
    el.hidden = true;
    el.textContent = '';
  }

  function prefillTamperedIntoVerifier() {
    const integ = state.overview && state.overview.integrity;
    if (!integ || integ.intact) return;
    const id = (integ.tampered_ids && integ.tampered_ids[0]) || (integ.mismatches && integ.mismatches[0] && integ.mismatches[0].id);
    if (id) {
      $('#verifyRecordId').value = id;
      $('#verifyHash').value = '';
    }
  }

  function renderVerifyResult() {
    const empty = $('#verifyEmpty');
    const panel = $('#verifyResult');
    const r = state.verify.result;
    if (!r) {
      empty.hidden = false;
      panel.hidden = true;
      panel.innerHTML = '';
      return;
    }
    empty.hidden = true;
    panel.hidden = false;
    panel.innerHTML = verifyResultHTML(r);
  }

  function verifyResultHTML(r) {
    const valid = !!r.valid;
    const rec = r.record || {};
    const hashRows = [];
    if (!r.leaf_matches_committed) {
      hashRows.push(`<div class="hash-row mismatch"><span class="hlabel">Leaf saat ini</span><code>${esc(r.current_leaf)}</code><button type="button" class="copy-mini" data-vaction="copy" data-copy="${esc(r.current_leaf)}" aria-label="Salin leaf saat ini">${icon('copy')}</button></div>`);
      hashRows.push(`<div class="hash-row mismatch"><span class="hlabel">Leaf dikomit</span><code>${esc(r.committed_leaf)}</code><button type="button" class="copy-mini" data-vaction="copy" data-copy="${esc(r.committed_leaf)}" aria-label="Salin leaf yang dikomit">${icon('copy')}</button></div>`);
    } else {
      hashRows.push(`<div class="hash-row"><span class="hlabel">Leaf · cocok</span><code>${esc(r.current_leaf)}</code><button type="button" class="copy-mini" data-vaction="copy" data-copy="${esc(r.current_leaf)}" aria-label="Salin leaf">${icon('copy')}</button></div>`);
    }
    if (r.hash_provided && !r.hash_matches) {
      hashRows.push(`<div class="hash-row mismatch"><span class="hlabel">Hash diberikan</span><code>${esc(r.provided_hash || '—')}</code><button type="button" class="copy-mini" data-vaction="copy" data-copy="${esc(r.provided_hash || '')}" aria-label="Salin hash yang diberikan">${icon('copy')}</button></div>`);
    }
    hashRows.push(`<div class="hash-row"><span class="hlabel">Anchor root</span><code>${esc(r.anchor_root)}</code><button type="button" class="copy-mini" data-vaction="copy" data-copy="${esc(r.anchor_root)}" aria-label="Salin anchor root">${icon('copy')}</button></div>`);

    const local = r.local || null;
    const localHtml = local ? `
      <div class="local-check ${local.valid ? 'ok' : 'bad'}">
        ${icon(local.valid ? 'check' : 'alert')}
        <div>
          <strong>${local.error ? `Verifikasi lokal gagal: ${esc(local.error)}` : (local.valid ? 'Dihitung ulang di browser: cocok dengan anchor.' : 'Dihitung ulang di browser: tidak cocok dengan anchor.')}</strong>
          ${!local.error ? `<small>SHA-256 + ${fmtNum(local.steps)} langkah proof · ${fmtMs(local.ms)} ms · tanpa memanggil API verifikasi.</small>` : ''}
        </div>
      </div>` : '';
    const bundleObj = proofBundleFromVerify(r);
    const bundle = JSON.stringify(bundleObj, null, 2);
    window.__verisakaProofBundle = bundle;
    window.__verisakaProofBundleObj = bundleObj;

    return `
      <div class="result-card ${valid ? 'valid' : 'invalid'}">
        <div class="result-top">
          <span class="result-status-icon">${icon(valid ? 'shield' : 'alert')}</span>
          <div class="result-headline">
            <span class="result-eyebrow">Hasil verifikasi · ${fmtNow()} WIB</span>
            <h3 class="result-status">${esc(r.status)}</h3>
            <p class="result-detail">${esc(r.detail)}</p>
          </div>
          <div class="result-time"><strong>${fmtMs(r.verification_ms)}</strong><span class="ms-unit">ms</span><small>waktu verifikasi</small></div>
        </div>
        <div class="result-body">
          <div class="result-record">
            <div>
              <div class="result-amount">${fmtRp(rec.amount)}</div>
              <div class="result-recipient">${esc(rec.recipient)}</div>
              <div class="result-meta">${esc(rec.category)} · ${esc(rec.village)}, ${esc(rec.district)} · ${fmtDateTime(rec.submitted_at)} WIB</div>
            </div>
            <span class="result-id-chip">${icon('hash')} ${esc(r.record_id)}</span>
          </div>
          <div class="result-grid">
            <div class="result-cell"><span>Posisi record</span><strong>#${fmtNum(r.index + 1)} / ${fmtNum(r.row_count)}</strong></div>
            <div class="result-cell"><span>Langkah proof</span><strong>${fmtNum(r.proof_steps)} hash · O(log n)</strong></div>
            <div class="result-cell"><span>Waktu kripto</span><strong>${fmtMs(r.crypto_ms)} ms</strong></div>
          </div>
          <div class="hash-rows">${hashRows.join('')}</div>
          ${localHtml}
          <div class="result-actions">
            <button type="button" class="btn btn-sm solid" data-vaction="copy-proof">${icon('copy')} Salin bukti JSON</button>
            <button type="button" class="btn btn-sm" data-vaction="download-bundle">${icon('download')} Unduh bukti JSON</button>
            <button type="button" class="btn btn-sm" data-vaction="offline-verify">${icon('lock')} Uji luring</button>
            <button type="button" class="btn btn-sm" data-vaction="copy-link">${icon('link')} Salin tautan</button>
            <button type="button" class="btn btn-sm" data-vaction="copy-badge">${icon('copy')} Salin kode sematan</button>
            <button type="button" class="btn btn-sm" data-vaction="open-inspector">${icon('tree')} Buka di Inspector</button>
          </div>
          <details class="result-proof-details"><summary>Lihat proof JSON &amp; detail teknis</summary><pre class="result-proof-pre">${esc(bundle)}</pre></details>
          <div class="result-footnote">Diverifikasi terhadap anchor ${esc(fmtUtcToWib(r.anchored_at))}${r.version ? ` · versi ledger ${esc(r.version)}` : ''}. Tidak perlu login, tanpa biaya gas, tanpa sinkronisasi node.${r.anchor_signature_key_id ? ` Anchor ditandatangani ${esc(r.anchor_signature_key_id)}.` : ''}</div>
        </div>
      </div>`;
  }

  async function runVerify() {
    const input = $('#verifyRecordId');
    const hashInput = $('#verifyHash');
    const btn = $('#verifySubmit');
    const id = input.value.trim().toUpperCase();
    if (!id) {
      showVerifyError('Masukkan ID record terlebih dahulu.');
      input.focus();
      return;
    }
    hideVerifyError();
    state.verify.loading = true;
    setBtnLoading(btn, true, `${icon('shield')} Memverifikasi…`);
    try {
      const res = await api('/api/verify', { method: 'POST', body: { record_id: id, hash: hashInput.value.trim() || null, version: state.verify.version || null } });
      try {
        res.local = await verifyProofLocally({
          record: res.record, prev_chain: res.prev_chain, proof: res.proof, anchor_root: res.anchor_root,
        });
      } catch (err) {
        res.local = { valid: false, error: err.message };
      }
      state.verify.loading = false;
      state.verify.result = res;
      state.verify.error = null;
      setBtnLoading(btn, false);
      renderVerifyResult();
      addHistory({ id: res.record_id, status: res.status, ms: res.verification_ms, at: Date.now() });
      input.value = res.record_id;
    } catch (err) {
      state.verify.loading = false;
      setBtnLoading(btn, false);
      showVerifyError(err.message);
    }
  }

  async function autofillVerifyHash(showToast = true) {
    const input = $('#verifyRecordId');
    const id = input.value.trim().toUpperCase();
    if (!id) {
      if (showToast) toast('Isi ID record terlebih dahulu.', 'info');
      else showVerifyError('Masukkan ID record terlebih dahulu.');
      return false;
    }
    try {
      const v = state.verify.version ? `&version=${encodeURIComponent(state.verify.version)}` : '';
      const p = await api(`/api/ledger/proof?record_id=${encodeURIComponent(id)}${v}`);
      input.value = p.record.id;
      $('#verifyHash').value = p.committed_leaf;
      hideVerifyError();
      if (showToast) toast('Hash leaf terisi dari ledger (versi yang dikomit).', 'info', 3200);
      return true;
    } catch (err) {
      if (showToast) showVerifyError(err.message); else toast(err.message, 'error');
      return false;
    }
  }

  async function pickVerifySample() {
    const ov = state.overview;
    let id = null;
    if (ov && ov.integrity && !ov.integrity.intact) {
      id = (ov.integrity.tampered_ids && ov.integrity.tampered_ids[0]) || (ov.top_flags && ov.top_flags[0] && ov.top_flags[0].id) || null;
    }
    if (!id && ov && ov.top_flags && ov.top_flags.length) id = ov.top_flags[0].id;
    if (!id) {
      try {
        const data = await api('/api/transactions?page=1&page_size=1');
        if (data.items.length) id = data.items[0].id;
      } catch (err) { /* ignore */ }
    }
    if (!id) { toast('Belum ada record untuk dicontohkan.', 'info'); return; }
    state.verify.version = null;
    $('#verifyRecordId').value = id;
    $('#verifyHash').value = '';
    hideVerifyError();
    await autofillVerifyHash(false);
  }

  async function openVerifierWithRecord(id, opts = {}) {
    switchTab('verify', { keepScroll: true });
    state.verify.version = opts.version || null;
    $('#verifyRecordId').value = id;
    $('#verifyHash').value = '';
    hideVerifyError();
    state.verify.result = null;
    renderVerifyResult();
    window.scrollTo({ top: 0, behavior: 'smooth' });
    const ok = await autofillVerifyHash(false);
    if (opts.autoRun && ok && $('#verifyRecordId').value.trim().toUpperCase() === id.toUpperCase()) {
      await runVerify();
    }
  }

  /* ------------------------------------------------------------------------
     Experiments
     ------------------------------------------------------------------------ */
  async function loadExperiments() {
    if (state.exp.loading) return;
    state.exp = { ...EXP_DEFAULT(), loading: true, latencyLoading: true };
    renderExperiments();
    try {
      const summary = await api('/api/experiments/summary');
      state.exp.summary = summary;
      state.exp.error = null;
      state.exp.loading = false;
      state.exp.loaded = true;
      renderExperiments();
      await loadLatency();
    } catch (err) {
      state.exp.loading = false;
      state.exp.latencyLoading = false;
      state.exp.loaded = false;
      state.exp.error = err.message;
      renderExperiments();
    }
  }

  async function loadLatency(force = false) {
    state.exp.latencyLoading = true;
    state.exp.latencyError = null;
    if (state.exp.summary) renderExperiments();
    let lat = null;
    try {
      lat = await api(`/api/experiments/latency?max_n=100000${force ? '&fresh=true' : ''}`);
      state.exp.latency = lat;
      state.exp.latencyLoading = false;
      state.exp.latencyError = null;
    } catch (err) {
      state.exp.latencyLoading = false;
      state.exp.latencyError = err.message;
    }
    if (state.exp.summary) renderExperiments();
    if (force && lat) toast('Benchmark latensi selesai diukur ulang.', 'success', 3200);
  }

  function fmtK(n) {
    return n >= 1000 ? `${n / 1000}k` : String(n);
  }
  function fmtTickMs(v) {
    if (v >= 1000) return fmtNum(v);
    if (v >= 1) return String(v);
    if (v >= 0.1) return fmtDec(v, 1);
    if (v >= 0.01) return fmtDec(v, 2);
    return fmtDec(v, 3);
  }

  function latencyChartHTML(lat) {
    const pts = lat.points || [];
    if (!pts.length) return '';
    const W = 760, H = 336, L = 58, R = 70, T = 22, B = 46;
    const pw = W - L - R, ph = H - T - B;
    const xMin = Math.log10(pts[0].n) - 0.1;
    const xMax = Math.log10(pts[pts.length - 1].n) + 0.1;
    const xOf = (n) => L + ((Math.log10(n) - xMin) / (xMax - xMin)) * pw;
    const allVals = [];
    pts.forEach((p) => allVals.push(p.build_tree_ms, p.verify_ms, p.full_scan_ms));
    const yMin = Math.floor(Math.log10(Math.min(...allVals) * 0.65));
    const yMax = Math.ceil(Math.log10(Math.max(...allVals) * 1.3));
    const yOf = (v) => T + ph - ((Math.log10(v) - yMin) / (yMax - yMin)) * ph;
    const ticks = [];
    for (let e = yMin; e <= yMax; e++) ticks.push(Math.pow(10, e));
    const grid = ticks.map((v, i) => `<line x1="${L}" x2="${W - R}" y1="${yOf(v).toFixed(2)}" y2="${yOf(v).toFixed(2)}" class="${i === 0 ? 'base' : ''}"/><text x="${L - 9}" y="${(yOf(v) + 3.5).toFixed(2)}" text-anchor="end">${fmtTickMs(v)}</text>`).join('');
    const xLabels = pts.map((p) => `<text x="${xOf(p.n).toFixed(2)}" y="${T + ph + 20}" text-anchor="middle">${fmtK(p.n)}</text>`).join('');
    const series = [
      { key: 'scan', field: 'full_scan_ms', name: 'Pemindaian penuh hash-chain', color: '#B44C44', cls: 'scan' },
      { key: 'build', field: 'build_tree_ms', name: 'Bangun pohon Merkle', color: '#C08A2E', cls: 'build' },
      { key: 'verify', field: 'verify_ms', name: 'Verifikasi 1 proof', color: '#1C7D5B', cls: 'verify' },
    ];
    const lines = series.map((s) => `<polyline class="lc-line ${s.cls}" pathLength="1" points="${pts.map((p) => `${xOf(p.n).toFixed(2)},${yOf(p[s.field]).toFixed(2)}`).join(' ')}"/>`).join('');
    const dots = series.map((s) => pts.map((p) => `<circle class="lc-dot ${s.cls}" cx="${xOf(p.n).toFixed(2)}" cy="${yOf(p[s.field]).toFixed(2)}" r="3.7"/>`).join('')).join('');
    const hits = series.map((s) => pts.map((p) => `<circle class="lc-hit" cx="${xOf(p.n).toFixed(2)}" cy="${yOf(p[s.field]).toFixed(2)}" r="12" data-series="${s.name}" data-color="${s.color}" data-n="${p.n}" data-ms="${p[s.field]}" data-steps="${p.proof_steps}"><title>${s.name} · n=${fmtNum(p.n)} · ${fmtMs(p[s.field])} ms</title></circle>`).join('')).join('');
    const last = pts[pts.length - 1];
    const endLabels = [
      { field: 'full_scan_ms', text: `${fmtMs(last.full_scan_ms)} ms`, color: '#B44C44' },
      { field: 'build_tree_ms', text: `${fmtMs(last.build_tree_ms)} ms`, color: '#C08A2E' },
      { field: 'verify_ms', text: `${fmtMs(last.verify_ms)} ms`, color: '#1C7D5B' },
    ].map((s) => `<text class="lc-end-label" x="${(xOf(last.n) + 9).toFixed(2)}" y="${(yOf(last[s.field]) + 3.5).toFixed(2)}" fill="${s.color}">${s.text}</text>`).join('');
    return `
      <svg class="latency-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="Grafik latensi log-log: bangun pohon, pemindaian penuh, dan verifikasi proof">
        <g class="lc-axis">
          <text x="${L}" y="13" text-anchor="start" class="lc-axis-title">WAKTU (MS) · SKALA LOG</text>
          ${grid}${xLabels}
          <text x="${L + pw / 2}" y="${H - 7}" text-anchor="middle" class="lc-axis-title">JUMLAH RECORD · SKALA LOG</text>
        </g>
        ${lines}${dots}${endLabels}${hits}
      </svg>`;
  }

  function renderExperiments() {
    const el = $('#experimentsView');
    const exp = state.exp;
    if (exp.loading && !exp.summary) {
      el.innerHTML = `<div class="panel panel-loading tall"><span class="spinner"></span> Menyiapkan eksperimen: matriks tamper, evaluasi AI, dan benchmark latensi…</div>`;
      return;
    }
    if (exp.error && !exp.summary) {
      el.innerHTML = `<div class="panel"><div class="empty-state"><strong>Eksperimen belum bisa dimuat</strong>${esc(exp.error)}<div style="margin-top:14px"><button type="button" class="btn btn-primary" data-exp-action="retry">${icon('reset')} Coba lagi</button></div></div></div>`;
      return;
    }
    const s = exp.summary;
    if (!s) return;
    const ev = s.eval || {};
    const matrix = s.tamper_matrix || {};
    const latency = exp.latency;
    const hasGT = !!ev.has_ground_truth;
    const ablation = ev.ablation || [];
    const hybrid = ablation.find((a) => a.key === 'hybrid');
    const last = latency && latency.points && latency.points.length ? latency.points[latency.points.length - 1] : null;
    const stats = [
      { label: 'Tamper terdeteksi', value: matrix.available === false ? '—' : `${matrix.detected || 0}/${matrix.total_scenarios || 10}`, small: matrix.available === false ? 'butuh minimal 10 baris' : 'skenario root berubah' },
      { label: 'F1 skor hibrida', value: hasGT && hybrid ? fmtDec(hybrid.metrics.f1, 2) : '—', small: hasGT ? 'dengan aturan audit' : 'butuh label ground truth' },
      { label: 'Verifikasi proof', value: last ? `${fmtMs(last.verify_ms)} ms` : '—', small: last ? `pada ${fmtNum(last.n)} record` : 'benchmark berjalan…' },
    ];

    let latencyHtml;
    if (latency) {
      const pts = latency.points || [];
      const lastP = pts[pts.length - 1];
      latencyHtml = `
        <div class="latency-layout">
          <div class="latency-chart-wrap chart-reveal ${exp.latencyLoading ? 'is-refreshing' : ''}" id="latencyChartWrap">
            <div class="legend">
              <span class="legend-item"><i class="legend-line scan"></i>Pemindaian penuh hash-chain · O(n)</span>
              <span class="legend-item"><i class="legend-line build"></i>Bangun pohon Merkle · O(n)</span>
              <span class="legend-item"><i class="legend-line verify"></i>Verifikasi 1 proof · O(log n)</span>
            </div>
            ${latencyChartHTML(latency)}
          </div>
          <div class="latency-insights">
            <div class="insight-card"><span>Verifikasi 1 record</span><strong>${fmtMs(lastP.verify_ms)} ms</strong><small>${fmtNum(lastP.n)} record · ${fmtNum(lastP.proof_steps)} langkah hash · ${fmtDec(lastP.verify_us, 1)} µs</small></div>
            <div class="insight-card"><span>Lebih cepat dari full-scan</span><strong>${fmtNum(Math.round(lastP.speedup))}×</strong><small>${fmtMs(lastP.full_scan_ms)} ms full-scan vs ${fmtMs(lastP.verify_ms)} ms proof</small></div>
            <div class="insight-card"><span>Bangun pohon</span><strong>${fmtMs(lastP.build_tree_ms)} ms</strong><small>${fmtNum(lastP.n)} leaf · linear O(n), hanya sekali saat ingest</small></div>
          </div>
        </div>
        <div class="exp-note">${esc(latency.note || '')} ${esc(latency.environment || '')}</div>
        ${exp.latencyError ? `<div class="notice-box">${icon('alert')}<div><strong>Pengukuran ulang gagal.</strong> ${esc(exp.latencyError)} Data di atas masih hasil pengukuran sebelumnya.</div></div>` : ''}
        <details class="table-details"><summary>Lihat tabel hasil pengukuran</summary>
          <div class="table-wrap"><table class="data-table">
            <thead><tr><th>n</th><th class="num">Tinggi</th><th class="num">Langkah proof</th><th class="num">Bangun pohon (ms)</th><th class="num">Full-scan (ms)</th><th class="num">Verifikasi (ms)</th><th class="num">Percepatan</th></tr></thead>
            <tbody>${pts.map((p) => `<tr><td class="mono">${fmtNum(p.n)}</td><td class="num">${p.tree_height}</td><td class="num">${p.proof_steps}</td><td class="num">${fmtDec(p.build_tree_ms, 2)}</td><td class="num">${fmtDec(p.full_scan_ms, 2)}</td><td class="num">${fmtDec(p.verify_ms, 4)}</td><td class="num">${fmtNum(Math.round(p.speedup))}×</td></tr>`).join('')}</tbody>
          </table></div>
        </details>`;
    } else if (exp.latencyError) {
      latencyHtml = `<div class="notice-box">${icon('alert')}<div><strong>Benchmark latensi gagal dimuat.</strong> ${esc(exp.latencyError)} <button type="button" class="text-link" data-exp-action="retry-latency">Coba lagi</button></div></div>`;
    } else {
      latencyHtml = `<div style="display:grid;grid-template-columns:1fr 250px;gap:18px"><div class="skeleton-block" style="height:300px"></div><div style="display:flex;flex-direction:column;gap:9px"><div class="skeleton-block" style="height:86px"></div><div class="skeleton-block" style="height:86px"></div><div class="skeleton-block" style="height:86px"></div></div></div><div class="exp-note"><span class="spinner" style="vertical-align:middle;margin-right:6px"></span>Mengukur latensi untuk 100 sampai 100.000 record…</div>`;
    }

    el.innerHTML = `
      <div class="exp-hero">
        <div>
          <span class="kicker"><span class="pulse-dot"></span> Validasi · Pengukuran</span>
          <h2>Bukti, bukan <em>klaim</em>.</h2>
          <p>Tiga eksperimen dijalankan langsung di server ini: matriks tamper, ablation study AI Watchdog, dan benchmark latensi Merkle Proof hingga 100.000 record.</p>
        </div>
        <div class="exp-hero-stats">${stats.map((st) => `<div class="exp-chip-stat"><span>${esc(st.label)}</span><strong>${esc(st.value)}</strong><small>${esc(st.small)}</small></div>`).join('')}</div>
      </div>
      <section class="panel exp-panel">
        <div class="section-head">
          <div><h3>Kompleksitas &amp; Latensi</h3><p class="panel-sub">Bangun Merkle Tree O(n) vs verifikasi satu record O(log n) vs pemindaian penuh hash biasa O(n). Sumbu memakai skala log-log.</p></div>
          <div class="section-head-actions">
            <span class="badge-soft">${icon('activity')} Diukur langsung</span>
            <button type="button" class="btn btn-ghost btn-sm" data-exp-action="rerun-latency" ${exp.latencyLoading || !latency ? 'disabled' : ''}>${icon('rotate')} <span>${exp.latencyLoading ? 'Mengukur…' : 'Ukur ulang'}</span></button>
          </div>
        </div>
        ${latencyHtml}
      </section>
      <div class="exp-grid">${experimentsMatrixHTML(matrix)}${experimentsAblationHTML(ev)}</div>
      <div class="exp-grid even">${experimentsBenfordHTML(s, ev)}${experimentsTypesHTML(ev)}</div>`;
    observeCharts(el);
  }

  function bindChartTooltip() {
    const tip = $('#chartTooltip');
    if (!tip) return;
    const hide = () => { tip.hidden = true; };
    document.addEventListener('pointermove', (e) => {
      if (e.pointerType === 'touch') { hide(); return; }
      const target = e.target && e.target.closest ? e.target.closest('.lc-hit, [data-tip-rows]') : null;
      if (!target) { hide(); return; }
      if (target.classList.contains('lc-hit')) {
        const d = target.dataset;
        tip.innerHTML = `<strong>${esc(d.series)}</strong><div class="tt-row"><span>Jumlah record</span><b>${fmtNum(d.n)}</b></div><div class="tt-row"><span>Waktu</span><b>${fmtMs(d.ms)} ms</b></div>${d.series.includes('Verifikasi') ? `<div class="tt-row"><span>Langkah proof</span><b>${fmtNum(d.steps)} hash</b></div>` : ''}`;
      } else {
        const rows = String(target.dataset.tipRows || '').split('||').map((part) => {
          const [label, ...rest] = part.split('|');
          return `<div class="tt-row"><span>${esc(label)}</span><b>${esc(rest.join('|'))}</b></div>`;
        }).join('');
        tip.innerHTML = `<strong>${esc(target.dataset.tipTitle || '')}</strong>${rows}`;
      }
      tip.hidden = false;
      const pad = 14;
      let x = e.clientX + pad;
      let y = e.clientY + pad;
      const r = tip.getBoundingClientRect();
      if (x + r.width > window.innerWidth - 8) x = e.clientX - r.width - pad;
      if (y + r.height > window.innerHeight - 8) y = e.clientY - r.height - pad;
      tip.style.left = `${Math.max(8, x)}px`;
      tip.style.top = `${Math.max(8, y)}px`;
    }, { passive: true });
    document.addEventListener('pointerdown', hide, { passive: true });
    window.addEventListener('scroll', hide, { passive: true });
  }

  function experimentsMatrixHTML(matrix) {
    const scenarios = matrix.scenarios || [];
    if (matrix.available === false || !scenarios.length) {
      return `
        <section class="panel exp-panel">
          <div class="section-head"><div><h3>Matriks Uji Tamper</h3><p class="panel-sub">Sepuluh skenario perubahan data untuk menguji deteksi Merkle Root.</p></div><span class="badge-soft">Tidak tersedia</span></div>
          <div class="notice-box info">${icon('info')}<div><strong>Dataset terlalu kecil untuk matriks ini.</strong> ${esc(matrix.note || 'Matriks tamper membutuhkan minimal 10 baris data.')} Latensi dan audit AI tetap berjalan normal.</div></div>
        </section>`;
    }
    const total = matrix.total_scenarios || scenarios.length;
    const detected = matrix.detected || 0;
    const allOk = !!matrix.all_detected;
    return `
      <section class="panel exp-panel">
        <div class="section-head">
          <div><h3>Matriks Uji Tamper</h3><p class="panel-sub">Sepuluh skenario perubahan data pada salinan bersih (${fmtNum(matrix.sample_rows || 0)} baris). Setiap skenario dihitung ulang leaf-nya lalu dibandingkan dengan root yang di-anchor.</p></div>
          <span class="badge-soft ${allOk ? 'ok' : 'bad'}">${icon(allOk ? 'shield' : 'alert')}${detected}/${total} terdeteksi</span>
        </div>
        <div class="matrix-summary">${icon(allOk ? 'shield' : 'alert')}<div><strong>${allOk ? '100% skenario terdeteksi.' : `${detected} dari ${total} skenario terdeteksi.`}</strong> Satu digit, satu baris, atau satu urutan yang berubah sudah membuat Merkle Root berbeda dari anchor.</div></div>
        <div class="table-wrap">
          <table class="data-table matrix-table">
            <thead><tr><th>Kode</th><th>Skenario &amp; perubahan</th><th class="center">Root berubah</th><th class="center">Proof gagal</th><th class="center">Status</th></tr></thead>
            <tbody>${scenarios.map((sc) => `
              <tr>
                <td>${esc(sc.id)}</td>
                <td><div class="m-title">${esc(sc.title)}</div><div class="m-sub">${esc(sc.changes)}</div></td>
                <td class="center">${sc.root_changed ? 'Ya' : 'Tidak'}</td>
                <td class="center">${sc.proof_fails ? 'Ya' : 'Tidak'}</td>
                <td class="center"><span class="detect-mark" style="${sc.detected ? '' : 'background:var(--bad-soft);color:var(--bad)'}">${icon(sc.detected ? 'check' : 'x-circle')}${sc.detected ? 'Terdeteksi' : 'Lolos'}</span></td>
              </tr>`).join('')}</tbody>
          </table>
        </div>
        <div class="exp-note">${esc(matrix.note || '')}</div>
      </section>`;
  }

  function experimentsAblationHTML(ev) {
    if (!ev.has_ground_truth) {
      return `
        <section class="panel exp-panel">
          <div class="section-head"><div><h3>Evaluasi AI Watchdog</h3><p class="panel-sub">Perbandingan Benford saja, Isolation Forest saja, dan model hibrida.</p></div></div>
          <div class="notice-box">${icon('info')}<div><strong>Dataset ini tidak memiliki label ground truth.</strong> Ablation study hanya tersedia untuk dataset sintetis yang dibuat lewat tombol <em>Generate Data</em>. Audit AI, matriks tamper, dan benchmark latensi tetap berjalan pada data unggahan Anda.</div></div>
        </section>`;
    }
    const cards = (ev.ablation || []).map((a, i) => {
      const m = a.metrics || {};
      const c = a.confusion || {};
      const best = a.key === 'hybrid';
      return `
        <div class="ablation-card ${best ? 'best' : ''}" style="--d:${i}">
          <div class="ablation-head">
            <div class="ablation-name"><strong>${esc(a.label)}</strong><small>${esc(a.description)}</small></div>
            <div class="ablation-f1"><span>F1-score</span><strong>${fmtDec(m.f1, 2)}</strong></div>
          </div>
          <div class="ablation-bars">
            <div class="ab-bar prec"><span>Presisi <b>${fmtDec(m.precision, 2)}</b></span><div class="ab-track"><i style="width:${Math.round((m.precision || 0) * 100)}%"></i></div></div>
            <div class="ab-bar rec"><span>Recall <b>${fmtDec(m.recall, 2)}</b></span><div class="ab-track"><i style="width:${Math.round((m.recall || 0) * 100)}%"></i></div></div>
            <div class="ab-bar f1"><span>F1 <b>${fmtDec(m.f1, 2)}</b></span><div class="ab-track"><i style="width:${Math.round((m.f1 || 0) * 100)}%"></i></div></div>
          </div>
          <div class="ablation-conf"><span>TP <b>${c.tp}</b></span><span>FP <b>${c.fp}</b></span><span>FN <b>${c.fn}</b></span><span>TN <b>${fmtNum(c.tn)}</b></span></div>
        </div>`;
    }).join('');
    return `
      <section class="panel exp-panel">
        <div class="section-head">
          <div><h3>Evaluasi AI Watchdog</h3><p class="panel-sub">Ablation study terhadap ${fmtNum(ev.ground_truth_count || 0)} anomali terkontrol dari ${fmtNum(ev.total || 0)} record sintetis. Ground truth tidak pernah dibaca oleh detektor.</p></div>
          <span class="badge-soft">${icon('flask')} ${fmtNum(ev.ground_truth_count || 0)} anomali</span>
        </div>
        <div class="ablation-grid chart-reveal">${cards}</div>
        <div class="exp-note">Kelas positif = anomali. Presisi = TP/(TP+FP), recall = TP/(TP+FN), F1 = rata-rata harmonik keduanya. Hybrid menggabungkan Benford, Isolation Forest, dan aturan audit.</div>
      </section>`;
  }

  function experimentsBenfordHTML(s, ev) {
    const split = ev.benford_split || s.benford_split;
    if (split && split.normal && split.manipulasi) {
      const normal = split.normal, manip = split.manipulasi;
      const digits = normal.digits.map((d, i) => ({
        digit: d.digit, expected_pct: d.expected_pct, normal_pct: d.observed_pct, manip_pct: manip.digits[i].observed_pct,
      }));
      const maxPct = Math.max(...digits.map((d) => Math.max(d.normal_pct, d.manip_pct, d.expected_pct)), 1);
      const top = Math.ceil(maxPct / 10) * 10;
      return `
        <section class="panel exp-panel">
          <div class="section-head">
            <div><h3>Benford: Data Normal vs Manipulasi</h3><p class="panel-sub">Digit pertama nominal. Data normal mengikuti Hukum Benford; anomali mark-up sengaja ditumpuk di digit 8–9 sehingga distribusinya menyimpang.</p></div>
            <span class="badge-soft ${normal.conforms && !manip.conforms ? 'ok' : ''}">p normal ${fmtP(normal.p_value)} · p manip ${fmtP(manip.p_value)}</span>
          </div>
          <div class="bf-chart chart-reveal">${benfordBarsHTML(digits, top, 'split')}</div>
          <div class="bf-legend"><span><i class="bf-swatch normal"></i>Normal (n=${fmtNum(normal.n)})</span><span><i class="bf-swatch manip"></i>Manipulasi (n=${fmtNum(manip.n)})</span><span><i class="bf-swatch expected"></i>Ekspektasi Benford</span></div>
          <div class="bf-foot"><strong>Data normal:</strong> p = ${fmtP(normal.p_value)} (${normal.conforms ? 'konform' : 'menyimpang'}) · χ² = ${fmtDec(normal.chi_square, 2)}. <strong>Data manipulasi:</strong> p = ${fmtP(manip.p_value)} · χ² = ${fmtDec(manip.chi_square, 2)}. Perbedaan inilah yang ditangkap uji Benford.</div>
        </section>`;
    }
    const b = s.benford;
    if (!b) return `<section class="panel exp-panel"><div class="panel-loading">Data Benford belum tersedia.</div></section>`;
    const maxPct = Math.max(...b.digits.map((d) => Math.max(d.observed_pct, d.expected_pct)), 1);
    const top = Math.max(32, Math.ceil(maxPct / 5) * 5);
    return `
      <section class="panel exp-panel">
        <div class="section-head">
          <div><h3>Distribusi Digit Pertama</h3><p class="panel-sub">Observasi dataset ini terhadap ekspektasi Hukum Benford. Dataset unggahan tidak memiliki label normal/manipulasi.</p></div>
          <span class="badge-soft ${b.conforms ? 'ok' : 'bad'}">${b.conforms ? 'Konform' : 'Menyimpang'}</span>
        </div>
        <div class="bf-chart chart-reveal">${benfordBarsHTML(b.digits, top, 'single')}</div>
        <div class="bf-legend"><span><i class="bf-swatch observed"></i>Observasi (n=${fmtNum(b.n)})</span><span><i class="bf-swatch expected"></i>Ekspektasi Benford</span></div>
        <div class="bf-foot">χ² = ${fmtDec(b.chi_square, 2)} · p-value = ${fmtP(b.p_value)} (α = 0,05) · df = ${b.dof || 8}.</div>
      </section>`;
  }

  function experimentsTypesHTML(ev) {
    if (!ev.has_ground_truth) {
      return `
        <section class="panel exp-panel">
          <div class="section-head"><div><h3>Recall per Jenis Anomali</h3><p class="panel-sub">Berapa persen setiap jenis anomali terkontrol yang berhasil ditandai.</p></div></div>
          <div class="notice-box info">${icon('info')}<div>Evaluasi per jenis anomali membutuhkan label ground truth dari dataset sintetis. Jalankan <em>Generate Data</em> untuk melihat rinciannya.</div></div>
        </section>`;
    }
    const types = ev.anomaly_types || [];
    const rows = types.map((t, i) => `
      <div class="type-row" style="--d:${i}">
        <div class="type-head"><strong>${esc(t.label)}</strong><span><b>${t.detected}/${t.total}</b> · ${fmtDec(t.recall * 100, 0)}%</span></div>
        <div class="type-track"><i style="width:${Math.round(t.recall * 100)}%"></i></div>
      </div>`).join('');
    return `
      <section class="panel exp-panel">
        <div class="section-head">
          <div><h3>Recall per Jenis Anomali</h3><p class="panel-sub">Berapa persen setiap jenis anomali terkontrol yang berhasil ditandai oleh skor hibrida (risiko Sedang atau Kritis).</p></div>
          <span class="badge-soft ok">${icon('check')} Hibrida</span>
        </div>
        <div class="type-list chart-reveal">${rows || '<div class="notice-box info">Tidak ada anomali terkontrol pada dataset ini.</div>'}</div>
        <div class="exp-note">Mark-up, duplikasi, input tengah malam, dan nominal bulat besar masing-masing memiliki sinyal aturan audit; Isolation Forest dan Benford membantu menangkap variasi yang belum terdaftar.</div>
      </section>`;
  }

  /* ------------------------------------------------------------------------
     Modals
     ------------------------------------------------------------------------ */
  function openModal(id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.hidden = false;
    document.body.classList.add('modal-open');
    const focusable = el.querySelector('input:not([type="file"]):not([type="hidden"]), select, textarea, button.btn-primary');
    if (focusable) setTimeout(() => { try { focusable.focus({ preventScroll: true }); } catch (err) { /* ignore */ } }, 40);
  }
  function closeModal(id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.hidden = true;
    if (!document.querySelector('.modal-backdrop:not([hidden])')) document.body.classList.remove('modal-open');
  }
  function showModalError(id, msg) {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = msg;
    el.hidden = false;
  }
  function hideModalError(id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.hidden = true;
    el.textContent = '';
  }
  function fmtFileSize(bytes) {
    if (bytes >= 1024 * 1024) return `${fmtDec(bytes / (1024 * 1024), 2)} MB`;
    if (bytes >= 1024) return `${fmtDec(bytes / 1024, 1)} KB`;
    return `${bytes} B`;
  }

  let importSeq = 0;

  function openImportModal() {
    if (state.config.demo_mode === false) {
      toast('Mode demo nonaktif di server. Impor data dikunci.', 'info', 3600);
      return;
    }
    state.pendingFile = null;
    state.pendingText = '';
    state.pendingPreview = null;
    importSeq += 1;
    const input = $('#fileInput');
    if (input) input.value = '';
    $('#dropzone').classList.remove('has-file', 'dragover');
    $('#dropzoneTitle').textContent = 'Tarik file CSV ke sini, atau klik untuk memilih';
    $('#dropzoneSub').textContent = 'Maksimal 8 MB dan 25.000 baris · pemisah koma, titik koma, atau tab';
    $('#dropzoneFile').hidden = true;
    $('#dropzoneFile').innerHTML = '';
    const preview = $('#importPreview');
    if (preview) { preview.hidden = true; preview.innerHTML = ''; }
    $('#importSubmit').disabled = true;
    hideModalError('importError');
    openModal('importModal');
  }

  async function handleImportFile(file) {
    if (!file) return;
    hideModalError('importError');
    const preview = $('#importPreview');
    const name = file.name || 'dataset.csv';
    if (!/\.(csv|txt)$/i.test(name)) {
      state.pendingFile = null;
      state.pendingPreview = null;
      showModalError('importError', 'Format file harus .csv atau .txt.');
      return;
    }
    if (file.size > 8 * 1024 * 1024) {
      state.pendingFile = null;
      state.pendingPreview = null;
      showModalError('importError', 'Ukuran file melebihi batas 8 MB.');
      return;
    }
    state.pendingFile = file;
    state.pendingPreview = null;
    $('#dropzone').classList.add('has-file');
    $('#dropzoneTitle').textContent = 'File siap diproses';
    $('#dropzoneSub').textContent = 'Klik atau tarik file lain untuk mengganti pilihan.';
    $('#dropzoneFile').hidden = false;
    $('#dropzoneFile').innerHTML = `${icon('file')}<span>${esc(name)} · ${fmtFileSize(file.size)}</span>`;
    $('#importSubmit').disabled = true;
    if (preview) {
      preview.hidden = false;
      preview.innerHTML = '<div class="panel-loading"><span class="spinner"></span> Membaca dan memvalidasi CSV…</div>';
    }
    try {
      const text = await file.text();
      if (state.pendingFile !== file) return;
      state.pendingText = text;
      await refreshImportPreview(null);
    } catch (err) {
      if (preview) { preview.hidden = true; preview.innerHTML = ''; }
      showModalError('importError', err.message || 'Gagal membaca file CSV.');
    }
  }

  function currentImportMapping() {
    const mapping = {};
    $$('#importPreview select[data-map-field]').forEach((sel) => {
      if (sel.value !== '') mapping[sel.dataset.mapField] = Number(sel.value);
    });
    return mapping;
  }

  function renderImportPreview(data) {
    const preview = $('#importPreview');
    const submit = $('#importSubmit');
    if (!preview) return;
    const fields = ['id', 'village', 'district', 'category', 'recipient', 'channel', 'amount', 'submitted_at'];
    const optionsFor = (col) => `<option value="">— tidak dipakai —</option>` + (data.header_options || []).map((o) =>
      `<option value="${o.index}" ${col && col.index === o.index ? 'selected' : ''}>${esc(o.label)}</option>`
    ).join('');
    const mappingHtml = fields.map((field) => {
      const col = (data.columns || []).find((c) => c.field === field) || null;
      return `<label class="map-field"><span>${esc(FIELD_LABELS[field] || field)}${col && col.required ? ' <b>*</b>' : ''}</span><select data-map-field="${field}" aria-label="Kolom untuk ${esc(FIELD_LABELS[field] || field)}">${optionsFor(col)}</select></label>`;
    }).join('');
    const missing = data.missing_required || [];
    const errors = data.errors || [];
    const summary = `
      <div class="preview-summary">
        <span><strong>${fmtNum(data.total_rows || 0)}</strong> baris data</span>
        <span><strong>${fmtNum(data.valid_count || 0)}</strong> valid</span>
        <span class="err ${errors.length ? 'has' : ''}"><strong>${fmtNum(data.error_count || 0)}</strong> bermasalah</span>
        <span class="tag">${data.delimiter === ';' ? 'Pemisah titik koma' : data.delimiter === '\t' ? 'Pemisah tab' : 'Pemisah koma'}</span>
      </div>`;
    const sampleHtml = (data.sample || []).length ? `
      <div class="preview-table-wrap">
        <table class="preview-table">
          <thead><tr><th>ID</th><th>Desa</th><th>Kategori</th><th>Penerima</th><th class="num">Nominal</th><th>Waktu</th></tr></thead>
          <tbody>${data.sample.map((r) => `<tr><td class="mono">${esc(r.id)}</td><td>${esc(r.village)}</td><td>${esc(r.category)}</td><td>${esc(r.recipient)}</td><td class="num">${esc(fmtRp(r.amount))}</td><td>${esc(fmtDateTime(r.submitted_at))}</td></tr>`).join('')}</tbody>
        </table>
      </div>` : '';
    const errorHtml = errors.length ? `<ul class="preview-errors">${errors.slice(0, 5).map((e) => `<li>Baris ${fmtNum(e.line)}: ${esc(e.message)}</li>`).join('')}</ul>${data.error_count > 5 ? `<div class="exp-note">Dan ${fmtNum(data.error_count - 5)} baris bermasalah lainnya.</div>` : ''}` : '';
    const missingHtml = missing.length ? `<div class="notice-box">${icon('alert')}<div><strong>Kolom wajib belum dipetakan:</strong> ${esc(missing.join(', '))}.</div></div>` : '';
    preview.innerHTML = `
      <div class="preview-head"><strong>Pratinjau &amp; pemetaan kolom</strong><span class="badge-soft">${data.valid ? 'Siap diimpor' : 'Perlu diperbaiki'}</span></div>
      <div class="map-grid">${mappingHtml}</div>
      ${summary}${missingHtml}${errorHtml}${sampleHtml}
      <div class="exp-note">Ubah pemetaan bila ada kolom yang belum tepat. Data belum berubah sampai tombol Proses &amp; Anchor ditekan.</div>`;
    preview.hidden = false;
    submit.disabled = !data.valid;
    if (missing.length) showModalError('importError', 'Kolom wajib belum dipetakan: ' + missing.join(', ') + '.');
    else if (errors.length) showModalError('importError', `Ditemukan ${fmtNum(data.error_count)} baris bermasalah. Perbaiki file atau pemetaan.`);
    else hideModalError('importError');
  }

  async function refreshImportPreview(mapping) {
    if (!state.pendingText) return;
    const seq = ++importSeq;
    const preview = $('#importPreview');
    const submit = $('#importSubmit');
    submit.disabled = true;
    try {
      const body = { csv_text: state.pendingText };
      if (mapping) body.mapping = mapping;
      const data = await api('/api/import/preview', { method: 'POST', body });
      if (seq !== importSeq) return;
      state.pendingPreview = data;
      renderImportPreview(data);
    } catch (err) {
      if (seq !== importSeq) return;
      state.pendingPreview = null;
      if (preview) { preview.hidden = true; preview.innerHTML = ''; }
      submit.disabled = true;
      showModalError('importError', err.message);
    }
  }

  async function submitImport() {
    if (!state.pendingFile) return;
    if (!state.pendingPreview || !state.pendingPreview.valid) {
      showModalError('importError', 'Perbaiki pemetaan atau baris bermasalah sebelum mengimpor.');
      return;
    }
    const btn = $('#importSubmit');
    hideModalError('importError');
    setBtnLoading(btn, true, `${icon('zap')} Mengaudit &amp; mengunci…`);
    try {
      const text = state.pendingText || await state.pendingFile.text();
      const res = await api('/api/dataset/upload', {
        method: 'POST',
        body: { filename: state.pendingFile.name, csv_text: text, mapping: currentImportMapping() },
      });
      setBtnLoading(btn, false);
      closeModal('importModal');
      resetAfterReplace(res.overview, { tab: 'audit' });
      toast(res.message || 'Dataset berhasil diimpor dan di-anchor.', 'success', 5200);
    } catch (err) {
      setBtnLoading(btn, false);
      btn.disabled = !(state.pendingPreview && state.pendingPreview.valid);
      showModalError('importError', err.message);
    }
  }

  function openGenerateModal() {
    if (state.config.demo_mode === false) {
      toast('Mode demo nonaktif di server. Generate data dikunci.', 'info', 3600);
      return;
    }
    hideModalError('generateError');
    const ds = state.overview && state.overview.dataset;
    const sel = $('#genSize');
    if (ds && ds.is_synthetic && [...sel.options].some((o) => Number(o.value) === Number(ds.size))) sel.value = String(ds.size);
    if (ds && ds.is_synthetic && ds.seed != null) $('#genSeed').value = ds.seed;
    if (ds && ds.is_synthetic && ds.injection_rate != null) $('#genRate').value = Math.round(Number(ds.injection_rate) * 100);
    $('#genRateValue').textContent = `${$('#genRate').value}%`;
    openModal('generateModal');
  }

  async function submitGenerate() {
    const btn = $('#generateSubmit');
    hideModalError('generateError');
    const size = Number($('#genSize').value);
    const seedRaw = Number($('#genSeed').value);
    const seed = Number.isFinite(seedRaw) ? Math.max(0, Math.min(2147483647, Math.floor(seedRaw))) : 42;
    const rate = Number($('#genRate').value) / 100;
    setBtnLoading(btn, true, `${icon('sparkles')} Mengaudit &amp; mengunci…`);
    try {
      const res = await api('/api/dataset/generate', { method: 'POST', body: { size, seed, injection_rate: rate } });
      setBtnLoading(btn, false);
      closeModal('generateModal');
      resetAfterReplace(res.overview, { tab: 'audit' });
      toast(res.message || 'Dataset sintetis berhasil dibuat.', 'success', 4800);
    } catch (err) {
      setBtnLoading(btn, false);
      showModalError('generateError', err.message);
    }
  }

  /* ------------------------------------------------------------------------
     Command palette & scroll-to-top
     ------------------------------------------------------------------------ */
  function commandItems() {
    return [
      { id: 'go-audit', group: 'Navigasi', label: 'Buka Audit AI', hint: 'Lapisan 1', icon: 'audit', keywords: 'tabel transaksi benford risiko', run: () => switchTab('audit') },
      { id: 'go-merkle', group: 'Navigasi', label: 'Buka Merkle Inspector', hint: 'Lapisan 2', icon: 'tree', keywords: 'merkle proof root hash', run: () => switchTab('merkle') },
      { id: 'go-verify', group: 'Navigasi', label: 'Buka Verifier Publik', hint: 'Lapisan 3', icon: 'verify', keywords: 'verifikasi publik valid dimanipulasi', run: () => switchTab('verify') },
      { id: 'go-exp', group: 'Navigasi', label: 'Buka Bukti & Eksperimen', hint: 'Validasi', icon: 'flask', keywords: 'latensi benchmark tamper ablation', run: () => switchTab('experiments') },
      { id: 'focus-search', group: 'Aksi', label: 'Cari transaksi di tabel', hint: '/', icon: 'search', keywords: 'filter cari cari transaksi', run: () => { switchTab('audit'); setTimeout(() => { const s = $('#txSearch'); if (s) { s.focus(); s.scrollIntoView({ block: 'center', behavior: 'smooth' }); } }, 110); } },
      { id: 'verify-sample', group: 'Aksi', label: 'Verifikasi record contoh', hint: 'Otomatis', icon: 'shield', keywords: 'contoh sampel verify publik', run: async () => { switchTab('verify'); await pickVerifySample(); if ($('#verifyRecordId').value.trim()) await runVerify(); } },
      { id: 'export-csv', group: 'Aksi', label: 'Ekspor hasil audit ke CSV', hint: 'Unduh', icon: 'download', keywords: 'export csv unduh laporan excel', run: exportAuditCsv },
      { id: 'download-report', group: 'Aksi', label: 'Unduh laporan audit (HTML)', hint: 'Siap cetak', icon: 'file', keywords: 'laporan report html cetak bagikan', run: downloadAuditReport },
      { id: 'offline-verify', group: 'Aksi', label: 'Verifikasi proof JSON luring', hint: 'Web Crypto', icon: 'lock', keywords: 'offline luring verifikasi lokal proof json', run: () => openOfflineModal() },
      { id: 'anchor-receipt', group: 'Aksi', label: 'Unduh receipt anchor', hint: 'Root + waktu', icon: 'shield', keywords: 'anchor receipt root bukti simpan independen', run: downloadAnchorReceipt },
      { id: 'copy-root', group: 'Aksi', label: 'Salin Merkle Root', hint: 'SHA-256', icon: 'copy', keywords: 'anchor root hash salin', run: () => { const root = state.overview && state.overview.anchor && state.overview.anchor.root; if (root) copyText(root, 'Merkle Root disalin.'); else toast('Merkle Root belum tersedia.', 'info'); } },
      { id: 'rerun-latency', group: 'Aksi', label: 'Ukur ulang benchmark latensi', hint: '100.000 record', icon: 'rotate', keywords: 'benchmark ulang latensi eksperimen', run: () => { switchTab('experiments'); if (state.exp.summary && !state.exp.latencyLoading) loadLatency(true); else if (!state.exp.loaded && !state.exp.loading) loadExperiments(); } },
      { id: 'generate', group: 'Dataset', label: 'Generate data sintetis', hint: 'Seed & anomali', icon: 'sparkles', keywords: 'buat data sintetis demo seed', run: () => { if (state.config.demo_mode === false) { toast('Mode demo nonaktif di server. Generate data dikunci.', 'info', 3600); return; } openGenerateModal(); } },
      { id: 'import', group: 'Dataset', label: 'Impor data publik CSV', hint: 'Upload', icon: 'upload', keywords: 'unggah upload csv data publik', run: () => { if (state.config.demo_mode === false) { toast('Mode demo nonaktif di server. Impor data dikunci.', 'info', 3600); return; } openImportModal(); } },
      { id: 'fx-toggle', group: 'Tampilan', label: 'Ubah mode hemat efek kaca', hint: 'Blur & animasi', icon: 'eye', keywords: 'aksesibilitas kontras blur animasi hemat efek', run: toggleFx },
      { id: 'tour', group: 'Tampilan', label: 'Mulai tur demo 60 detik', hint: 'Panduan', icon: 'play', keywords: 'tur tour panduan demo mulai', run: startTour },
      { id: 'scroll-top', group: 'Tampilan', label: 'Kembali ke atas', hint: 'Atas', icon: 'arrow-up', keywords: 'scroll atas top', run: () => window.scrollTo({ top: 0, behavior: 'smooth' }) },
    ];
  }

  let cmdMatches = [];
  let cmdIndex = 0;

  function renderCommandList(query = '') {
    const q = query.trim().toLowerCase();
    const all = commandItems();
    cmdMatches = q ? all.filter((c) => `${c.label} ${c.keywords || ''} ${c.group}`.toLowerCase().includes(q)) : all;
    cmdIndex = 0;
    const list = $('#cmdList');
    if (!list) return;
    const brand = $('.cmd-foot-brand');
    if (brand) brand.textContent = q ? `${cmdMatches.length} hasil` : 'VERISAKA Command';
    if (!cmdMatches.length) {
      list.innerHTML = `<div class="cmd-empty">${icon('search')}<span>Tidak ada perintah yang cocok dengan “${esc(query.trim())}”.</span></div>`;
      return;
    }
    let lastGroup = '';
    list.innerHTML = cmdMatches.map((c, i) => {
      const head = c.group !== lastGroup ? `<div class="cmd-group">${esc(c.group)}</div>` : '';
      lastGroup = c.group;
      return `${head}<button type="button" class="cmd-item ${i === 0 ? 'active' : ''}" data-cmd-index="${i}" role="option" aria-selected="${i === 0}">
        <span class="cmd-item-icon">${icon(c.icon)}</span>
        <span class="cmd-item-label">${esc(c.label)}</span>
        ${c.hint ? `<span class="cmd-item-hint">${esc(c.hint)}</span>` : ''}
        <span class="cmd-item-go">${icon('arrow-right')}</span>
      </button>`;
    }).join('');
  }

  function moveCommand(delta) {
    if (!cmdMatches.length) return;
    cmdIndex = (cmdIndex + delta + cmdMatches.length) % cmdMatches.length;
    $$('.cmd-item', $('#cmdList')).forEach((el) => {
      const active = Number(el.dataset.cmdIndex) === cmdIndex;
      el.classList.toggle('active', active);
      el.setAttribute('aria-selected', String(active));
      if (active) el.scrollIntoView({ block: 'nearest' });
    });
  }

  function runCommand(index) {
    const item = cmdMatches[index];
    if (!item) return;
    closeModal('commandModal');
    setTimeout(() => {
      try {
        const result = item.run();
        if (result && typeof result.catch === 'function') result.catch((err) => toast(err.message || 'Perintah gagal dijalankan.', 'error'));
      } catch (err) {
        toast(err.message || 'Perintah gagal dijalankan.', 'error');
      }
    }, 0);
  }

  function openCommandPalette() {
    $$('.modal-backdrop').forEach((m) => { if (m.id !== 'commandModal' && !m.hidden) closeModal(m.id); });
    closeSidebar();
    const input = $('#cmdInput');
    if (input) input.value = '';
    renderCommandList('');
    openModal('commandModal');
    setTimeout(() => { if (input) input.focus(); }, 50);
  }

  function initScrollTop() {
    const btn = $('#scrollTopBtn');
    if (!btn) return;
    const update = () => {
      const doc = document.documentElement;
      const y = window.scrollY || doc.scrollTop || 0;
      const max = doc.scrollHeight - window.innerHeight;
      const progress = max > 0 ? Math.min(1, Math.max(0, y / max)) : 0;
      btn.style.setProperty('--p', progress.toFixed(4));
      btn.classList.toggle('show', y > 300);
    };
    let ticking = false;
    window.addEventListener('scroll', () => {
      if (ticking) return;
      ticking = true;
      requestAnimationFrame(() => { update(); ticking = false; });
    }, { passive: true });
    window.addEventListener('resize', update);
    btn.addEventListener('click', () => window.scrollTo({ top: 0, behavior: 'smooth' }));
    update();
  }

  /* ------------------------------------------------------------------------
     Local verification, offline proof, reports, simulator, reviews & tour
     ------------------------------------------------------------------------ */
  function proofRecord(rec) {
    const r = rec || {};
    return {
      id: String(r.id || ''), village: String(r.village || ''), district: String(r.district || ''),
      category: String(r.category || ''), recipient: String(r.recipient || ''), channel: String(r.channel || ''),
      amount: Number(r.amount) || 0, submitted_at: String(r.submitted_at || ''),
    };
  }

  function proofBundleFromVerify(r) {
    return {
      type: 'verisaka-proof', version: 1, record_id: r.record_id, status: r.status,
      record: proofRecord(r.record), prev_chain: r.prev_chain, proof: r.proof || [],
      anchor_root: r.anchor_root, anchored_at: r.anchored_at,
      leaf_current: r.current_leaf, leaf_committed: r.committed_leaf,
      hash_provided: r.hash_provided, hash_matches: r.hash_matches, proof_valid: r.proof_valid,
      complexity: r.complexity, verification_ms: r.verification_ms, checked_at: r.checked_at,
    };
  }

  function proofBundleFromInspector(p) {
    return {
      type: 'verisaka-proof', version: 1, record_id: p.record && p.record.id,
      record: proofRecord(p.record), index: p.index, row_count: p.row_count, canonical: p.canonical,
      prev_chain: p.prev_chain, proof: p.proof || [], anchor_root: p.anchor_root, anchored_at: p.anchored_at,
      leaf_current: p.current_leaf, leaf_committed: p.committed_leaf, proof_valid: p.proof_valid,
    };
  }

  function downloadBlob(filename, content, mime = 'application/json') {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.rel = 'noopener';
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { a.remove(); URL.revokeObjectURL(url); }, 1500);
  }

  function downloadJson(filename, data, okMessage = 'File JSON diunduh.') {
    downloadBlob(filename, typeof data === 'string' ? data : JSON.stringify(data, null, 2), 'application/json');
    if (okMessage) toast(okMessage, 'success', 3200);
  }

  function canonicalRecord(rec) {
    const r = proofRecord(rec);
    return JSON.stringify({
      id: r.id, village: r.village, district: r.district, category: r.category,
      recipient: r.recipient, channel: r.channel, amount: r.amount, submitted_at: r.submitted_at,
    });
  }

  async function sha256Hex(text) {
    if (!(window.crypto && window.crypto.subtle)) throw new Error('Web Crypto tidak tersedia di browser ini.');
    const buf = await window.crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  async function verifyProofLocally(input) {
    const t0 = performance.now();
    const rec = input.record;
    if (!rec) throw new Error('Proof tidak memuat data record.');
    const proof = Array.isArray(input.proof) ? input.proof : [];
    const anchorRoot = String(input.expected_root || input.anchor_root || '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(anchorRoot)) throw new Error('Anchor root tidak ada di proof. Isi root 64 karakter dari receipt anchor.');
    const canonical = canonicalRecord(rec);
    const recordHash = await sha256Hex(canonical);
    const prevChain = String(input.prev_chain || (input.index === 0 ? 'GENESIS' : '')).trim();
    if (!prevChain) throw new Error('Proof tidak memuat prev_chain.');
    const leaf = await sha256Hex(`${prevChain}|${recordHash}`);
    let current = leaf;
    for (const step of proof) {
      const sibling = String(step.hash || '').trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(sibling)) throw new Error('Hash sibling tidak valid di proof.');
      current = step.position === 'left' ? await sha256Hex(sibling + current) : await sha256Hex(current + sibling);
    }
    return {
      valid: current === anchorRoot, root: current, leaf, record_hash: recordHash, canonical,
      ms: performance.now() - t0, steps: proof.length, anchor_root: anchorRoot,
    };
  }

  function openOfflineModal(prefill = null) {
    hideModalError('offlineError');
    const res = $('#offlineResult');
    if (res) { res.hidden = true; res.innerHTML = ''; }
    const ta = $('#offlineJson');
    if (prefill) ta.value = typeof prefill === 'string' ? prefill : JSON.stringify(prefill, null, 2);
    openModal('offlineModal');
  }

  async function runOfflineVerify() {
    hideModalError('offlineError');
    const resEl = $('#offlineResult');
    const btn = $('#offlineVerifyBtn');
    let parsed;
    try {
      parsed = JSON.parse($('#offlineJson').value.trim());
    } catch (err) {
      showModalError('offlineError', 'JSON tidak valid. Tempel bukti JSON lengkap dari Inspector atau Verifier.');
      return;
    }
    const expectedRoot = $('#offlineRoot').value.trim().toLowerCase();
    setBtnLoading(btn, true, `${icon('lock')} Menghitung…`);
    try {
      const result = await verifyProofLocally({
        record: parsed.record, prev_chain: parsed.prev_chain, proof: parsed.proof,
        anchor_root: parsed.anchor_root, expected_root: expectedRoot || parsed.anchor_root,
      });
      resEl.hidden = false;
      resEl.innerHTML = `
        <div class="offline-verdict ${result.valid ? 'ok' : 'bad'}">
          ${icon(result.valid ? 'shield' : 'alert')}
          <div><strong>${result.valid ? 'VALID' : 'DIMANIPULASI'}</strong><span>${result.valid ? 'Bukti cocok dengan root yang diperiksa.' : 'Proof tidak menghasilkan root yang diperiksa.'}</span></div>
        </div>
        <div class="offline-meta">
          <div><span>Record</span><strong class="mono">${esc(parsed.record_id || (parsed.record && parsed.record.id) || '—')}</strong></div>
          <div><span>Root hasil hitung</span><code>${esc(result.root)}</code></div>
          <div><span>Root pembanding</span><code>${esc(result.anchor_root)}</code></div>
          <div><span>Waktu hitung</span><strong>${fmtMs(result.ms)} ms · ${fmtNum(result.steps)} langkah</strong></div>
        </div>
        <div class="exp-note">Dihitung di browser dengan Web Crypto. ${expectedRoot ? 'Pembanding memakai root yang Anda tempel.' : 'Pembanding memakai anchor_root dari file proof; tempel root dari receipt anchor untuk pemeriksaan independen.'}</div>`;
      toast(result.valid ? 'Proof valid secara lokal.' : 'Proof tidak cocok secara lokal.', result.valid ? 'success' : 'error', 3000);
    } catch (err) {
      resEl.hidden = true;
      showModalError('offlineError', err.message);
    } finally {
      setBtnLoading(btn, false);
    }
  }

  function copyVerifyLink(recordId) {
    const v = state.verify.version ? `&v=${encodeURIComponent(state.verify.version)}` : '';
    const url = `${location.origin}${location.pathname}?record=${encodeURIComponent(recordId)}${v}`;
    copyText(url, 'Tautan verifikasi disalin.');
  }

  async function downloadAnchorReceipt() {
    try {
      const receipt = await api('/api/anchor/receipt');
      downloadJson(`verisaka_anchor_receipt_${receipt.root.slice(0, 8)}.json`, receipt, 'Receipt anchor diunduh. Simpan di luar server.');
    } catch (err) {
      toast(err.message, 'error', 5200);
    }
  }

  async function downloadBulletin() {
    try {
      const data = await api('/api/anchor/bulletin?limit=500');
      downloadJson('verisaka_buletin_anchor.json', data, 'Buletin anchor diunduh. File ini adalah log publik append-only.');
    } catch (err) {
      toast(err.message, 'error', 5200);
    }
  }

  async function verifyBulletin() {
    try {
      const res = await api('/api/anchor/bulletin/verify');
      if (res.valid) toast(`Buletin valid: ${fmtNum(res.entries)} entri, tanda tangan dan rantai root cocok.`, 'success', 3600);
      else toast(`Buletin bermasalah: ${(res.issues || [])[0] ? res.issues[0].reason : 'tanda tangan tidak cocok.'}`, 'error', 5600);
    } catch (err) {
      toast(err.message, 'error', 5200);
    }
  }

  /* Threshold simulator */
  function renderSimulator() {
    const el = $('#simResults');
    if (!el) return;
    const s = state.sim;
    if (s.error) {
      el.innerHTML = `<div class="notice-box">${icon('alert')}<div><strong>Simulasi gagal.</strong> ${esc(s.error)}</div></div>`;
      return;
    }
    if (!s.data) {
      el.innerHTML = '<div class="panel-loading"><span class="spinner"></span> Menghitung simulasi ambang…</div>';
      return;
    }
    const d = s.data;
    const c = d.counts || {};
    const m = d.metrics;
    const delta = Number(d.delta_flagged) || 0;
    const deltaText = delta === 0 ? 'tetap dari ambang 75 / 50' : `${delta > 0 ? '+' : ''}${fmtNum(delta)} record ditandai`;
    el.innerHTML = `
      <div class="sim-cards">
        <div class="sim-card kritis"><span>Kritis <small>skor ≥ ${fmtNum(Math.round(d.critical))}</small></span><strong>${fmtNum(c.Kritis || 0)}</strong><em>${fmtRpShort((d.amounts && d.amounts.Kritis) || 0)}</em></div>
        <div class="sim-card sedang"><span>Sedang <small>${fmtNum(Math.round(d.medium))}–${fmtNum(Math.round(d.critical) - 1)}</small></span><strong>${fmtNum(c.Sedang || 0)}</strong><em>${fmtRpShort((d.amounts && d.amounts.Sedang) || 0)}</em></div>
        <div class="sim-card rendah"><span>Rendah <small>&lt; ${fmtNum(Math.round(d.medium))}</small></span><strong>${fmtNum(c.Rendah || 0)}</strong><em>${fmtRpShort((d.amounts && d.amounts.Rendah) || 0)}</em></div>
      </div>
      <div class="sim-summary"><span>Ditandai AI: <strong>${fmtNum(d.flagged || 0)} record</strong> (${fmtDec(d.flagged_pct || 0, 1)}%) · ${fmtRpShort(d.flagged_amount || 0)}</span><span class="sim-delta ${delta > 0 ? 'up' : delta < 0 ? 'down' : ''}">${esc(deltaText)}</span></div>
      <div class="sim-metrics">
        ${m ? `
          <div><span>Presisi</span><strong>${fmtDec(m.precision, 2)}</strong></div>
          <div><span>Recall</span><strong>${fmtDec(m.recall, 2)}</strong></div>
          <div><span>F1</span><strong>${fmtDec(m.f1, 2)}</strong></div>
          <div><span>TP / FP / FN</span><strong>${fmtNum(m.tp)} / ${fmtNum(m.fp)} / ${fmtNum(m.fn)}</strong></div>`
        : `<div class="sim-no-gt">${icon('info')} Presisi dan recall butuh label ground truth dari dataset sintetis. Jumlah temuan tetap dihitung.</div>`}
      </div>`;
  }

  async function loadSimulator() {
    const seq = ++state.sim.seq;
    state.sim.loading = true;
    state.sim.error = null;
    if (!state.sim.data) renderSimulator();
    try {
      const params = new URLSearchParams({ critical: String(state.sim.critical), medium: String(state.sim.medium) });
      const data = await api(`/api/threshold-sim?${params.toString()}`);
      if (seq !== state.sim.seq) return;
      state.sim.data = data;
      state.sim.loading = false;
      renderSimulator();
    } catch (err) {
      if (seq !== state.sim.seq) return;
      state.sim.loading = false;
      state.sim.error = err.message;
      renderSimulator();
    }
  }

  function readSimInputs() {
    const cEl = $('#simCritical');
    const mEl = $('#simMedium');
    if (!cEl || !mEl) return;
    let c = Number(cEl.value);
    let m = Number(mEl.value);
    if (!Number.isFinite(c)) c = 75;
    if (!Number.isFinite(m)) m = 50;
    if (m >= c) {
      if (document.activeElement === mEl) c = Math.min(95, m + 1);
      else m = Math.max(10, c - 1);
    }
    state.sim.critical = c;
    state.sim.medium = m;
    cEl.value = String(c);
    mEl.value = String(m);
    const cv = $('#simCriticalVal');
    const mv = $('#simMediumVal');
    if (cv) cv.textContent = String(c);
    if (mv) mv.textContent = String(m);
  }

  /* Calibration, collusion patterns, ledger versions, monitor & batch verify */
  async function loadCalibration() {
    state.calibrationLoading = true;
    try {
      state.calibration = await api('/api/calibration');
    } catch (err) {
      state.calibration = { error: err.message };
    }
    state.calibrationLoading = false;
    renderCalibration();
  }

  function renderCalibration() {
    const el = $('#calibrationPanel');
    if (!el) return;
    const c = state.calibration;
    if (!c) {
      el.innerHTML = '<div class="panel-loading"><span class="spinner"></span> Memuat kalibrasi ambang…</div>';
      return;
    }
    if (c.error) {
      el.innerHTML = `<div class="notice-box">${icon('alert')}<div><strong>Kalibrasi gagal dimuat.</strong> ${esc(c.error)}</div></div>`;
      return;
    }
    const s = c.suggested;
    const lc = c.label_counts || {};
    const baselines = c.baselines || [];
    const baseRows = baselines.map((b) => `<tr><td><strong>${esc(b.category)}</strong></td><td class="num">${fmtRp(b.median_amount)}</td><td class="num">${fmtRp(b.p95_amount)}</td><td class="num">${fmtNum(b.flagged)} (${fmtDec(b.flagged_pct, 1)}%)</td><td class="num">${fmtDec(b.avg_risk_score, 1)}</td></tr>`).join('');
    const sourceLabel = c.source === 'review' || c.source === 'review_kecil' ? 'hasil review auditor' : c.source === 'ground_truth' ? 'ground truth dataset sintetis' : 'belum ada label';
    el.innerHTML = `
      <div class="panel-title-row">
        <div>
          <h3>Kalibrasi Ambang &amp; Model Card</h3>
          <p>Ambang disarankan dihitung dari label yang tersedia (${esc(sourceLabel)}). Baseline kategori membantu menilai apakah nominal wajar.</p>
        </div>
        ${s ? `<button type="button" class="btn btn-primary btn-sm" data-cal-action="apply" data-critical="${esc(s.critical)}" data-medium="${esc(s.medium)}">${icon('sliders')} Terapkan ${fmtNum(Math.round(s.critical))} / ${fmtNum(Math.round(s.medium))}</button>` : `<button type="button" class="btn btn-ghost btn-sm" data-cal-action="retry">${icon('rotate')} Muat ulang</button>`}
      </div>
      <div class="cal-grid">
        <div class="cal-card">
          <span class="cal-label">Label tersedia</span>
          <strong>${fmtNum(lc.positif || 0)} positif · ${fmtNum(lc.negatif || 0)} negatif</strong>
          <small>${fmtNum(c.review_log_count || 0)} aksi review tercatat di log bertanda tangan.</small>
        </div>
        <div class="cal-card">
          <span class="cal-label">Ambang sekarang</span>
          <strong>Kritis ≥ ${fmtNum(Math.round((c.current_thresholds || {}).critical || 75))} · Sedang ≥ ${fmtNum(Math.round((c.current_thresholds || {}).medium || 50))}</strong>
          <small>${fmtNum((c.current || {}).flagged || 0)} record ditandai.</small>
        </div>
        <div class="cal-card">
          <span class="cal-label">Saran kalibrasi</span>
          <strong>${s ? `Kritis ≥ ${fmtNum(Math.round(s.critical))} · Sedang ≥ ${fmtNum(Math.round(s.medium))}` : 'Belum tersedia'}</strong>
          <small>${s ? `F1 ${fmtDec(s.metrics.f1, 2)} · presisi ${fmtDec(s.metrics.precision, 2)} · recall ${fmtDec(s.metrics.recall, 2)}` : esc(c.note || '')}</small>
        </div>
      </div>
      <div class="exp-note">${esc(c.note || '')}</div>
      <div class="table-scroll-hint"><svg class="icon"><use href="#i-arrow-right"/></svg> Geser tabel baseline bila perlu</div>
      <div class="table-wrap cal-baseline-wrap">
        <table class="tx-table cal-table">
          <thead><tr><th>Kategori</th><th class="num">Median nominal</th><th class="num">P95 nominal</th><th class="num">Ditandai</th><th class="num">Rata-rata skor</th></tr></thead>
          <tbody>${baseRows || '<tr><td colspan="5">Belum ada data kategori.</td></tr>'}</tbody>
        </table>
      </div>
      <details class="cal-model-card"><summary>Lihat model card &amp; keterbatasan</summary>
        <p><strong>${esc((c.model_card || {}).name || 'Model')} v${esc((c.model_card || {}).version || '')}</strong> — ${esc((c.model_card || {}).purpose || '')}</p>
        <p><strong>Ambang awal:</strong> Kritis ≥ ${fmtNum(75)} · Sedang ≥ ${fmtNum(50)}. <strong>Keluaran:</strong> ${esc((c.model_card || {}).output || '')}</p>
        <ul>${(((c.model_card || {}).limitations) || []).map((x) => `<li>${esc(x)}</li>`).join('')}</ul>
      </details>`;
  }

  async function loadPatterns() {
    state.patternsLoading = true;
    if (!state.patterns && $('#patternsPanel')) renderPatterns();
    try {
      state.patterns = await api('/api/patterns');
    } catch (err) {
      state.patterns = { error: err.message };
    }
    state.patternsLoading = false;
    renderPatterns();
  }

  function renderPatterns() {
    const el = $('#patternsPanel');
    if (!el) return;
    const p = state.patterns;
    if (!p) {
      el.innerHTML = '<div class="panel-loading"><span class="spinner"></span> Mendeteksi pola kolusi…</div>';
      return;
    }
    if (p.error) {
      el.innerHTML = `<div class="notice-box">${icon('alert')}<div><strong>Deteksi pola gagal dimuat.</strong> ${esc(p.error)}</div></div>`;
      return;
    }
    const list = p.patterns || [];
    const chips = (p.by_type || []).map((t) => `<span class="pattern-chip">${esc(t.label)} <strong>${fmtNum(t.count)}</strong></span>`).join('');
    const cards = list.map((g) => `
      <div class="pattern-card">
        <div class="pattern-top"><span class="badge-soft">${esc(g.label)}</span><span class="risk-badge ${RISK_KEYS[g.max_level] || 'rendah'}">${esc(g.max_level)}</span></div>
        <strong class="pattern-recipient">${esc(g.recipient)}</strong>
        <small class="pattern-meta">${esc(g.village || 'Lintas desa')}${g.category ? ` · ${esc(g.category)}` : ''} · ${fmtNum(g.count)} transaksi${g.share ? ` · porsi ${fmtDec(g.share * 100, 0)}%` : ''}</small>
        <div class="pattern-amount">${fmtRp(g.total_amount)}</div>
        <p class="pattern-reason">${esc(g.reason)}</p>
        <div class="pattern-actions">
          <button type="button" class="btn btn-ghost btn-sm" data-pattern-action="verify" data-ids="${esc(g.record_ids.join(','))}">${icon('shield')} Verifikasi ${fmtNum(Math.min(g.record_ids.length, 25))} record</button>
          <button type="button" class="btn btn-ghost btn-sm" data-pattern-action="copy" data-ids="${esc(g.record_ids.join(','))}">${icon('copy')} Salin ID</button>
        </div>
      </div>`).join('');
    el.innerHTML = `
      <div class="panel-title-row">
        <div>
          <h3>Deteksi Pola Kolusi</h3>
          <p>Pembayaran terpecah, penerima lintas desa, dan konsentrasi vendor. Petunjuk untuk audit manusia, bukan putusan.</p>
        </div>
        <button type="button" class="btn btn-ghost btn-sm" data-pattern-action="reload">${icon('rotate')} Deteksi ulang</button>
      </div>
      <div class="pattern-summary"><span><strong>${fmtNum(p.totals.groups || 0)}</strong> kelompok</span><span><strong>${fmtNum(p.totals.records_involved || 0)}</strong> record terlibat</span><span><strong>${esc(fmtRpShort(p.totals.amount_involved || 0))}</strong> nilai terlibat</span>${chips}</div>
      ${cards ? `<div class="pattern-list">${cards}</div>` : '<div class="exp-note">Tidak ada pola mencolok pada dataset ini.</div>'}
      <div class="exp-note">${esc(p.note || '')}</div>`;
  }

  async function loadVersions() {
    state.versionsLoading = true;
    try {
      state.versions = await api('/api/versions?limit=50');
    } catch (err) {
      state.versions = { error: err.message };
    }
    state.versionsLoading = false;
    renderVersions();
  }

  function renderVersions() {
    const el = $('#versionsPanel');
    if (!el) return;
    const v = state.versions;
    if (!v) return;
    if (v.error) {
      el.innerHTML = `<div class="panel version-error">${icon('alert')} Gagal memuat versi ledger: ${esc(v.error)}</div>`;
      return;
    }
    const list = v.versions || [];
    const rows = list.map((x) => `
      <div class="version-row ${x.active ? 'active' : ''}">
        <div class="version-main">
          <strong>${esc(x.version)}${x.active ? ' <span class="badge-soft">Aktif</span>' : ''}</strong>
          <small>${esc(x.dataset_name || '—')} · ${fmtNum(x.row_count || 0)} record · ${esc(fmtUtcToWib(x.anchored_at))}</small>
          <small class="mono">${esc(shortHash(x.root, 14, 8))}${x.previous_root ? ` ← ${esc(shortHash(x.previous_root, 10, 6))}` : ' ← genesis'}</small>
        </div>
        <div class="version-badges">
          <span class="pill ${x.signature_valid ? 'ok' : 'bad'}">${icon(x.signature_valid ? 'check' : 'alert')}${x.signature_valid ? 'Tanda tangan' : 'Tanda tangan gagal'}</span>
          <span class="pill ${x.witness_valid ? 'ok' : 'bad'}">${icon(x.witness_valid ? 'check' : 'alert')}${x.witness_source === 'external' ? 'Witness eksternal' : 'Witness demo'}</span>
        </div>
        <div class="version-actions">
          <button type="button" class="btn btn-ghost btn-sm" data-version-action="receipt" data-version="${esc(x.version)}">${icon('download')} Receipt</button>
          <button type="button" class="btn btn-ghost btn-sm" data-version-action="copy" data-root="${esc(x.root)}">${icon('copy')} Root</button>
        </div>
      </div>`).join('');
    el.innerHTML = `
      <article class="panel versions-panel">
        <div class="panel-title-row">
          <div>
            <h3>Versi Ledger <span class="badge-soft">append-only</span></h3>
            <p>Setiap penggantian dataset membuat versi baru dan menyimpan versi lama. QR, proof, dan receipt lama tetap bisa diverifikasi.</p>
          </div>
          <button type="button" class="btn btn-ghost btn-sm" data-version-action="reload">${icon('rotate')} Muat ulang</button>
        </div>
        <div class="version-list">${rows || '<div class="exp-note">Belum ada versi tercatat.</div>'}</div>
      </article>`;
  }

  async function loadMonitor() {
    try {
      const m = await api('/api/monitor/status');
      const changed = JSON.stringify(m) !== JSON.stringify(state.monitor);
      state.monitor = m;
      if (changed && state.proof && state.activeTab === 'merkle') renderMerkle();
    } catch (err) { /* monitor is optional */ }
  }

  async function fillBatchTop() {
    const ta = $('#batchIds');
    if (!ta) return;
    try {
      const data = await api('/api/transactions?page=1&page_size=20&sort=risk');
      ta.value = (data.items || []).map((it) => it.id).join('\n');
      toast('20 temuan teratas diisikan ke daftar verifikasi massal.', 'info', 2600);
    } catch (err) {
      toast(err.message, 'error', 4600);
    }
  }

  async function runBatch() {
    const ta = $('#batchIds');
    const out = $('#batchResult');
    const btn = $('#batchVerifyBtn');
    if (!ta || !out) return;
    const ids = ta.value.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
    if (!ids.length) { toast('Isi minimal satu ID record.', 'info'); return; }
    setBtnLoading(btn, true, 'Memeriksa…');
    out.innerHTML = '<div class="panel-loading"><span class="spinner"></span> Memeriksa bukti Merkle…</div>';
    try {
      const res = await api('/api/verify/batch', { method: 'POST', body: { record_ids: ids, version: state.verify.version || null } });
      state.batch.data = res;
      const rows = (res.results || []).map((r) => `<tr>
        <td class="mono">${esc(r.record_id)}</td>
        <td><span class="pill ${r.valid ? 'ok' : (r.missing ? 'warn' : 'bad')}">${icon(r.valid ? 'check' : 'alert')}${esc(r.status)}</span></td>
        <td>${r.risk_level ? esc(r.risk_level) : '—'}</td>
        <td class="num">${r.risk_score != null ? fmtDec(r.risk_score, 1) : '—'}</td>
        <td>${esc(r.version || res.version || 'aktif')}</td>
      </tr>`).join('');
      out.innerHTML = `
        <div class="batch-summary">
          <span><strong>${fmtNum(res.checked)}</strong> diperiksa</span>
          <span class="ok"><strong>${fmtNum(res.valid)}</strong> valid</span>
          <span class="bad"><strong>${fmtNum(res.invalid)}</strong> dimanipulasi</span>
          <span><strong>${fmtNum(res.missing)}</strong> tidak ditemukan</span>
        </div>
        <div class="table-wrap"><table class="tx-table batch-table"><thead><tr><th>ID record</th><th>Status</th><th>Risiko</th><th class="num">Skor</th><th>Versi</th></tr></thead><tbody>${rows}</tbody></table></div>`;
      toast(`Verifikasi massal selesai: ${fmtNum(res.valid)} valid, ${fmtNum(res.invalid)} dimanipulasi.`, res.invalid ? 'error' : 'success', 3600);
    } catch (err) {
      out.innerHTML = `<div class="notice-box">${icon('alert')}<div><strong>Verifikasi massal gagal.</strong> ${esc(err.message)}</div></div>`;
    } finally {
      setBtnLoading(btn, false);
    }
  }

  /* Review workflow */
  async function saveReview(btn) {
    const id = btn.dataset.id;
    const row = btn.closest('.tx-detail-row');
    if (!row) return;
    const statusEl = row.querySelector('[data-review-status]');
    const noteEl = row.querySelector('[data-review-note]');
    const status = statusEl ? statusEl.value : 'baru';
    const note = noteEl ? noteEl.value : '';
    let actor = 'Auditor';
    let token = '';
    try {
      actor = localStorage.getItem('verisaka_actor') || 'Auditor';
      token = localStorage.getItem('verisaka_review_token') || '';
    } catch (err) { /* ignore */ }
    const putReview = (tok) => api(`/api/reviews/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: tok ? { 'X-Review-Token': tok } : {},
      body: { status, note, actor },
    });
    setBtnLoading(btn, true, 'Menyimpan…');
    try {
      let res;
      try {
        res = await putReview(token);
      } catch (err) {
        if (state.config.review_token_required && /token auditor/i.test(err.message || '')) {
          const entered = window.prompt('Server ini memerlukan token auditor. Masukkan token:');
          if (!entered) throw err;
          try { localStorage.setItem('verisaka_review_token', entered); } catch (e) { /* ignore */ }
          res = await putReview(entered);
        } else {
          throw err;
        }
      }
      setBtnLoading(btn, false);
      toast(`${res.message || 'Tindak lanjut disimpan.'} Tercatat di log review bertanda tangan.`, 'success', 3400);
      const item = state.tx.data && state.tx.data.items.find((it) => it.id === id);
      if (item) {
        item.review_status = res.review.status;
        item.review_note = res.review.note;
      }
      loadTransactions();
      state.calibration = null;
      if (state.activeTab === 'audit') loadCalibration();
    } catch (err) {
      setBtnLoading(btn, false);
      toast(err.message, 'error', 5200);
    }
  }

  /* Shareable audit report */
  function buildReportHTML(r) {
    const ds = r.dataset || {};
    const anchor = r.anchor || {};
    const integ = r.integrity || {};
    const audit = r.audit || {};
    const b = r.benford || {};
    const f = r.filters || {};
    const riskCounts = audit.risk_counts || {};
    const sortLabels = { ledger: 'Urutan ledger', risk: 'Risiko tertinggi', amount: 'Nominal terbesar', recent: 'Terbaru' };
    const filterBits = [];
    if (f.risk && f.risk !== 'all') filterBits.push(`Risiko: ${f.risk}`);
    if (f.category) filterBits.push(`Kategori: ${f.category}`);
    if (f.review && f.review !== 'all') filterBits.push(`Tindak lanjut: ${REVIEW_LABELS[f.review] || f.review}`);
    if (f.search) filterBits.push(`Pencarian: “${f.search}”`);
    filterBits.push(`Urutan: ${sortLabels[f.sort] || f.sort || 'Urutan ledger'}`);
    const findings = r.findings || [];
    const topFinding = findings.find((it) => it.verify_url && it.qr_svg);
    const findingRows = findings.map((it) => `
      <tr>
        <td><strong>${it.verify_url ? `<a href="${esc(it.verify_url)}" target="_blank" rel="noopener">${esc(it.id)}</a>` : esc(it.id)}</strong><br><span>${esc(it.recipient)}</span><br><span>${esc(it.village)} · ${esc(it.category)}</span></td>
        <td class="num">${esc(fmtRp(it.amount))}</td>
        <td>${esc(fmtDateTime(it.submitted_at))} WIB</td>
        <td><span class="badge ${RISK_KEYS[it.risk_level] || 'rendah'}">${esc(it.risk_level)} · ${fmtDec(it.risk_score, 1)}</span></td>
        <td>${esc((it.reasons && it.reasons[0]) || '—')}</td>
        <td>${esc(REVIEW_LABELS[it.review_status || 'baru'] || 'Baru')}${it.review_note ? `<br><span>${esc(it.review_note)}</span>` : ''}</td>
        <td class="qr-cell">${it.verify_url && it.qr_svg ? `<a class="qr-link" href="${esc(it.verify_url)}" target="_blank" rel="noopener" title="Verifikasi ${esc(it.id)}"><span class="qr">${it.qr_svg}</span><span>Pindai</span></a>` : '<span class="meta">—</span>'}</td>
      </tr>`).join('');
    const reviewEntries = Object.entries(r.review_summary || {}).map(([k, v]) => `<li>${esc(REVIEW_LABELS[k] || k)}: <strong>${fmtNum(v)}</strong></li>`).join('');
    const historyRows = (r.anchor_history || []).map((h) => `<tr><td>${esc(fmtUtcToWib(h.anchored_at))}</td><td><code>${esc(h.root)}</code></td><td>${fmtNum(h.row_count || 0)}</td><td>${esc(h.reason || 'Anchor')}</td></tr>`).join('');
    const patList = (r.patterns && r.patterns.patterns) || [];
    const patternsHtml = patList.length ? `<h2>Pola kolusi terdeteksi</h2><p class="meta">Petunjuk untuk audit manusia, bukan putusan pelanggaran.</p><table><thead><tr><th>Pola</th><th>Penerima</th><th>Desa</th><th class="num">Nominal</th><th>Alasan</th></tr></thead><tbody>${patList.map((p) => `<tr><td><strong>${esc(p.label)}</strong><br><span>${fmtNum(p.count)} transaksi</span></td><td>${esc(p.recipient)}</td><td>${esc(p.village || '—')}</td><td class="num">${esc(fmtRp(p.total_amount))}</td><td>${esc(p.reason)}</td></tr>`).join('')}</tbody></table>` : '';
    return `<!DOCTYPE html>
<html lang="id"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Laporan Audit VERISAKA — ${esc(ds.name || 'Dataset')}</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f4f6f2;color:#12261f;font:14px/1.55 "Segoe UI",Arial,sans-serif}main{max-width:1000px;margin:0 auto;padding:36px 28px 60px;background:#fff}a{color:#0f5a43}h1{font-size:28px;margin:0 0 4px}.verify-box{display:flex;gap:16px;align-items:center}.verify-box .qr svg{width:120px;height:120px}.verify-box a{word-break:break-all}.qr-cell{text-align:center;width:86px}.qr-link{display:inline-flex;flex-direction:column;align-items:center;gap:2px;text-decoration:none;font-size:9px;font-weight:700}.qr-link svg,.qr svg{display:block;background:#fff}.qr-link svg{width:72px;height:72px}h2{font-size:18px;margin:30px 0 10px;border-bottom:2px solid #0f5a43;padding-bottom:6px}h3{margin:0 0 6px}p{margin:6px 0}.kicker{font-size:10px;letter-spacing:.14em;text-transform:uppercase;color:#0f7a5a;font-weight:700}.meta{color:#52635c;font-size:12px}.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:18px 0}.card{border:1px solid #d7e2dc;border-radius:10px;padding:12px;background:#f8fbf9}.card span{display:block;font-size:10px;text-transform:uppercase;letter-spacing:.08em;color:#5d7068}.card strong{font-size:20px;display:block;margin-top:3px}.box{border:1px solid #d7e2dc;border-radius:10px;padding:12px;margin:10px 0;background:#f8fbf9}.box.bad{border-color:#e0a29c;background:#fdf4f3}.box.ok{border-color:#9fd2bd;background:#f2fbf7}.mono,code{font-family:Consolas,monospace;font-size:11px;word-break:break-all}.anchor{font-family:Consolas,monospace;font-size:12px;word-break:break-all;background:#0b2a20;color:#e9f7f1;padding:10px 12px;border-radius:8px}table{width:100%;border-collapse:collapse;font-size:11.5px;margin:10px 0}th,td{border-bottom:1px solid #dce6e0;padding:7px 6px;text-align:left;vertical-align:top}th{font-size:10px;text-transform:uppercase;letter-spacing:.07em;color:#577067}.num{text-align:right;white-space:nowrap}.badge{display:inline-block;border-radius:999px;padding:2px 7px;background:#e8f4ee;font-size:10px;font-weight:700}.badge.kritis{background:#fbe4e2;color:#9e2f28}.badge.sedang{background:#fdf0d8;color:#8b5e13}.badge.rendah{background:#e2f4ec;color:#14654d}.columns{display:grid;grid-template-columns:1fr 1fr;gap:16px}ul{margin:6px 0;padding-left:18px}footer{margin-top:32px;color:#6b7c74;font-size:11px;border-top:1px solid #dce6e0;padding-top:10px}@media print{body{background:#fff}main{padding:0;max-width:none}}
</style></head><body><main>
<span class="kicker">VERISAKA · Laporan audit publik</span>
<h1>${esc(ds.name || 'Dataset')}</h1>
<p class="meta">${esc(ds.source || '—')} · ${esc(ds.period || '—')} · ${esc(ds.region || '—')} · ${fmtNum(ds.size || 0)} transaksi · ${ds.is_synthetic ? 'Data sintetis demo' : 'Data unggahan'}<br>Laporan dibuat ${esc(fmtUtcToWib(r.generated_at))}</p>
<div class="box ${integ.intact ? 'ok' : 'bad'}"><h3>${integ.intact ? 'Ledger utuh' : 'Tampering terdeteksi'} · ${fmtNum(integ.checked_rows || 0)} record diperiksa</h3><p>${integ.intact ? 'Merkle Root hasil hitung ulang cocok dengan anchor.' : `${fmtNum(integ.mismatch_count || 0)} record berbeda dari versi yang di-anchor.`}</p><div class="anchor">${esc(anchor.root || '—')}</div><p class="meta">Di-anchor ${esc(fmtUtcToWib(anchor.anchored_at))} · ${esc(anchor.label || 'Anchor publik')}${anchor.version ? ` · versi ledger ${esc(anchor.version)}` : ''}${r.anchor_signature ? ` · ditandatangani ${esc(r.anchor_signature)}` : ''}</p></div>
<div class="cards">
<div class="card"><span>Total penyaluran</span><strong>${esc(fmtRpShort(audit.total_amount || 0))}</strong></div>
<div class="card"><span>Ditandai AI</span><strong>${fmtNum(audit.flagged || 0)}</strong><span>${fmtDec(audit.flagged_pct || 0, 1)}% dari total</span></div>
<div class="card"><span>Kritis / Sedang</span><strong>${fmtNum(riskCounts.Kritis || 0)} / ${fmtNum(riskCounts.Sedang || 0)}</strong></div>
<div class="card"><span>Uji Benford</span><strong>p = ${b.p_value == null ? '—' : fmtP(b.p_value)}</strong><span>${b.conforms ? 'Konform' : 'Menyimpang'}</span></div>
</div>
<div class="columns"><div><h2>Komposisi risiko</h2><ul><li>Kritis: <strong>${fmtNum(riskCounts.Kritis || 0)}</strong></li><li>Sedang: <strong>${fmtNum(riskCounts.Sedang || 0)}</strong></li><li>Rendah: <strong>${fmtNum(riskCounts.Rendah || 0)}</strong></li></ul><h2>Tindak lanjut</h2>${reviewEntries ? `<ul>${reviewEntries}</ul>` : '<p class="meta">Belum ada status tindak lanjut yang disimpan.</p>'}</div><div><h2>Filter laporan</h2><p>${esc(filterBits.join(' · '))}</p><p>${fmtNum(r.filtered_total || 0)} record cocok; menampilkan ${fmtNum(findings.length)} temuan teratas.</p><h2>Riwayat anchor</h2><table><thead><tr><th>Waktu</th><th>Root</th><th>Record</th><th>Alasan</th></tr></thead><tbody>${historyRows || '<tr><td colspan="4">Belum ada riwayat.</td></tr>'}</tbody></table></div></div>
<h2>Temuan teratas</h2>
${findings.length ? `<table><thead><tr><th>Record</th><th class="num">Nominal</th><th>Waktu</th><th>Risiko</th><th>Alasan utama</th><th>Tindak lanjut</th><th>QR verifikasi</th></tr></thead><tbody>${findingRows}</tbody></table>` : '<p>Tidak ada record yang cocok dengan filter.</p>'}
${patternsHtml}
<h2>Cara memeriksa ulang</h2>
${topFinding ? `<div class="box verify-box"><span class="qr">${topFinding.qr_svg}</span><div><h3>Verifikasi record teratas: ${esc(topFinding.id)}</h3><p>Pindai QR ini atau buka tautan berikut. Halaman Verifier Publik VERISAKA langsung memeriksa record tersebut.</p><p><a href="${esc(topFinding.verify_url)}" target="_blank" rel="noopener">${esc(topFinding.verify_url)}</a></p></div></div>` : ''}
<p>Setiap baris temuan memiliki QR dan tautan verifikasi sendiri. Anda juga dapat mengunduh receipt anchor dan memverifikasi proof JSON secara luring di browser dengan root tersebut.</p>
<footer>VERISAKA — Verifiable Integrity System &amp; AI AuditWatch. Prototipe riset; data sintetis untuk demonstrasi. Anchor dan data berada di database demo yang sama; untuk produksi, publikasikan root ke kanal independen.</footer>
</main></body></html>`;
  }

  async function downloadAuditReport() {
    const btn = $('#reportBtn');
    setBtnLoading(btn, true, `${icon('file')} Menyusun…`);
    try {
      const params = new URLSearchParams({
        risk: state.tx.risk, search: state.tx.search, category: state.tx.category, review: state.tx.review, sort: state.tx.sort,
        base: `${location.origin}${location.pathname}`,
      });
      const r = await api(`/api/report?${params.toString()}`);
      const html = buildReportHTML(r);
      const stamp = new Date().toISOString().slice(0, 10);
      downloadBlob(`verisaka_laporan_${stamp}.html`, html, 'text/html;charset=utf-8');
      toast('Laporan audit diunduh. Buka file HTML untuk membaca atau mencetak.', 'success', 4200);
    } catch (err) {
      toast(err.message, 'error', 5500);
    } finally {
      setBtnLoading(btn, false);
    }
  }

  /* Config, display effects, guided tour */
  function applyConfig(cfg) {
    state.config = Object.assign({ demo_mode: true, admin_token_required: false }, cfg || {});
    const demoOn = state.config.demo_mode !== false;
    const imp = $('#openImportBtn');
    const gen = $('#openGenerateBtn');
    if (imp) { imp.disabled = !demoOn; imp.title = demoOn ? 'Impor CSV' : 'Mode demo nonaktif di server'; }
    if (gen) { gen.disabled = !demoOn; gen.title = demoOn ? 'Generate Data' : 'Mode demo nonaktif di server'; }
    const notice = $('#demoNotice');
    if (!notice) return;
    if (demoOn) {
      notice.hidden = true;
      notice.innerHTML = '';
    } else {
      notice.hidden = false;
      notice.innerHTML = `<span class="demo-notice-icon">${icon('lock')}</span><div><strong>Mode demo nonaktif.</strong> Data dilindungi dari perubahan lewat UI. Aksi tamper, generate, impor, dan reset dikunci di server.${state.config.admin_token_required ? ' Token admin diperlukan untuk aksi tersebut.' : ''}</div>`;
    }
  }

  function applyFxSetting(lite, announce = false) {
    document.documentElement.dataset.fx = lite ? 'lite' : '';
    try { localStorage.setItem('verisaka_fx', lite ? 'lite' : 'full'); } catch (err) { /* ignore */ }
    const btn = $('#fxToggleBtn');
    if (btn) {
      btn.setAttribute('aria-pressed', String(!!lite));
      btn.classList.toggle('active', !!lite);
      const label = btn.querySelector('span');
      if (label) label.textContent = lite ? 'Efek kaca aktifkan' : 'Mode hemat efek';
    }
    if (announce) toast(lite ? 'Mode hemat efek aktif: blur dan animasi dimatikan.' : 'Efek kaca dan animasi aktif kembali.', 'info', 3000);
  }

  function toggleFx() {
    applyFxSetting(document.documentElement.dataset.fx !== 'lite', true);
  }

  const TOUR_STEPS = [
    { tab: 'audit', selector: '#metricGrid', title: 'Ringkasan audit', body: 'Empat metrik utama: total penyaluran, risiko Kritis, record yang perlu ditinjau, dan hasil uji Benford.' },
    { tab: 'audit', selector: '.simulator-panel', title: 'Simulator ambang risiko', body: 'Geser ambang Kritis dan Sedang. Jumlah temuan, presisi, dan recall langsung berubah tanpa mengubah data.' },
    { tab: 'audit', selector: '.table-panel', title: 'Tabel, filter, ekspor, laporan', body: 'Cari dan saring transaksi, urutkan, simpan status tindak lanjut, ekspor CSV, atau unduh laporan audit HTML.' },
    { tab: 'merkle', selector: '#merkleView .status-card', preparer: async () => {
      if (state.proofLoading) {
        for (let i = 0; i < 40 && state.proofLoading; i++) await new Promise((resolve) => setTimeout(resolve, 100));
      } else if (!state.proof) {
        await loadProof();
      }
      if (!document.querySelector('#merkleView .status-card')) await new Promise((resolve) => setTimeout(resolve, 150));
    }, title: 'Merkle Inspector', body: 'Lihat root dan proof path, unduh receipt anchor, lalu coba Simulasi Tampering untuk melihat diagnosis kerusakan.' },
    { tab: 'verify', selector: '.verify-form', title: 'Verifier publik & lokal', body: 'Verifikasi satu record lewat server, lalu browser menghitung ulang SHA-256 dan proof path. Proof JSON juga bisa diuji luring.' },
    { tab: 'experiments', selector: '#experimentsView', title: 'Bukti & eksperimen', body: 'Latensi, matriks tamper, ablation AI, dan Benford normal vs manipulasi. Tekan Ukur ulang untuk pengukuran baru.' },
  ];

  function positionTourSpot() {
    const layer = $('#tourLayer');
    const spot = $('#tourSpot');
    if (!layer || layer.hidden || !state.tour.active) return;
    const step = TOUR_STEPS[state.tour.index];
    const el = step ? document.querySelector(step.selector) : null;
    if (!el) { spot.classList.add('hidden'); return; }
    const r = el.getBoundingClientRect();
    const pad = 10;
    const top = Math.max(8, r.top - pad);
    const left = Math.max(8, r.left - pad);
    const right = Math.min(window.innerWidth - 8, r.right + pad);
    const bottom = Math.min(window.innerHeight - 8, r.bottom + pad);
    if (right - left < 20 || bottom - top < 20) { spot.classList.add('hidden'); return; }
    spot.classList.remove('hidden');
    spot.style.top = `${top}px`;
    spot.style.left = `${left}px`;
    spot.style.width = `${right - left}px`;
    spot.style.height = `${bottom - top}px`;
  }

  async function showTourStep(i) {
    if (!state.tour.active) return;
    if (i < 0 || i >= TOUR_STEPS.length) { endTour(true); return; }
    state.tour.index = i;
    const step = TOUR_STEPS[i];
    $('#tourStep').textContent = `${i + 1} / ${TOUR_STEPS.length}`;
    $('#tourTitle').textContent = step.title;
    $('#tourBody').textContent = step.body;
    $('#tourPrev').disabled = i === 0;
    $('#tourNext').textContent = i === TOUR_STEPS.length - 1 ? 'Selesai' : 'Lanjut';
    const layer = $('#tourLayer');
    layer.hidden = false;
    document.body.classList.add('tour-open');
    if (step.tab && state.activeTab !== step.tab) switchTab(step.tab, { keepScroll: true });
    if (step.preparer) { try { await step.preparer(); } catch (err) { /* ignore */ } }
    const el = document.querySelector(step.selector);
    if (el) el.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'smooth' });
    requestAnimationFrame(positionTourSpot);
    clearTimeout(state.tour.timer);
    state.tour.timer = setTimeout(positionTourSpot, 450);
    setTimeout(positionTourSpot, 900);
  }

  function startTour() {
    closeSidebar();
    state.tour.active = true;
    const layer = $('#tourLayer');
    if (layer) layer.hidden = false;
    document.body.classList.add('tour-open');
    showTourStep(0);
    setTimeout(() => { const btn = $('#tourNext'); if (btn) { try { btn.focus({ preventScroll: true }); } catch (err) { /* ignore */ } } }, 120);
  }

  function endTour(showToast = false) {
    state.tour.active = false;
    clearTimeout(state.tour.timer);
    const layer = $('#tourLayer');
    if (layer) layer.hidden = true;
    document.body.classList.remove('tour-open');
    if (showToast) toast('Tur demo selesai. Coba fitur lain lewat palet perintah.', 'success', 3200);
  }

  /* ------------------------------------------------------------------------
     Global event wiring
     ------------------------------------------------------------------------ */
  function bindGlobalEvents() {
    // Sidebar
    $('#menuBtn').addEventListener('click', openSidebar);
    $('#sidebarClose').addEventListener('click', closeSidebar);
    $('#sidebarOverlay').addEventListener('click', closeSidebar);
    $('#mainNav').addEventListener('click', (e) => {
      const btn = e.target.closest('.nav-item[data-tab]');
      if (btn) switchTab(btn.dataset.tab);
    });
    $('#sideAnchor').addEventListener('click', (e) => {
      if (e.target.closest('[data-copy-root]')) {
        const root = state.overview && state.overview.anchor && state.overview.anchor.root;
        if (root) copyText(root, 'Merkle Root disalin.');
        return;
      }
      if (e.target.closest('[data-goto]')) switchTab('merkle');
    });

    // Topbar
    $('#openImportBtn').addEventListener('click', openImportModal);
    $('#openGenerateBtn').addEventListener('click', openGenerateModal);
    $('#cmdTrigger').addEventListener('click', openCommandPalette);
    $('#cmdInput').addEventListener('input', (e) => renderCommandList(e.target.value));
    $('#cmdInput').addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') { e.preventDefault(); moveCommand(1); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); moveCommand(-1); }
      else if (e.key === 'Enter') { e.preventDefault(); runCommand(cmdIndex); }
    });
    $('#cmdList').addEventListener('click', (e) => {
      const item = e.target.closest('.cmd-item[data-cmd-index]');
      if (item) runCommand(Number(item.dataset.cmdIndex));
    });

    // Global alert
    $('#globalAlert').addEventListener('click', (e) => {
      const act = e.target.closest('[data-action]');
      if (!act) return;
      const action = act.dataset.action;
      if (action === 'goto-tamper') switchTab('merkle');
      else if (action === 'goto-verify') { switchTab('verify'); prefillTamperedIntoVerifier(); }
      else if (action === 'restore') restoreData(act);
    });

    // Audit table controls
    $('#riskFilter').addEventListener('click', (e) => {
      const btn = e.target.closest('.seg-btn[data-risk]');
      if (!btn || state.tx.risk === btn.dataset.risk) return;
      state.tx.risk = btn.dataset.risk;
      state.tx.page = 1;
      state.tx.expanded = null;
      renderRiskFilter();
      loadTransactions();
    });
    $('#categoryFilter').addEventListener('change', (e) => {
      state.tx.category = e.target.value;
      state.tx.page = 1;
      state.tx.expanded = null;
      loadTransactions();
    });
    $('#sortSelect').addEventListener('change', (e) => {
      state.tx.sort = e.target.value;
      state.tx.page = 1;
      state.tx.expanded = null;
      loadTransactions();
    });
    $('#pageSizeSelect').addEventListener('change', (e) => {
      state.tx.pageSize = Number(e.target.value) || PAGE_SIZE;
      state.tx.page = 1;
      state.tx.expanded = null;
      loadTransactions();
    });
    $('#clearFiltersBtn').addEventListener('click', clearTxFilters);
    $('#exportCsvBtn').addEventListener('click', exportAuditCsv);
    $('#reportBtn').addEventListener('click', downloadAuditReport);
    $('#reviewFilter').addEventListener('change', (e) => {
      state.tx.review = e.target.value;
      state.tx.page = 1;
      state.tx.expanded = null;
      loadTransactions();
    });
    // Threshold simulator
    const simDebounced = debounce(() => loadSimulator(), 150);
    ['#simCritical', '#simMedium'].forEach((sel) => {
      const el = $(sel);
      if (el) el.addEventListener('input', () => { readSimInputs(); simDebounced(); });
    });
    const simReset = $('#simResetBtn');
    if (simReset) simReset.addEventListener('click', () => {
      state.sim.critical = 75;
      state.sim.medium = 50;
      const cEl = $('#simCritical');
      const mEl = $('#simMedium');
      if (cEl) cEl.value = '75';
      if (mEl) mEl.value = '50';
      readSimInputs();
      loadSimulator();
    });
    const searchHandler = debounce(() => {
      state.tx.page = 1;
      state.tx.expanded = null;
      loadTransactions();
    }, 320);
    $('#txSearch').addEventListener('input', (e) => {
      state.tx.search = e.target.value.trim();
      searchHandler();
    });
    $('#txFooter').addEventListener('click', (e) => {
      const btn = e.target.closest('.pager-btn[data-page]');
      if (!btn || btn.disabled) return;
      const page = Number(btn.dataset.page);
      if (!Number.isFinite(page) || page < 1) return;
      state.tx.page = page;
      state.tx.expanded = null;
      loadTransactions();
      const panel = document.querySelector('.table-panel');
      if (panel && panel.getBoundingClientRect().top < 0) panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
    $('#txBody').addEventListener('click', (e) => {
      const actionEl = e.target.closest('[data-action]');
      if (actionEl) {
        const action = actionEl.dataset.action;
        const id = actionEl.dataset.id;
        if (action === 'toggle-row') { toggleTxRow(actionEl.closest('.tx-row').dataset.id); return; }
        if (action === 'open-proof') { openProofById(id); return; }
        if (action === 'verify-record') { openVerifierWithRecord(id, { autoRun: true }); return; }
        if (action === 'copy-id') { copyText(id, 'ID record disalin.'); return; }
        if (action === 'save-review') { saveReview(actionEl); return; }
      }
      const row = e.target.closest('.tx-row');
      if (row) toggleTxRow(row.dataset.id);
    });
    $('#txBody').addEventListener('keydown', (e) => {
      if (e.key !== 'Enter' && e.key !== ' ') return;
      const row = e.target.closest('.tx-row');
      if (row && e.target === row) {
        e.preventDefault();
        toggleTxRow(row.dataset.id);
      }
    });

    // Merkle Inspector (delegated on the dynamic view)
    const merkle = $('#merkleView');
    merkle.addEventListener('click', (e) => {
      const act = e.target.closest('[data-action]');
      if (!act) return;
      const action = act.dataset.action;
      const p = state.proof;
      if (action === 'retry-proof') { state.proof = null; loadProof(); return; }
      if (!p) return;
      if (action === 'prev-record') { if (p.neighbors && p.neighbors.prev_id) loadProof(p.neighbors.prev_id); return; }
      if (action === 'next-record') { if (p.neighbors && p.neighbors.next_id) loadProof(p.neighbors.next_id); return; }
      if (action === 'tamper') { simulateTamper(act); return; }
      if (action === 'restore') { restoreData(act); return; }
      if (action === 'copy-root') { copyText(p.anchor_root, 'Anchor Root disalin.'); return; }
      if (action === 'copy-leaf') { copyText(p.current_leaf, 'Leaf saat ini disalin.'); return; }
      if (action === 'copy-proof') {
        const bundle = JSON.stringify({
          record_id: p.record.id, index: p.index, row_count: p.row_count, canonical: p.canonical,
          prev_chain: p.prev_chain, leaf_current: p.current_leaf, leaf_committed: p.committed_leaf,
          proof: p.proof, anchor_root: p.anchor_root, anchor_time: p.anchored_at, proof_valid: p.proof_valid,
        }, null, 2);
        copyText(bundle, 'Bukti Merkle (JSON) disalin.');
        return;
      }
      if (action === 'download-proof') {
        downloadJson(`verisaka_proof_${p.record.id}.json`, proofBundleFromInspector(p), 'Bukti Merkle (JSON) diunduh.');
        return;
      }
      if (action === 'offline-verify') { openOfflineModal(proofBundleFromInspector(p)); return; }
      if (action === 'download-receipt') { downloadAnchorReceipt(); return; }
      if (action === 'download-bulletin') { downloadBulletin(); return; }
      if (action === 'verify-bulletin') { verifyBulletin(); return; }
      if (action === 'verify-proof') { openVerifierWithRecord(p.record.id, { autoRun: true, version: p.version || null }); return; }
      if (action === 'monitor-check') {
        act.disabled = true;
        api('/api/monitor/check', { method: 'POST' })
          .then((res) => {
            const r = res.result || {};
            toast(r.intact ? 'Pemeriksaan selesai: ledger utuh.' : `Pemeriksaan selesai: ${fmtNum(r.mismatch_count || 0)} temuan pada ledger.`, r.intact ? 'success' : 'error', 3600);
            loadMonitor();
            loadProof(p.record && p.record.id);
          })
          .catch((err) => { toast(err.message, 'error', 4600); act.disabled = false; });
        return;
      }
    });
    const versionsEl = $('#versionsPanel');
    if (versionsEl) versionsEl.addEventListener('click', async (e) => {
      const act = e.target.closest('[data-version-action]');
      if (!act) return;
      const action = act.dataset.versionAction;
      if (action === 'reload') { state.versions = null; loadVersions(); return; }
      if (action === 'copy') { copyText(act.dataset.root || '', 'Root versi disalin.'); return; }
      if (action === 'receipt') {
        const v = act.dataset.version;
        try {
          const receipt = await api(`/api/anchor/receipt?version=${encodeURIComponent(v)}`);
          downloadJson(`verisaka_receipt_${v}_${receipt.root.slice(0, 8)}.json`, receipt, `Receipt versi ${v} diunduh.`);
        } catch (err) { toast(err.message, 'error', 4600); }
      }
    });
    const calEl = $('#calibrationPanel');
    if (calEl) calEl.addEventListener('click', (e) => {
      const act = e.target.closest('[data-cal-action]');
      if (!act) return;
      if (act.dataset.calAction === 'retry') { state.calibration = null; loadCalibration(); return; }
      if (act.dataset.calAction === 'apply') {
        const c = Number(act.dataset.critical);
        const m = Number(act.dataset.medium);
        if (!Number.isFinite(c) || !Number.isFinite(m)) return;
        state.sim.critical = c;
        state.sim.medium = m;
        const cEl = $('#simCritical');
        const mEl = $('#simMedium');
        if (cEl) cEl.value = String(Math.round(c));
        if (mEl) mEl.value = String(Math.round(m));
        readSimInputs();
        loadSimulator();
        toast(`Ambang simulator diisi: Kritis ${Math.round(c)} / Sedang ${Math.round(m)}. Data tersimpan tidak berubah.`, 'success', 3600);
        const sim = $('#simulatorPanel');
        if (sim) sim.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    });
    const patEl = $('#patternsPanel');
    if (patEl) patEl.addEventListener('click', (e) => {
      const act = e.target.closest('[data-pattern-action]');
      if (!act) return;
      const action = act.dataset.patternAction;
      const ids = (act.dataset.ids || '').split(',').map((s) => s.trim()).filter(Boolean);
      if (action === 'reload') { state.patterns = null; loadPatterns(); return; }
      if (action === 'copy') { copyText(ids.join('\n'), 'ID record pola disalin.'); return; }
      if (action === 'verify') {
        state.verify.version = null;
        switchTab('verify');
        const ta = $('#batchIds');
        if (ta) ta.value = ids.join('\n');
        const panel = $('#batchPanel');
        if (panel) panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
        runBatch();
      }
    });
    const batchVerifyBtn = $('#batchVerifyBtn');
    if (batchVerifyBtn) batchVerifyBtn.addEventListener('click', runBatch);
    const batchFillBtn = $('#batchFillBtn');
    if (batchFillBtn) batchFillBtn.addEventListener('click', fillBatchTop);
    merkle.addEventListener('change', (e) => {
      if (e.target && e.target.name === 'tamperMode') state.tamperMode = e.target.value;
    });
    merkle.addEventListener('submit', (e) => {
      const form = e.target.closest('#recordLookupForm');
      if (!form) return;
      e.preventDefault();
      const val = form.querySelector('input').value.trim().toUpperCase();
      if (!val) return;
      loadProof(val);
    });

    // Verifier Publik
    $('#verifySubmit').addEventListener('click', runVerify);
    const verifyOfflineBtn = $('#verifyOfflineBtn');
    if (verifyOfflineBtn) verifyOfflineBtn.addEventListener('click', () => {
      openOfflineModal(state.verify.result ? proofBundleFromVerify(state.verify.result) : null);
    });
    $('#verifyAutofillHash').addEventListener('click', () => autofillVerifyHash(true));
    $('#verifyPickSample').addEventListener('click', pickVerifySample);
    $('#verifyClearHistory').addEventListener('click', () => {
      state.history = [];
      saveHistory();
      renderVerifyHistory();
      toast('Riwayat verifikasi di perangkat ini dibersihkan.', 'info', 2800);
    });
    $('#verifyRecordId').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); runVerify(); } });
    $('#verifyHistory').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-history-id]');
      if (!btn) return;
      $('#verifyRecordId').value = btn.dataset.historyId;
      $('#verifyHash').value = '';
      hideVerifyError();
      runVerify();
    });
    $('#verifyResultPane').addEventListener('click', (e) => {
      const act = e.target.closest('[data-vaction]');
      if (!act) return;
      const action = act.dataset.vaction;
      const r = state.verify.result;
      if (action === 'copy') copyText(act.dataset.copy || '', 'Hash disalin.');
      else if (action === 'copy-proof') copyText(window.__verisakaProofBundle || '', 'Bukti verifikasi (JSON) disalin.');
      else if (action === 'download-bundle') {
        if (window.__verisakaProofBundleObj) downloadJson(`verisaka_bukti_${(r && r.record_id) || 'record'}.json`, window.__verisakaProofBundleObj, 'Bukti verifikasi (JSON) diunduh.');
      }
      else if (action === 'offline-verify') { if (window.__verisakaProofBundleObj) openOfflineModal(window.__verisakaProofBundleObj); }
      else if (action === 'copy-link' && r) copyVerifyLink(r.record_id);
      else if (action === 'copy-badge' && r) {
        const vq = r.version ? `?version=${encodeURIComponent(r.version)}` : '';
        const vlink = r.version ? `&v=${encodeURIComponent(r.version)}` : '';
        const origin = location.origin;
        const badge = `[![VERISAKA ${r.status}](${origin}/api/badge/${encodeURIComponent(r.record_id)}.svg${vq})](${origin}${location.pathname}?record=${encodeURIComponent(r.record_id)}${vlink})`;
        copyText(badge, 'Kode sematan badge disalin (Markdown).');
      }
      else if (action === 'open-inspector' && r) openProofById(r.record_id);
    });

    // Experiments
    $('#experimentsView').addEventListener('click', (e) => {
      const act = e.target.closest('[data-exp-action]');
      if (!act) return;
      if (act.dataset.expAction === 'retry') loadExperiments();
      else if (act.dataset.expAction === 'retry-latency') loadLatency();
      else if (act.dataset.expAction === 'rerun-latency') loadLatency(true);
    });

    // Guided tour, display effects, offline verify
    const tourBtn = $('#tourStartBtn');
    if (tourBtn) tourBtn.addEventListener('click', startTour);
    const tourNext = $('#tourNext');
    if (tourNext) tourNext.addEventListener('click', () => {
      if (state.tour.index >= TOUR_STEPS.length - 1) endTour(true);
      else showTourStep(state.tour.index + 1);
    });
    const tourPrev = $('#tourPrev');
    if (tourPrev) tourPrev.addEventListener('click', () => showTourStep(state.tour.index - 1));
    ['#tourSkip', '#tourClose'].forEach((sel) => { const el = $(sel); if (el) el.addEventListener('click', () => endTour()); });
    const fxBtn = $('#fxToggleBtn');
    if (fxBtn) fxBtn.addEventListener('click', toggleFx);
    const offlineBtn = $('#offlineVerifyBtn');
    if (offlineBtn) offlineBtn.addEventListener('click', runOfflineVerify);
    window.addEventListener('resize', () => { if (state.tour.active) positionTourSpot(); });
    let tourRaf = false;
    window.addEventListener('scroll', () => {
      if (!state.tour.active || tourRaf) return;
      tourRaf = true;
      requestAnimationFrame(() => { tourRaf = false; positionTourSpot(); });
    }, { passive: true });
  }

  function bindModalEvents() {
    $$('[data-close-modal]').forEach((btn) => btn.addEventListener('click', () => closeModal(btn.dataset.closeModal)));
    $$('.modal-backdrop').forEach((bd) => bd.addEventListener('mousedown', (e) => { if (e.target === bd) closeModal(bd.id); }));

    // Import modal
    const dropzone = $('#dropzone');
    const fileInput = $('#fileInput');
    dropzone.addEventListener('click', () => { fileInput.value = ''; fileInput.click(); });
    dropzone.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInput.value = ''; fileInput.click(); } });
    fileInput.addEventListener('change', () => handleImportFile(fileInput.files && fileInput.files[0]));
    ['dragenter', 'dragover'].forEach((evt) => dropzone.addEventListener(evt, (e) => { e.preventDefault(); e.stopPropagation(); dropzone.classList.add('dragover'); }));
    ['dragleave', 'drop'].forEach((evt) => dropzone.addEventListener(evt, (e) => { e.preventDefault(); e.stopPropagation(); dropzone.classList.remove('dragover'); }));
    dropzone.addEventListener('drop', (e) => { const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]; if (f) handleImportFile(f); });
    $('#importSubmit').addEventListener('click', submitImport);
    const importPreviewEl = $('#importPreview');
    if (importPreviewEl) importPreviewEl.addEventListener('change', (e) => {
      const sel = e.target.closest('select[data-map-field]');
      if (!sel) return;
      hideModalError('importError');
      $('#importSubmit').disabled = true;
      refreshImportPreview(currentImportMapping());
    });

    // Generate modal
    $('#genRate').addEventListener('input', (e) => { $('#genRateValue').textContent = `${e.target.value}%`; });
    $('#generateSubmit').addEventListener('click', submitGenerate);

    document.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && String(e.key).toLowerCase() === 'k') {
        e.preventDefault();
        const palette = $('#commandModal');
        if (palette && !palette.hidden) closeModal('commandModal');
        else openCommandPalette();
        return;
      }
      if (e.key === '/' && !e.metaKey && !e.ctrlKey && !e.altKey) {
        const t = e.target;
        const typing = t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable);
        if (!typing && $$('.modal-backdrop').every((m) => m.hidden)) {
          e.preventDefault();
          switchTab('audit');
          setTimeout(() => { const s = $('#txSearch'); if (s) { s.focus(); s.scrollIntoView({ block: 'center', behavior: 'smooth' }); } }, 110);
        }
        return;
      }
      if (e.key !== 'Escape') return;
      const open = $$('.modal-backdrop').filter((m) => !m.hidden);
      if (open.length) closeModal(open[open.length - 1].id);
      else if (state.tour.active) endTour();
      else closeSidebar();
    });
  }

  function renderFatal(err) {
    const grid = $('#metricGrid');
    if (grid) {
      grid.innerHTML = `<article class="panel" style="grid-column:1/-1"><div class="empty-state"><strong>VERISAKA belum bisa terhubung</strong>${esc(err && err.message ? err.message : 'Terjadi kesalahan saat memuat data awal.')}<div style="margin-top:14px"><button type="button" class="btn btn-primary" id="fatalRetry">${icon('reset')} Muat ulang</button></div></div></article>`;
      const retry = $('#fatalRetry');
      if (retry) retry.addEventListener('click', () => location.reload());
    }
    toast('Gagal memuat data awal dari server.', 'error', 5200);
  }

  async function init() {
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('/sw.js').catch(() => { /* offline shell optional */ });
    }
    let savedFx = null;
    try { savedFx = localStorage.getItem('verisaka_fx'); } catch (err) { /* ignore */ }
    const reduceMotion = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
    applyFxSetting(savedFx === 'lite' || (savedFx === null && reduceMotion), false);
    bindGlobalEvents();
    bindModalEvents();
    bindChartTooltip();
    initScrollTop();
    const kbd = $('#cmdKbd');
    if (kbd && /Mac|iPhone|iPad/i.test(navigator.platform || '')) kbd.textContent = '⌘ K';
    renderVerifyHistory();
    renderVerifyResult();
    const hashTab = (location.hash || '').replace('#', '');
    const initial = TABS[hashTab] ? hashTab : 'audit';
    try {
      const [cfg, ov] = await Promise.all([
        api('/api/config').catch(() => null),
        api('/api/overview'),
      ]);
      applyConfig(cfg || { demo_mode: true });
      applyOverview(ov);
      switchTab(initial, { initial: true, skipLoad: true });
      if (initial === 'audit') loadTransactions();
      else if (initial === 'merkle') loadProof();
      else if (initial === 'experiments') loadExperiments();
      loadSimulator();
      loadCalibration();
      loadPatterns();
      const query = new URLSearchParams(location.search);
      const recordParam = query.get('record');
      const versionParam = query.get('v');
      if (recordParam) await openVerifierWithRecord(recordParam, { autoRun: true, version: versionParam });
    } catch (err) {
      renderFatal(err);
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
