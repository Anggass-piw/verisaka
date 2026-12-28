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
  const EXP_DEFAULT = () => ({ loaded: false, loading: false, summary: null, latency: null, latencyLoading: false, error: null, latencyError: null });

  const state = {
    overview: null,
    activeTab: 'audit',
    tx: { page: 1, risk: 'all', search: '', category: '', sort: 'ledger', pageSize: PAGE_SIZE, data: null, loading: false, expanded: null, seq: 0 },
    proof: null,
    proofLoading: false,
    proofError: null,
    tamperMode: 'silent',
    tamperResult: null,
    proofSeq: 0,
    verify: { loading: false, result: null, error: null },
    exp: EXP_DEFAULT(),
    history: loadHistory(),
    pendingFile: null,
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
      if (tab === 'merkle' && !state.proof && !state.proofLoading) loadProof();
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
        <button type="button" class="btn btn-sm btn-ghost" data-action="restore" ${integ._restoring ? 'disabled' : ''}>${icon('reset')} Pulihkan Data</button>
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
      category: state.tx.category, sort: state.tx.sort,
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
        </div>
      </td></tr>`;
  }

  function renderTransactions() {
    const data = state.tx.data;
    const tbody = $('#txBody');
    tbody.classList.remove('is-fetching');
    if (!data) return;
    const activeFilter = state.tx.risk !== 'all' || state.tx.category || state.tx.search;
    const clearBtn = $('#clearFiltersBtn');
    if (clearBtn) clearBtn.hidden = !activeFilter;
    $('#tableSubtitle').textContent = activeFilter
      ? `${fmtNum(data.total)} transaksi cocok dengan filter aktif · klik baris untuk melihat alasan lengkap`
      : `Seluruh transaksi beserta skor dan alasan dari AI Watchdog · klik baris untuk detail`;
    if (!data.items.length) {
      tbody.innerHTML = `<tr><td colspan="7"><div class="empty-state"><strong>Tidak ada transaksi yang cocok</strong>Coba ubah filter risiko, kategori, atau kata kunci pencarian.</div></td></tr>`;
      $('#txFooter').innerHTML = '';
      return;
    }
    tbody.innerHTML = data.items.map((item) => {
      const expanded = state.tx.expanded === item.id;
      return `
        <tr class="tx-row ${expanded ? 'expanded' : ''}" data-id="${esc(item.id)}" tabindex="0" aria-expanded="${expanded}">
          <td>
            <div class="tx-recipient" title="${esc(item.recipient)}">${esc(item.recipient)}</div>
            <div class="tx-id-line"><span class="mono">${esc(item.id)}</span><span class="tx-village">· ${esc(item.village)}</span></div>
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
    state.tx.page = 1;
    state.tx.expanded = null;
    const search = $('#txSearch');
    if (search) search.value = '';
    const cat = $('#categoryFilter');
    if (cat) cat.value = '';
    renderRiskFilter();
    loadTransactions();
  }

  function exportAuditCsv() {
    const params = new URLSearchParams({
      risk: state.tx.risk, search: state.tx.search, category: state.tx.category, sort: state.tx.sort,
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

    const mismatchHtml = !okLedger ? `
      <div class="mismatch-box">
        <strong>${icon('alert')} Temuan integritas</strong>
        ${(integ.mismatches && integ.mismatches.length)
          ? `<ul>${integ.mismatches.map((m) => `<li><span class="mono">${esc(m.id)}</span><span>${esc(m.reason)}</span></li>`).join('')}</ul>`
          : `<div>${esc(integ.note || 'Merkle Root tidak cocok dengan anchor.')}</div>`}
      </div>` : '';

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
        <div class="status-timestamp">Di-anchor ${esc(fmtUtcToWib(p.anchored_at))} · ${okLedger ? 'pemeriksaan ulang' : 'terakhir diperiksa'} ${fmtNum(integ.checked_rows || p.row_count)} record dalam ${fmtMs(integ.elapsed_ms || 0)} ms.</div>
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
    if (okLedger && !state.tamperResult) {
      tamperCard = `
        <article class="panel tamper-card">
          <div class="tamper-head">
            <span class="tamper-icon">${icon('zap')}</span>
            <div><h3>Simulasi Tampering</h3><p>Ubah data langsung di SQLite tanpa memperbarui anchor. Sistem harus mendeteksinya.</p></div>
          </div>
          <div class="mode-options">
            <label class="mode-option"><input type="radio" name="tamperMode" value="silent" ${state.tamperMode === 'silent' ? 'checked' : ''}><span class="mode-radio"></span><div><strong>Ubah nominal (senyap)</strong><small>Hanya nominal di database yang berubah.</small></div></label>
            <label class="mode-option"><input type="radio" name="tamperMode" value="rehash" ${state.tamperMode === 'rehash' ? 'checked' : ''}><span class="mode-radio"></span><div><strong>Ubah nominal + hash ulang lokal</strong><small>Hash baris diperbarui; anchor tetap lama.</small></div></label>
          </div>
          <div class="tamper-btn-row">
            <button type="button" class="btn btn-danger" data-action="tamper">${icon('zap')} <span>Simulasikan Tampering</span></button>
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
          ${tr ? `<div class="tamper-result">
            <strong>Perubahan berhasil diterapkan di SQLite</strong>
            Record <span class="mono">${esc(tr.record_id)}</span> · mode ${tr.mode === 'silent' ? 'senyap' : 'hash ulang lokal'}.
            <div class="amount-diff"><span class="old">${fmtRp(tr.old_amount)}</span><span class="arrow">→</span><span class="new">${fmtRp(tr.new_amount)}</span></div>
            <div class="digit-change">Digit ke-${tr.changed_digit.position_from_left} diubah: ${tr.changed_digit.old} → ${tr.changed_digit.new}. Anchor tidak diperbarui.</div>
          </div>` : ''}
          <div class="tamper-btn-row">
            ${okLedger ? `<button type="button" class="btn btn-danger" data-action="tamper">${icon('zap')} <span>Simulasikan Tampering</span></button>` : `<button type="button" class="btn btn-primary" data-action="restore">${icon('reset')} <span>Pulihkan Data Bersih</span></button>`}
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
            <button type="button" class="btn btn-ghost btn-sm" data-action="copy-leaf">${icon('copy')} Salin leaf saat ini</button>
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
    state.tx = { page: 1, risk: 'all', search: '', category: '', sort: 'ledger', pageSize: PAGE_SIZE, data: null, loading: false, expanded: null, seq: state.tx.seq };
    state.proof = null;
    state.proofLoading = false;
    state.proofError = null;
    state.tamperResult = null;
    state.tamperMode = 'silent';
    state.exp = EXP_DEFAULT();
    state.verify = { loading: false, result: null, error: null };

    const search = $('#txSearch');
    if (search) search.value = '';
    const cat = $('#categoryFilter');
    if (cat) cat.value = '';
    const sortSel = $('#sortSelect');
    if (sortSel) sortSel.value = 'ledger';
    const pageSel = $('#pageSizeSelect');
    if (pageSel) pageSel.value = String(PAGE_SIZE);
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

    const bundle = JSON.stringify({
      record_id: r.record_id, status: r.status, hash_provided: r.hash_provided, hash_matches: r.hash_matches,
      leaf_current: r.current_leaf, leaf_committed: r.committed_leaf, proof_valid: r.proof_valid,
      proof: r.proof, anchor_root: r.anchor_root, complexity: r.complexity,
      verification_ms: r.verification_ms, checked_at: r.checked_at,
    }, null, 2);
    window.__verisakaProofBundle = bundle;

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
          <div class="result-actions">
            <button type="button" class="btn btn-sm solid" data-vaction="copy-proof">${icon('copy')} Salin bukti JSON</button>
            <button type="button" class="btn btn-sm" data-vaction="open-inspector">${icon('tree')} Buka di Inspector</button>
          </div>
          <details class="result-proof-details"><summary>Lihat proof JSON &amp; detail teknis</summary><pre class="result-proof-pre">${esc(bundle)}</pre></details>
          <div class="result-footnote">Diverifikasi terhadap anchor ${esc(fmtUtcToWib(r.anchored_at))}. Tidak perlu login, tanpa biaya gas, tanpa sinkronisasi node.</div>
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
      const res = await api('/api/verify', { method: 'POST', body: { record_id: id, hash: hashInput.value.trim() || null } });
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
      const p = await api(`/api/ledger/proof?record_id=${encodeURIComponent(id)}`);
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
    $('#verifyRecordId').value = id;
    $('#verifyHash').value = '';
    hideVerifyError();
    await autofillVerifyHash(false);
  }

  async function openVerifierWithRecord(id, opts = {}) {
    switchTab('verify', { keepScroll: true });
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

  function openImportModal() {
    state.pendingFile = null;
    const input = $('#fileInput');
    if (input) input.value = '';
    $('#dropzone').classList.remove('has-file', 'dragover');
    $('#dropzoneTitle').textContent = 'Tarik file CSV ke sini, atau klik untuk memilih';
    $('#dropzoneSub').textContent = 'Maksimal 8 MB dan 25.000 baris · pemisah koma, titik koma, atau tab';
    $('#dropzoneFile').hidden = true;
    $('#dropzoneFile').innerHTML = '';
    $('#importSubmit').disabled = true;
    hideModalError('importError');
    openModal('importModal');
  }

  function handleImportFile(file) {
    if (!file) return;
    hideModalError('importError');
    const name = file.name || 'dataset.csv';
    if (!/\.(csv|txt)$/i.test(name)) {
      state.pendingFile = null;
      showModalError('importError', 'Format file harus .csv atau .txt.');
      return;
    }
    if (file.size > 8 * 1024 * 1024) {
      state.pendingFile = null;
      showModalError('importError', 'Ukuran file melebihi batas 8 MB.');
      return;
    }
    state.pendingFile = file;
    $('#dropzone').classList.add('has-file');
    $('#dropzoneTitle').textContent = 'File siap diproses';
    $('#dropzoneSub').textContent = 'Klik atau tarik file lain untuk mengganti pilihan.';
    $('#dropzoneFile').hidden = false;
    $('#dropzoneFile').innerHTML = `${icon('file')}<span>${esc(name)} · ${fmtFileSize(file.size)}</span>`;
    $('#importSubmit').disabled = false;
  }

  async function submitImport() {
    if (!state.pendingFile) return;
    const btn = $('#importSubmit');
    hideModalError('importError');
    setBtnLoading(btn, true, `${icon('zap')} Mengaudit &amp; mengunci…`);
    try {
      const text = await state.pendingFile.text();
      const res = await api('/api/dataset/upload', { method: 'POST', body: { filename: state.pendingFile.name, csv_text: text } });
      setBtnLoading(btn, false);
      closeModal('importModal');
      resetAfterReplace(res.overview, { tab: 'audit' });
      toast(res.message || 'Dataset berhasil diimpor dan di-anchor.', 'success', 5200);
    } catch (err) {
      setBtnLoading(btn, false);
      showModalError('importError', err.message);
    }
  }

  function openGenerateModal() {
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
      { id: 'copy-root', group: 'Aksi', label: 'Salin Merkle Root', hint: 'SHA-256', icon: 'copy', keywords: 'anchor root hash salin', run: () => { const root = state.overview && state.overview.anchor && state.overview.anchor.root; if (root) copyText(root, 'Merkle Root disalin.'); else toast('Merkle Root belum tersedia.', 'info'); } },
      { id: 'rerun-latency', group: 'Aksi', label: 'Ukur ulang benchmark latensi', hint: '100.000 record', icon: 'rotate', keywords: 'benchmark ulang latensi eksperimen', run: () => { switchTab('experiments'); if (state.exp.summary && !state.exp.latencyLoading) loadLatency(true); else if (!state.exp.loaded && !state.exp.loading) loadExperiments(); } },
      { id: 'generate', group: 'Dataset', label: 'Generate data sintetis', hint: 'Seed & anomali', icon: 'sparkles', keywords: 'buat data sintetis demo seed', run: openGenerateModal },
      { id: 'import', group: 'Dataset', label: 'Impor data publik CSV', hint: 'Upload', icon: 'upload', keywords: 'unggah upload csv data publik', run: openImportModal },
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
      if (action === 'verify-proof') { openVerifierWithRecord(p.record.id, { autoRun: true }); return; }
    });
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
      if (action === 'copy') copyText(act.dataset.copy || '', 'Hash disalin.');
      else if (action === 'copy-proof') copyText(window.__verisakaProofBundle || '', 'Bukti verifikasi (JSON) disalin.');
      else if (action === 'open-inspector' && state.verify.result) openProofById(state.verify.result.record_id);
    });

    // Experiments
    $('#experimentsView').addEventListener('click', (e) => {
      const act = e.target.closest('[data-exp-action]');
      if (!act) return;
      if (act.dataset.expAction === 'retry') loadExperiments();
      else if (act.dataset.expAction === 'retry-latency') loadLatency();
      else if (act.dataset.expAction === 'rerun-latency') loadLatency(true);
    });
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
      const ov = await api('/api/overview');
      applyOverview(ov);
      switchTab(initial, { initial: true, skipLoad: true });
      if (initial === 'audit') loadTransactions();
      else if (initial === 'merkle') loadProof();
      else if (initial === 'experiments') loadExperiments();
    } catch (err) {
      renderFatal(err);
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
