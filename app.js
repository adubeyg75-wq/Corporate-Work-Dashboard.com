/* ============================================================
   CogexAI · Work Tracker
   Single-employee outreach tracker with local persistence.
   ============================================================ */

(() => {
  'use strict';

  /* ------------------------------------------------------------
     Config
     ------------------------------------------------------------ */

  const STORAGE_KEY = 'cogexai.worktracker.v1';
  const AUTH_KEY = 'cogexai.worktracker.auth';
  const NAME_HASH = '8ca7c14ab2f6802fe9b32bd6125e2ac76a2f515c26d4c7fcedce93a809f1c222';
  const PASS_HASH = '72efa8667b2ea5e4070de3528fbd55fe8bab06f5f739abb75a9229c01f829626';

  /* ------------------------------------------------------------
     Tiny helpers
     ------------------------------------------------------------ */

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const pad2 = (n) => String(n).padStart(2, '0');

  const dayKey = (date) =>
    `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}`;

  function parseDayKey(key) {
    const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(key || '');
    if (!match) return null;
    const date = new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
    return Number.isFinite(date.getTime()) ? date : null;
  }

  function fmtTime(iso) {
    const date = new Date(iso);
    if (!Number.isFinite(date.getTime())) return '—';
    return date.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
  }

  function fmtLongDate(date) {
    return date.toLocaleDateString(undefined, {
      weekday: 'long', day: 'numeric', month: 'long',
    });
  }

  function fmtDate(key) {
    const date = parseDayKey(key);
    if (!date) return key || '—';
    return date.toLocaleDateString(undefined, {
      weekday: 'short', day: 'numeric', month: 'short', year: 'numeric',
    });
  }

  function durationMs(startIso, endIso) {
    const start = Date.parse(startIso);
    const end = Date.parse(endIso);
    if (!Number.isFinite(start) || !Number.isFinite(end)) return 0;
    return Math.max(0, end - start);
  }

  function fmtDuration(ms) {
    const totalMinutes = Math.round(ms / 60000);
    const hours = Math.floor(totalMinutes / 60);
    const minutes = totalMinutes % 60;
    if (hours === 0) return `${minutes}m`;
    if (minutes === 0) return `${hours}h`;
    return `${hours}h ${minutes}m`;
  }

  function greeting() {
    const hour = new Date().getHours();
    if (hour < 12) return 'Good morning';
    if (hour < 17) return 'Good afternoon';
    if (hour < 21) return 'Good evening';
    return 'Working late';
  }

  function uid() {
    if (window.crypto && typeof window.crypto.randomUUID === 'function') {
      return window.crypto.randomUUID();
    }
    return `r-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 9)}`;
  }

  /* ------------------------------------------------------------
     SHA-256 (used only to avoid storing the shared credentials
     in plain text in this static bundle — see README)
     ------------------------------------------------------------ */

  const SHA_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;

  function sha256(input) {
    const data = new TextEncoder().encode(String(input));
    const bitLength = data.length * 8;
    const totalLength = (((data.length + 8) >> 6) + 1) << 6;
    const buffer = new Uint8Array(totalLength);
    buffer.set(data);
    buffer[data.length] = 0x80;

    const view = new DataView(buffer.buffer);
    view.setUint32(totalLength - 8, Math.floor(bitLength / 0x100000000));
    view.setUint32(totalLength - 4, bitLength >>> 0);

    const H = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    const W = new Uint32Array(64);

    for (let offset = 0; offset < totalLength; offset += 64) {
      for (let i = 0; i < 16; i += 1) {
        W[i] = view.getUint32(offset + i * 4);
      }
      for (let i = 16; i < 64; i += 1) {
        const w15 = W[i - 15];
        const w2 = W[i - 2];
        const s0 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >>> 3);
        const s1 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
      }

      let a = H[0], b = H[1], c = H[2], d = H[3];
      let e = H[4], f = H[5], g = H[6], h = H[7];

      for (let i = 0; i < 64; i += 1) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + SHA_K[i] + W[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;

        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }

      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
      H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
      H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }

    return Array.from(H, (word) => word.toString(16).padStart(8, '0')).join('');
  }

  /* ------------------------------------------------------------
     State & persistence
     ------------------------------------------------------------ */

  function emptyState() {
    return { rows: [], active: null, timings: [] };
  }

  let state = loadState();
  let currentView = 'work';
  let saveTimer = null;
  let saveLabelTimer = null;
  let storageWarned = false;
  let checkoutOutIso = '';
  let lastExport = null;
  let lastFocusedElement = null;

  function loadState() {
    const fresh = emptyState();
    let parsed;
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return fresh;
      parsed = JSON.parse(raw);
    } catch {
      return fresh;
    }
    if (!parsed || typeof parsed !== 'object') return fresh;

    if (Array.isArray(parsed.rows)) {
      fresh.rows = parsed.rows
        .filter((row) => row && typeof row === 'object')
        .map((row) => ({
          id: typeof row.id === 'string' && row.id ? row.id : uid(),
          client: typeof row.client === 'string' ? row.client : '',
          message: typeof row.message === 'string' ? row.message : '',
        }));
    }

    const active = parsed.active;
    if (active && typeof active === 'object'
      && Number.isFinite(Date.parse(active.checkIn))) {
      fresh.active = {
        date: typeof active.date === 'string' && parseDayKey(active.date)
          ? active.date
          : dayKey(new Date(active.checkIn)),
        checkIn: active.checkIn,
        exported: Boolean(active.exported),
      };
    }

    if (Array.isArray(parsed.timings)) {
      fresh.timings = parsed.timings
        .filter((entry) => entry && typeof entry === 'object'
          && Number.isFinite(Date.parse(entry.checkIn))
          && Number.isFinite(Date.parse(entry.checkOut)))
        .map((entry) => ({
          id: typeof entry.id === 'string' && entry.id ? entry.id : uid(),
          date: typeof entry.date === 'string' && parseDayKey(entry.date)
            ? entry.date
            : dayKey(new Date(entry.checkIn)),
          checkIn: entry.checkIn,
          checkOut: entry.checkOut,
        }));
    }

    return fresh;
  }

  function persist(immediate = false) {
    clearTimeout(saveTimer);
    const write = () => {
      try {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
      } catch {
        if (!storageWarned) {
          storageWarned = true;
          toast('Browser storage is unavailable. Your data may not be saved.', true);
        }
      }
    };
    if (immediate) write();
    else saveTimer = setTimeout(write, 180);
  }

  /* ------------------------------------------------------------
     DOM references
     ------------------------------------------------------------ */

  const el = {
    // auth
    authScreen: $('#authScreen'),
    loginForm: $('#loginForm'),
    loginName: $('#loginName'),
    loginPassword: $('#loginPassword'),
    loginBtn: $('#loginBtn'),
    loginError: $('#loginError'),
    togglePassword: $('#togglePassword'),
    // app shell
    appScreen: $('#appScreen'),
    sidebar: $('#sidebar'),
    sidebarClose: $('#sidebarClose'),
    scrim: $('#scrim'),
    menuBtn: $('#menuBtn'),
    logoutBtn: $('#logoutBtn'),
    pageTitle: $('#pageTitle'),
    eyebrow: $('#eyebrow'),
    statusChip: $('#statusChip'),
    statusText: $('#statusText'),
    // work
    workView: $('#workView'),
    timingsView: $('#timingsView'),
    checkinCard: $('#checkinCard'),
    checkinDateText: $('#checkinDateText'),
    checkInBtn: $('#checkInBtn'),
    dayDoneCard: $('#dayDoneCard'),
    dayDoneSummary: $('#dayDoneSummary'),
    viewTimingsBtn: $('#viewTimingsBtn'),
    workCard: $('#workCard'),
    staleBanner: $('#staleBanner'),
    staleText: $('#staleText'),
    rows: $('#rows'),
    addRowBtn: $('#addRowBtn'),
    countPill: $('#countPill'),
    navRowCount: $('#navRowCount'),
    saveState: $('#saveState'),
    sheetEmpty: $('#sheetEmpty'),
    exportBtn: $('#exportBtn'),
    // timings
    statDays: $('#statDays'),
    statTotal: $('#statTotal'),
    statAvg: $('#statAvg'),
    historyCount: $('#historyCount'),
    timingsEmpty: $('#timingsEmpty'),
    timingsTableWrap: $('#timingsTableWrap'),
    timingsBody: $('#timingsBody'),
    // sidebar today
    sideDate: $('#sideDate'),
    sideCheckIn: $('#sideCheckIn'),
    sideCheckOut: $('#sideCheckOut'),
    sideCheckOutBtn: $('#sideCheckOutBtn'),
    sideNote: $('#sideNote'),
    // modals
    exportModal: $('#exportModal'),
    exportCount: $('#exportCount'),
    exportCheckIn: $('#exportCheckIn'),
    exportCancel: $('#exportCancel'),
    exportConfirm: $('#exportConfirm'),
    checkoutModal: $('#checkoutModal'),
    checkoutIcon: $('#checkoutIcon'),
    checkoutTitle: $('#checkoutTitle'),
    checkoutDesc: $('#checkoutDesc'),
    checkoutIn: $('#checkoutIn'),
    checkoutOut: $('#checkoutOut'),
    checkoutDuration: $('#checkoutDuration'),
    downloadHint: $('#downloadHint'),
    downloadAgainBtn: $('#downloadAgainBtn'),
    checkoutLater: $('#checkoutLater'),
    checkoutConfirm: $('#checkoutConfirm'),
    toasts: $('#toasts'),
  };

  const authScreen = el.authScreen;
  const appScreen = el.appScreen;

  /* ------------------------------------------------------------
     Toast
     ------------------------------------------------------------ */

  function toast(message, isError = false) {
    const node = document.createElement('div');
    node.className = `toast${isError ? ' is-error' : ''}`;
    node.setAttribute('role', 'status');
    node.innerHTML = `<svg class="icon"><use href="#i-${isError ? 'alert' : 'check'}"></use></svg>`;
    const text = document.createElement('span');
    text.textContent = message;
    node.appendChild(text);
    el.toasts.appendChild(node);

    setTimeout(() => {
      node.classList.add('is-out');
      setTimeout(() => node.remove(), 240);
    }, 3200);
  }

  /* ------------------------------------------------------------
     Authentication
     ------------------------------------------------------------ */

  function isAuthed() {
    try {
      return sessionStorage.getItem(AUTH_KEY) === '1';
    } catch {
      return false;
    }
  }

  function setAuthed(value) {
    try {
      if (value) sessionStorage.setItem(AUTH_KEY, '1');
      else sessionStorage.removeItem(AUTH_KEY);
    } catch {
      /* session storage may be blocked; access still works for this page */
    }
  }

  function showLoginError(message) {
    const text = el.loginError.querySelector('span');
    if (text) text.textContent = message;
    el.loginError.hidden = false;
    el.loginForm.classList.remove('shake');
    void el.loginForm.offsetWidth;
    el.loginForm.classList.add('shake');
    el.loginPassword.select();
  }

  function handleLogin(event) {
    event.preventDefault();
    el.loginError.hidden = true;

    const name = el.loginName.value.trim().toLowerCase();
    const password = el.loginPassword.value;

    if (!name || !password) {
      showLoginError('Please enter both your name and password.');
      return;
    }

    let valid = false;
    try {
      valid = sha256(name) === NAME_HASH && sha256(password) === PASS_HASH;
    } catch {
      valid = false;
    }

    if (!valid) {
      showLoginError('Incorrect name or password. Please try again.');
      return;
    }

    setAuthed(true);
    el.loginPassword.value = '';
    enterApp();
  }

  function enterApp() {
    authScreen.hidden = true;
    appScreen.hidden = false;
    currentView = 'work';
    setView('work');
    renderAll();
    window.scrollTo(0, 0);
  }

  function handleLogout() {
    setAuthed(false);
    window.location.reload();
  }

  function togglePasswordVisibility() {
    const showing = el.loginPassword.type === 'text';
    el.loginPassword.type = showing ? 'password' : 'text';
    el.togglePassword.setAttribute('aria-pressed', String(!showing));
    el.togglePassword.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
    el.togglePassword.innerHTML = `<svg class="icon"><use href="#i-${showing ? 'eye' : 'eye-off'}"></use></svg>`;
    el.loginPassword.focus();
  }

  /* ------------------------------------------------------------
     View switching
     ------------------------------------------------------------ */

  function setView(view) {
    currentView = view === 'timings' ? 'timings' : 'work';

    $$('.nav-item').forEach((button) => {
      button.classList.toggle('is-active', button.dataset.view === currentView);
    });

    el.workView.hidden = currentView !== 'work';
    el.timingsView.hidden = currentView !== 'timings';

    if (currentView === 'work') {
      el.pageTitle.textContent = 'Work log';
      el.eyebrow.textContent = greeting();
    } else {
      el.pageTitle.textContent = 'Timings';
      el.eyebrow.textContent = 'Attendance history';
    }

    closeSidebar();
    window.scrollTo(0, 0);
  }

  function openSidebar() {
    el.sidebar.classList.add('is-open');
    el.scrim.hidden = false;
  }

  function closeSidebar() {
    el.sidebar.classList.remove('is-open');
    el.scrim.hidden = true;
  }

  /* ------------------------------------------------------------
     Render: sidebar / status / work / timings
     ------------------------------------------------------------ */

  function renderAll() {
    const today = new Date();
    el.checkinDateText.textContent = fmtLongDate(today);
    el.sideDate.textContent = today.toLocaleDateString(undefined, {
      weekday: 'short', day: 'numeric', month: 'short',
    });

    if (currentView === 'work') el.eyebrow.textContent = greeting();

    renderStatus();
    renderSidebar();
    renderWork();
    renderTimings();
  }

  function renderStatus() {
    const today = dayKey(new Date());
    const completedToday = state.timings.find((entry) => entry.date === today);

    el.statusChip.classList.remove('is-active', 'is-done');

    if (state.active) {
      el.statusChip.classList.add('is-active');
      el.statusText.textContent = `Checked in · ${fmtTime(state.active.checkIn)}`;
    } else if (completedToday) {
      el.statusChip.classList.add('is-done');
      el.statusText.textContent = `Day complete · ${fmtDuration(
        durationMs(completedToday.checkIn, completedToday.checkOut)
      )}`;
    } else {
      el.statusText.textContent = 'Not checked in';
    }
  }

  function renderSidebar() {
    const today = dayKey(new Date());
    const completedToday = state.timings.find((entry) => entry.date === today);

    el.sideCheckOutBtn.hidden = true;

    if (state.active) {
      el.sideCheckIn.textContent = fmtTime(state.active.checkIn);
      el.sideCheckOut.textContent = '—';
      el.sideCheckOutBtn.hidden = false;

      if (state.active.date !== today) {
        el.sideNote.textContent = `Session started ${fmtDate(state.active.date)}.`;
      } else if (state.active.exported) {
        el.sideNote.textContent = 'Report exported. Check out when you are done.';
      } else {
        el.sideNote.textContent = 'You are checked in and tracking.';
      }
    } else if (completedToday) {
      el.sideCheckIn.textContent = fmtTime(completedToday.checkIn);
      el.sideCheckOut.textContent = fmtTime(completedToday.checkOut);
      el.sideNote.textContent = `Logged ${fmtDuration(
        durationMs(completedToday.checkIn, completedToday.checkOut)
      )} today.`;
    } else {
      el.sideCheckIn.textContent = '—';
      el.sideCheckOut.textContent = '—';
      el.sideNote.textContent = 'Check in to start your day.';
    }
  }

  function renderWork() {
    const today = dayKey(new Date());
    const active = state.active;
    const completedToday = state.timings.find((entry) => entry.date === today);

    el.checkinCard.hidden = Boolean(active || completedToday);
    el.dayDoneCard.hidden = !(completedToday && !active);

    if (completedToday && !active) {
      el.dayDoneSummary.textContent = `Checked in at ${fmtTime(completedToday.checkIn)} and out at ${fmtTime(completedToday.checkOut)} · ${fmtDuration(
        durationMs(completedToday.checkIn, completedToday.checkOut)
      )} logged.`;
    }

    el.workCard.hidden = !(active || state.rows.length > 0);

    if (active && active.date !== today) {
      el.staleBanner.hidden = false;
      el.staleText.textContent = `You are still checked in from ${fmtDate(active.date)} at ${fmtTime(active.checkIn)}. Check out to close that session.`;
    } else {
      el.staleBanner.hidden = true;
    }

    renderRows();
  }

  function renderRows() {
    const fragment = document.createDocumentFragment();
    state.rows.forEach((row, index) => fragment.appendChild(buildRow(row, index)));
    el.rows.replaceChildren(fragment);
    updateCounts();
  }

  function buildRow(row, index) {
    const rowEl = document.createElement('div');
    rowEl.className = 'sheet-row';
    rowEl.dataset.id = row.id;

    const number = document.createElement('span');
    number.className = 'row-index';
    number.textContent = String(index + 1);

    const client = buildCellWrap('Client name', 'client', row.client, 'Client name');
    const message = buildCellWrap('Message', 'message', row.message, 'Message sent…');

    const actions = document.createElement('div');
    actions.className = 'row-del-wrap';
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'row-del';
    remove.title = 'Delete row';
    remove.setAttribute('aria-label', `Delete client ${index + 1}`);
    remove.innerHTML = '<svg class="icon"><use href="#i-trash"></use></svg>';
    actions.appendChild(remove);

    rowEl.append(number, client, message, actions);
    return rowEl;
  }

  function buildCellWrap(label, field, value, placeholder) {
    const wrap = document.createElement('div');
    wrap.className = 'row-cell';

    const labelEl = document.createElement('span');
    labelEl.className = 'cell-label';
    labelEl.textContent = label;

    const cell = document.createElement('div');
    cell.className = 'cell';
    cell.contentEditable = 'true';
    cell.spellcheck = false;
    cell.dataset.field = field;
    cell.dataset.placeholder = placeholder;
    cell.setAttribute('role', 'textbox');
    cell.setAttribute('aria-label', label);
    cell.setAttribute('aria-multiline', 'true');
    cell.textContent = value || '';

    wrap.append(labelEl, cell);
    return wrap;
  }

  function updateCounts() {
    const filled = state.rows.filter(
      (row) => row.client.trim() || row.message.trim()
    ).length;

    el.countPill.textContent = `${filled} client${filled === 1 ? '' : 's'}`;
    el.navRowCount.textContent = String(filled);
    el.exportBtn.disabled = filled === 0;
    el.sheetEmpty.hidden = state.rows.length > 0;
  }

  function renderTimings() {
    const completed = [...state.timings].sort((a, b) => {
      const left = `${a.date}T${a.checkIn}`;
      const right = `${b.date}T${b.checkIn}`;
      return right.localeCompare(left);
    });

    const totalMs = completed.reduce(
      (sum, entry) => sum + durationMs(entry.checkIn, entry.checkOut), 0
    );

    el.statDays.textContent = String(completed.length);
    el.statTotal.textContent = completed.length ? fmtDuration(totalMs) : '0h';
    el.statAvg.textContent = completed.length
      ? fmtDuration(totalMs / completed.length)
      : '—';

    const sessionCount = completed.length + (state.active ? 1 : 0);
    el.historyCount.textContent = `${sessionCount} session${sessionCount === 1 ? '' : 's'}`;
    el.timingsEmpty.hidden = sessionCount > 0;
    el.timingsTableWrap.hidden = sessionCount === 0;

    const fragment = document.createDocumentFragment();

    if (state.active) {
      fragment.appendChild(buildTimingRow({
        date: state.active.date,
        checkIn: state.active.checkIn,
        checkOut: new Date().toISOString(),
        live: true,
      }));
    }

    completed.forEach((entry) => fragment.appendChild(buildTimingRow(entry)));
    el.timingsBody.replaceChildren(fragment);
  }

  function buildTimingRow(entry) {
    const row = document.createElement('tr');
    const date = parseDayKey(entry.date);
    const today = dayKey(new Date());

    const dateCell = document.createElement('td');
    const main = document.createElement('span');
    main.className = 'date-main';
    main.textContent = date
      ? date.toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', month: 'short' })
      : entry.date;
    const sub = document.createElement('span');
    sub.className = 'date-sub';
    sub.textContent = entry.date === today
      ? `${date ? date.getFullYear() : ''} · Today`
      : String(date ? date.getFullYear() : '');
    dateCell.append(main, sub);

    const inCell = document.createElement('td');
    inCell.className = 'mono';
    inCell.textContent = fmtTime(entry.checkIn);

    const outCell = document.createElement('td');
    outCell.className = 'mono';
    outCell.textContent = entry.live ? '—' : fmtTime(entry.checkOut);

    const durCell = document.createElement('td');
    const pill = document.createElement('span');
    pill.className = 'dur-pill';
    pill.textContent = fmtDuration(durationMs(entry.checkIn, entry.checkOut));
    durCell.appendChild(pill);

    const statusCell = document.createElement('td');
    const status = document.createElement('span');
    status.className = `state-pill${entry.live ? ' live' : ''}`;
    if (entry.live) {
      const dot = document.createElement('i');
      status.appendChild(dot);
      status.appendChild(document.createTextNode('In progress'));
    } else {
      status.textContent = 'Completed';
    }
    statusCell.appendChild(status);

    row.append(dateCell, inCell, outCell, durCell, statusCell);
    return row;
  }

  /* ------------------------------------------------------------
     Save indicator
     ------------------------------------------------------------ */

  function markSaving() {
    el.saveState.classList.add('is-saving');
    el.saveState.innerHTML = '<i></i> Saving…';
    clearTimeout(saveLabelTimer);
    saveLabelTimer = setTimeout(() => {
      el.saveState.classList.remove('is-saving');
      el.saveState.innerHTML = '<i></i> Saved';
    }, 900);
  }

  /* ------------------------------------------------------------
     Sheet editing
     ------------------------------------------------------------ */

  function findRow(id) {
    return state.rows.find((row) => row.id === id);
  }

  function readCell(cell) {
    return cell.innerText
      .replace(/\u00a0/g, ' ')
      .replace(/\r/g, '')
      .replace(/\n+$/, '');
  }

  function focusCell(id, field) {
    const rowEl = Array.from(el.rows.children).find(
      (candidate) => candidate.dataset.id === id
    );
    if (!rowEl) return;
    const cell = rowEl.querySelector(`.cell[data-field="${field}"]`);
    if (!cell) return;

    cell.focus();
    const range = document.createRange();
    range.selectNodeContents(cell);
    range.collapse(false);
    const selection = window.getSelection();
    if (selection) {
      selection.removeAllRanges();
      selection.addRange(range);
    }
  }

  function addRow(focus = true) {
    const last = state.rows[state.rows.length - 1];
    if (last && !last.client.trim() && !last.message.trim()) {
      if (focus) focusCell(last.id, 'client');
      return last;
    }

    const row = { id: uid(), client: '', message: '' };
    state.rows.push(row);
    persist();
    renderRows();
    if (focus) requestAnimationFrame(() => focusCell(row.id, 'client'));
    return row;
  }

  function handleCellInput(event) {
    const cell = event.target.closest('.cell');
    if (!cell) return;
    const rowEl = cell.closest('.sheet-row');
    const row = rowEl ? findRow(rowEl.dataset.id) : null;
    if (!row) return;

    row[cell.dataset.field] = readCell(cell);
    markSaving();
    persist();
    updateCounts();
  }

  function handleCellKeydown(event) {
    const cell = event.target.closest('.cell');
    if (!cell) return;

    if (event.key === 'Escape') {
      event.preventDefault();
      cell.blur();
      return;
    }

    if (event.key !== 'Enter' || event.shiftKey) return;

    event.preventDefault();

    const rowEl = cell.closest('.sheet-row');
    const field = cell.dataset.field;
    if (!rowEl) return;

    if (field === 'client') {
      const messageCell = rowEl.querySelector('.cell[data-field="message"]');
      if (messageCell) messageCell.focus();
      return;
    }

    const index = state.rows.findIndex((row) => row.id === rowEl.dataset.id);
    if (index === -1) return;

    if (index === state.rows.length - 1) {
      const row = addRow(false);
      requestAnimationFrame(() => focusCell(row.id, 'client'));
    } else {
      focusCell(state.rows[index + 1].id, 'client');
    }
  }

  function handleCellPaste(event) {
    const cell = event.target.closest('.cell');
    if (!cell) return;

    const clipboard = event.clipboardData || window.clipboardData;
    if (!clipboard) return;

    const raw = clipboard.getData('text/plain');
    if (raw == null) return;

    event.preventDefault();
    const text = raw.replace(/\r\n?/g, '\n');

    let inserted = false;
    try {
      inserted = document.execCommand('insertText', false, text);
    } catch {
      inserted = false;
    }

    if (!inserted) {
      const selection = window.getSelection();
      if (selection && selection.rangeCount) {
        selection.deleteFromDocument();
        const node = document.createTextNode(text);
        selection.getRangeAt(0).insertNode(node);
        selection.collapse(node, node.length);
      }
    }
  }

  function handleRowsClick(event) {
    const remove = event.target.closest('.row-del');
    if (!remove) return;

    const rowEl = remove.closest('.sheet-row');
    if (!rowEl) return;

    state.rows = state.rows.filter((row) => row.id !== rowEl.dataset.id);
    persist(true);
    renderRows();
    toast('Row removed');
  }

  /* ------------------------------------------------------------
     Check in / check out
     ------------------------------------------------------------ */

  function handleCheckIn() {
    if (state.active) return;

    const now = new Date();
    state.active = {
      date: dayKey(now),
      checkIn: now.toISOString(),
      exported: false,
    };
    persist(true);
    renderAll();
    toast('Checked in — have a productive day!');

    setTimeout(() => {
      if (state.active) {
        el.workCard.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    }, 120);
  }

  function openCheckout(mode) {
    if (!state.active) {
      toast('You are already checked out.');
      return;
    }

    checkoutOutIso = new Date().toISOString();
    const total = durationMs(state.active.checkIn, checkoutOutIso);

    el.checkoutIn.textContent = fmtTime(state.active.checkIn);
    el.checkoutOut.textContent = fmtTime(checkoutOutIso);
    el.checkoutDuration.textContent = fmtDuration(total);

    if (mode === 'export') {
      el.checkoutIcon.className = 'modal-icon success';
      el.checkoutIcon.innerHTML = '<svg class="icon"><use href="#i-check"></use></svg>';
      el.checkoutTitle.textContent = 'Work exported successfully';
      el.checkoutDesc.textContent = 'Your .xlsx file has been downloaded (check your browser\u2019s Downloads folder) and the sheet is cleared. Save today\u2019s timings before you go.';
    } else {
      el.checkoutIcon.className = 'modal-icon warn';
      el.checkoutIcon.innerHTML = '<svg class="icon"><use href="#i-clock"></use></svg>';
      el.checkoutTitle.textContent = 'Ready to check out?';
      el.checkoutDesc.textContent = 'Your check-in and check-out times will be saved in Timings.';
    }

    el.downloadHint.hidden = !(mode === 'export' && lastExport);
    openModal(el.checkoutModal);
  }

  function confirmCheckout() {
    if (!state.active) {
      closeModal(el.checkoutModal);
      return;
    }

    const outIso = checkoutOutIso || new Date().toISOString();

    state.timings.push({
      id: uid(),
      date: state.active.date,
      checkIn: state.active.checkIn,
      checkOut: outIso,
    });
    state.timings.sort((a, b) => {
      const left = `${a.date}T${a.checkIn}`;
      const right = `${b.date}T${b.checkIn}`;
      return right.localeCompare(left);
    });

    state.active = null;
    checkoutOutIso = '';
    persist(true);
    closeModal(el.checkoutModal);
    renderAll();
    toast('Check-out saved in Timings');

    if (state.rows.length === 0) {
      setView('timings');
    }
  }

  /* ------------------------------------------------------------
     Export
     ------------------------------------------------------------ */

  function exportableRows() {
    return state.rows
      .map((row) => ({
        client: (row.client || '').trim(),
        message: (row.message || '').replace(/\r\n?/g, '\n').replace(/\n+$/, ''),
      }))
      .filter((row) => row.client || row.message);
  }

  function openExportModal() {
    const rows = exportableRows();
    if (!rows.length) {
      toast('Add at least one client before exporting.', true);
      return;
    }

    el.exportCount.textContent = String(rows.length);
    el.exportCheckIn.textContent = state.active
      ? fmtTime(state.active.checkIn)
      : 'Not checked in';
    openModal(el.exportModal);
  }

  function confirmExport() {
    const rows = exportableRows();
    if (!rows.length) {
      closeModal(el.exportModal);
      return;
    }

    let blob;
    try {
      blob = buildXlsx(rows);
    } catch (error) {
      console.error('XLSX generation failed', error);
      toast('Could not create the Excel file. Please try again.', true);
      return;
    }

    const filename = `CogexAI-Outreach-${dayKey(new Date())}.xlsx`;
    lastExport = { blob, filename };
    downloadBlob(blob, filename);

    closeModal(el.exportModal);

    state.rows = [];
    if (state.active) state.active.exported = true;
    persist(true);
    renderAll();

    toast('Report downloaded · sheet cleared');

    if (state.active) {
      setTimeout(() => {
        if (state.active) openCheckout('export');
      }, 420);
    }
  }

  function downloadBlob(blob, filename) {
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.rel = 'noopener';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }

  /* ------------------------------------------------------------
     XLSX writer (stored ZIP + SpreadsheetML, no dependencies)
     ------------------------------------------------------------ */

  function buildXlsx(rows) {
    const lastRow = rows.length + 1;

    const bodyRows = rows.map((row, index) => {
      const rowNumber = index + 2;
      const lines = Math.max(
        estimateLines(row.client, 29),
        estimateLines(row.message, 90)
      );
      const height = Math.min(409, Math.max(24, lines * 15 + 8));
      const style = index % 2 === 0 ? 2 : 3;
      return `<row r="${rowNumber}" ht="${height}" customHeight="1">`
        + xlsxCell(`A${rowNumber}`, row.client, style)
        + xlsxCell(`B${rowNumber}`, row.message, style)
        + '</row>';
    }).join('');

    const sheet = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<dimension ref="A1:B${lastRow}"/>
<sheetViews><sheetView showGridLines="0" tabSelected="1" workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/><selection pane="bottomLeft" activeCell="A2" sqref="A2"/></sheetView></sheetViews>
<sheetFormatPr defaultRowHeight="15"/>
<cols><col min="1" max="1" width="30" customWidth="1"/><col min="2" max="2" width="95" customWidth="1"/></cols>
<sheetData><row r="1" ht="26" customHeight="1">${xlsxCell('A1', 'Client Name', 1)}${xlsxCell('B1', 'Message', 1)}</row>${bodyRows}</sheetData>
<autoFilter ref="A1:B${lastRow}"/>
<pageMargins left="0.4" right="0.4" top="0.6" bottom="0.6" header="0.3" footer="0.3"/>
</worksheet>`;

    const contentTypes = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
</Types>`;

    const rootRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>`;

    const workbook = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<sheets><sheet name="Outreach" sheetId="1" r:id="rId1"/></sheets>
</workbook>`;

    const workbookRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>`;

    const styles = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<fonts count="3">
<font><sz val="11"/><color theme="1"/><name val="Calibri"/><family val="2"/></font>
<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/><family val="2"/></font>
<font><sz val="11"/><color rgb="FF1E2A24"/><name val="Calibri"/><family val="2"/></font>
</fonts>
<fills count="4">
<fill><patternFill patternType="none"/></fill>
<fill><patternFill patternType="gray125"/></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FF1F6B4A"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFF3F7F4"/><bgColor indexed="64"/></patternFill></fill>
</fills>
<borders count="2">
<border><left/><right/><top/><bottom/><diagonal/></border>
<border><left style="thin"><color rgb="FFD9E3DC"/></left><right style="thin"><color rgb="FFD9E3DC"/></right><top style="thin"><color rgb="FFD9E3DC"/></top><bottom style="thin"><color rgb="FFD9E3DC"/></bottom><diagonal/></border>
</borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="4">
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="2" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
<xf numFmtId="0" fontId="2" fillId="3" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
</cellXfs>
<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>
<dxfs count="0"/>
<tableStyles count="0" defaultTableStyle="TableStyleMedium2" defaultPivotStyle="PivotStyleLight16"/>
</styleSheet>`;

    return zipStore([
      { name: '[Content_Types].xml', data: new TextEncoder().encode(contentTypes) },
      { name: '_rels/.rels', data: new TextEncoder().encode(rootRels) },
      { name: 'xl/workbook.xml', data: new TextEncoder().encode(workbook) },
      { name: 'xl/_rels/workbook.xml.rels', data: new TextEncoder().encode(workbookRels) },
      { name: 'xl/styles.xml', data: new TextEncoder().encode(styles) },
      { name: 'xl/worksheets/sheet1.xml', data: new TextEncoder().encode(sheet) },
    ]);
  }

  function estimateLines(text, charactersPerLine) {
    if (!text) return 1;
    return String(text).split('\n').reduce(
      (total, line) => total + Math.max(1, Math.ceil(line.length / charactersPerLine)),
      0
    );
  }

  function xlsxCell(ref, value, style) {
    const text = String(value == null ? '' : value)
      .replace(/\r\n?/g, '\n')
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/g, '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&apos;')
      .replace(/\n/g, '&#10;');

    return `<c r="${ref}" s="${style}" t="inlineStr"><is><t xml:space="preserve">${text}</t></is></c>`;
  }

  const CRC_TABLE = (() => {
    const table = new Uint32Array(256);
    for (let n = 0; n < 256; n += 1) {
      let c = n;
      for (let k = 0; k < 8; k += 1) {
        c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
      }
      table[n] = c >>> 0;
    }
    return table;
  })();

  function crc32(bytes) {
    let crc = 0xFFFFFFFF;
    for (let i = 0; i < bytes.length; i += 1) {
      crc = CRC_TABLE[(crc ^ bytes[i]) & 0xFF] ^ (crc >>> 8);
    }
    return (crc ^ 0xFFFFFFFF) >>> 0;
  }

  function zipStore(files) {
    const chunks = [];
    const central = [];
    let offset = 0;

    const now = new Date();
    const dosTime = ((now.getHours() << 11) | (now.getMinutes() << 5) | (now.getSeconds() >> 1)) & 0xFFFF;
    const dosDate = (((now.getFullYear() - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate()) & 0xFFFF;
    const encoder = new TextEncoder();

    files.forEach((file) => {
      const nameBytes = encoder.encode(file.name);
      const data = file.data;
      const checksum = crc32(data);

      const local = new Uint8Array(30 + nameBytes.length);
      const localView = new DataView(local.buffer);
      localView.setUint32(0, 0x04034B50, true);
      localView.setUint16(4, 20, true);
      localView.setUint16(6, 0x0800, true);
      localView.setUint16(8, 0, true);
      localView.setUint16(10, dosTime, true);
      localView.setUint16(12, dosDate, true);
      localView.setUint32(14, checksum, true);
      localView.setUint32(18, data.length, true);
      localView.setUint32(22, data.length, true);
      localView.setUint16(26, nameBytes.length, true);
      localView.setUint16(28, 0, true);
      local.set(nameBytes, 30);

      chunks.push(local, data);

      const directory = new Uint8Array(46 + nameBytes.length);
      const directoryView = new DataView(directory.buffer);
      directoryView.setUint32(0, 0x02014B50, true);
      directoryView.setUint16(4, 20, true);
      directoryView.setUint16(6, 20, true);
      directoryView.setUint16(8, 0x0800, true);
      directoryView.setUint16(10, 0, true);
      directoryView.setUint16(12, dosTime, true);
      directoryView.setUint16(14, dosDate, true);
      directoryView.setUint32(16, checksum, true);
      directoryView.setUint32(20, data.length, true);
      directoryView.setUint32(24, data.length, true);
      directoryView.setUint16(28, nameBytes.length, true);
      directoryView.setUint16(30, 0, true);
      directoryView.setUint16(32, 0, true);
      directoryView.setUint16(34, 0, true);
      directoryView.setUint16(36, 0, true);
      directoryView.setUint32(38, 0, true);
      directoryView.setUint32(42, offset, true);
      directory.set(nameBytes, 46);
      central.push(directory);

      offset += local.length + data.length;
    });

    const centralSize = central.reduce((sum, entry) => sum + entry.length, 0);

    const end = new Uint8Array(22);
    const endView = new DataView(end.buffer);
    endView.setUint32(0, 0x06054B50, true);
    endView.setUint16(4, 0, true);
    endView.setUint16(6, 0, true);
    endView.setUint16(8, files.length, true);
    endView.setUint16(10, files.length, true);
    endView.setUint32(12, centralSize, true);
    endView.setUint32(16, offset, true);
    endView.setUint16(20, 0, true);

    return new Blob([...chunks, ...central, end], {
      type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    });
  }

  /* ------------------------------------------------------------
     Modals
     ------------------------------------------------------------ */

  function openModal(modal) {
    lastFocusedElement = document.activeElement;
    modal.hidden = false;
    document.body.style.overflow = 'hidden';
    const primary = modal.querySelector('.btn-primary');
    if (primary) setTimeout(() => primary.focus(), 60);
  }

  function closeModal(modal) {
    if (modal.hidden) return;
    modal.hidden = true;
    document.body.style.overflow = '';
    if (lastFocusedElement && typeof lastFocusedElement.focus === 'function') {
      lastFocusedElement.focus();
      lastFocusedElement = null;
    }
  }

  function closeAllModals() {
    [el.exportModal, el.checkoutModal].forEach((modal) => {
      if (!modal.hidden) closeModal(modal);
    });
  }

  /* ------------------------------------------------------------
     Event wiring
     ------------------------------------------------------------ */

  function bindAuthEvents() {
    el.loginForm.addEventListener('submit', handleLogin);
    el.togglePassword.addEventListener('click', togglePasswordVisibility);
    [el.loginName, el.loginPassword].forEach((input) => {
      input.addEventListener('input', () => {
        el.loginError.hidden = true;
      });
    });
  }

  function bindAppEvents() {
    el.menuBtn.addEventListener('click', openSidebar);
    el.sidebarClose.addEventListener('click', closeSidebar);
    el.scrim.addEventListener('click', closeSidebar);
    el.logoutBtn.addEventListener('click', handleLogout);

    $$('.nav-item').forEach((button) => {
      button.addEventListener('click', () => setView(button.dataset.view));
    });

    el.viewTimingsBtn.addEventListener('click', () => setView('timings'));
    el.checkInBtn.addEventListener('click', handleCheckIn);
    el.addRowBtn.addEventListener('click', () => addRow(true));

    el.rows.addEventListener('input', handleCellInput);
    el.rows.addEventListener('keydown', handleCellKeydown);
    el.rows.addEventListener('paste', handleCellPaste);
    el.rows.addEventListener('click', handleRowsClick);

    el.exportBtn.addEventListener('click', openExportModal);
    el.exportCancel.addEventListener('click', () => closeModal(el.exportModal));
    el.exportConfirm.addEventListener('click', confirmExport);

    el.sideCheckOutBtn.addEventListener('click', () => openCheckout('direct'));
    el.checkoutLater.addEventListener('click', () => closeModal(el.checkoutModal));
    el.checkoutConfirm.addEventListener('click', confirmCheckout);
    el.downloadAgainBtn.addEventListener('click', () => {
      if (!lastExport) {
        toast('The file is no longer available. Please export again.', true);
        return;
      }
      downloadBlob(lastExport.blob, lastExport.filename);
      toast('Download started — check your Downloads folder');
    });

    [el.exportModal, el.checkoutModal].forEach((modal) => {
      modal.addEventListener('click', (event) => {
        if (event.target === modal) closeModal(modal);
      });
    });

    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && (!el.exportModal.hidden || !el.checkoutModal.hidden)) {
        closeAllModals();
      }
    });

    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && appScreen.hidden === false) renderAll();
    });

    window.addEventListener('resize', () => {
      if (window.innerWidth > 1024) closeSidebar();
    });
  }

  /* ------------------------------------------------------------
     Boot
     ------------------------------------------------------------ */

  function boot() {
    bindAuthEvents();
    bindAppEvents();

    if (isAuthed()) {
      authScreen.hidden = true;
      appScreen.hidden = false;
      renderAll();
      setView('work');
    } else {
      authScreen.hidden = false;
      appScreen.hidden = true;
      setTimeout(() => el.loginName.focus(), 300);
    }
  }

  boot();
})();
