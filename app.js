'use strict';
/* =====================================================================
   Каламкас-море – Хазар · программа погружения
   1 шифрование и учётки · 2 вход · 3 оболочка · 4 движок блоков · 5 виджеты · 6 запуск
   ===================================================================== */
const CFG = window.CONFIG || null;
const HAS = new Set((CFG && CFG.assets) || []);
const VQ = CFG ? '?v=' + CFG.build : '';
const banImg = (m, sm) => { const f = m.ban || 'platform'; const sfx = sm && HAS.has(f + '-sm.webp') ? '-sm' : ''; return `background-image:url(${f}${sfx}.webp${VQ});background-position:${m.pos || 'center'}`; };
let DATA = null, USER = null, SESSION_EXP = null, DEK = null;

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const nf = {};
const fmt = (v, d = 0) => v == null || isNaN(v) ? '—' : (nf[d] ||= new Intl.NumberFormat('ru-RU', { minimumFractionDigits: d, maximumFractionDigits: d })).format(v);
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
const RM = matchMedia('(prefers-reduced-motion: reduce)').matches;
const sleep = ms => new Promise(r => setTimeout(r, ms));
const pad3 = n => String(n).padStart(3, '0');
const store = { get(k, d) { try { const v = localStorage.getItem(k); return v == null ? d : JSON.parse(v); } catch (e) { return d; } }, set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { } } };

/* =====================================================================
   1. ШИФРОВАНИЕ: данные — ключом сборки (AES-256-GCM); ключ сборки — в слоте
      каждой учётки под ключом из пароля (PBKDF2-SHA256). Слот ищется по хэшу логина/почты.
   ===================================================================== */
const te = new TextEncoder(), td = new TextDecoder();
const b64d = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const norm = s => String(s || '').trim().toLowerCase();
async function sha256hex(s) { const h = new Uint8Array(await crypto.subtle.digest('SHA-256', te.encode(s))); return [...h].map(b => b.toString(16).padStart(2, '0')).join(''); }
let VAULT = null, BLOB = null;
async function getVault() { if (VAULT) return VAULT; const r = await fetch(CFG.vault + VQ, { cache: 'no-store' }); if (!r.ok) throw new Error('nofile'); return (VAULT = await r.json()); }
async function getBlob() { if (BLOB) return BLOB; const r = await fetch(CFG.file + VQ, { cache: 'no-store' }); if (!r.ok) throw new Error('nofile'); return (BLOB = new Uint8Array(await r.arrayBuffer())); }
async function deriveKek(pw, salt, iter) {
  const base = await crypto.subtle.importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}
async function signIn(id, pw) {
  const v = await getVault();
  const slot = v.slots[await sha256hex(v.pepper + ':' + norm(id))];
  const salt = slot ? b64d(slot.s) : crypto.getRandomValues(new Uint8Array(16));
  const kek = await deriveKek(pw, salt, v.iter);          // одинаковое время для «нет логина» и «не тот пароль»
  if (!slot) throw new Error('auth');
  let prof;
  try { prof = JSON.parse(td.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(slot.iv) }, kek, b64d(slot.c)))); }
  catch (e) { throw new Error('auth'); }
  const dek = await crypto.subtle.importKey('raw', b64d(prof.k), 'AES-GCM', false, ['decrypt']);
  delete prof.k;
  return { dek, prof };
}
async function openData(dek) { const b = await getBlob(); return JSON.parse(td.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, dek, b.slice(12)))); }
const IDB = {
  db: null,
  open() { return this.db ||= new Promise((res, rej) => { const r = indexedDB.open('khz-auth', 1); r.onupgradeneeded = () => r.result.createObjectStore('s'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }); },
  async tx(m, fn) { const db = await this.open(); return new Promise((res, rej) => { const t = db.transaction('s', m); const q = fn(t.objectStore('s')); t.oncomplete = () => res(q && q.result); t.onerror = () => rej(t.error); }); },
  get(k) { return this.tx('readonly', s => s.get(k)).catch(() => null); },
  set(k, v) { return this.tx('readwrite', s => s.put(v, k)).catch(() => null); },
  del(k) { return this.tx('readwrite', s => s.delete(k)).catch(() => null); },
};
const REMEMBER_H = 12, IDLE_MIN = 30;

/* =====================================================================
   2. ВХОД
   ===================================================================== */
let gateAlive = true;
function gateBackground() {
  const cv = $('#gateBg'); if (!cv) return;
  const ctx = cv.getContext('2d'); let W = 0, H = 0, mx = -1e4, my = -1e4;
  const resize = () => { const d = Math.min(2, devicePixelRatio || 1); W = cv.clientWidth; H = cv.clientHeight; cv.width = W * d; cv.height = H * d; ctx.setTransform(d, 0, 0, d, 0, 0); };
  resize(); addEventListener('resize', resize);
  addEventListener('pointermove', e => { mx = e.clientX; my = e.clientY; });
  const N = 34, t0 = performance.now();
  const frame = now => {
    if (!gateAlive) return;
    const t = RM ? 0 : (now - t0) / 1000;
    ctx.clearRect(0, 0, W, H);
    const gap = H / (N - 1), lim = W * .62;
    for (let i = 0; i < N; i++) {
      const y0 = i * gap; ctx.beginPath();
      for (let x = 0; x <= lim; x += 8) {
        let d = Math.sin(x * .0045 + t * .35 + i * .27) * 5 + Math.sin(x * .012 - t * .5 + i * .6) * 2;
        const dx = (x - W * .3) / (W * .18), dy = (y0 - H * .55) / (H * .3); d -= 30 * Math.exp(-(dx * dx + dy * dy));
        const mdx = x - mx, mdy = y0 - my; d += 18 * Math.exp(-(mdx * mdx + mdy * mdy) / 9000);
        x ? ctx.lineTo(x, y0 + d) : ctx.moveTo(x, y0 + d);
      }
      const g = ctx.createLinearGradient(0, 0, lim, 0); g.addColorStop(0, 'rgba(10,100,164,.13)'); g.addColorStop(.8, 'rgba(10,100,164,.06)'); g.addColorStop(1, 'rgba(10,100,164,0)');
      ctx.strokeStyle = g; ctx.lineWidth = 1; ctx.stroke();
    }
    if (!RM) requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
}
function gateClock() { const el = $('#gClock'); const tick = () => { if (!gateAlive || !el) return; const d = new Date(); el.textContent = `${d.toLocaleDateString('ru-RU')} · ${d.toLocaleTimeString('ru-RU')} · соединение защищено`; setTimeout(tick, 1000); }; tick(); }
function openApp() {
  gateAlive = false; const g = $('#gate');
  g.classList.add('open'); document.body.classList.remove('locked');
  startApp(); setTimeout(() => g.remove(), 900);
}
async function gate() {
  gateBackground(); gateClock();
  if (!CFG) { $('#gateForm').innerHTML = '<div class="gate-msg"><h2>Сайт не собран</h2><p>Нет config.js. Соберите сайт скриптом <b>build_secure.py</b> и публикуйте папку <b>dist</b>.</p></div>'; return; }
  const saved = await IDB.get('sess');
  if (saved && saved.exp > Date.now() && saved.build === CFG.build) {
    try { DATA = await openData(saved.dek); DEK = saved.dek; USER = saved.prof; SESSION_EXP = saved.exp; openApp(); return; } catch (e) { await IDB.del('sess'); }
  } else if (saved) await IDB.del('sess');
  const form = $('#gateForm'), u = $('#gUser'), pw = $('#gPw'), btn = $('#gBtn'), bt = $('#gBtnT'), err = $('#gErr'), prog = $('#gProg'), steps = $('#gSteps');
  $('#gEye').addEventListener('click', e => { const s = pw.type === 'password'; pw.type = s ? 'text' : 'password'; e.currentTarget.textContent = s ? 'Скрыть' : 'Показать'; pw.focus(); });
  const caps = e => { if (e.getModifierState) $('#gCaps').classList.toggle('on', e.getModifierState('CapsLock')); };
  pw.addEventListener('keyup', caps); pw.addEventListener('keydown', caps);
  const last = store.get('khz-last', ''); if (last) u.value = last;
  form.addEventListener('submit', async e => {
    e.preventDefault(); err.textContent = '';
    if (!u.value.trim()) { err.textContent = 'Введите e-mail или логин'; u.focus(); return; }
    if (!pw.value) { err.textContent = 'Введите пароль'; pw.focus(); return; }
    btn.disabled = true; bt.textContent = 'Проверяем…'; prog.classList.add('on'); steps.innerHTML = '';
    const step = t => steps.insertAdjacentHTML('beforeend', `<span>${t}</span>`);
    try {
      const { dek, prof } = await signIn(u.value, pw.value);
      step('ключ получен'); await sleep(120); step('профиль расшифрован');
      DATA = await openData(dek); DEK = dek; await sleep(120); step('материал расшифрован');
      USER = prof; store.set('khz-last', u.value.trim());
      if ($('#gRem').checked) { SESSION_EXP = Date.now() + REMEMBER_H * 3600e3; await IDB.set('sess', { dek, prof, exp: SESSION_EXP, build: CFG.build }); }
      bt.textContent = 'Добро пожаловать'; form.classList.add('ok'); prog.classList.remove('on');
      $('#lockArc').setAttribute('d', 'M8 10V7a4 4 0 0 1 7.5-2');
      await sleep(420); openApp();
    } catch (ex) {
      btn.disabled = false; bt.textContent = 'Войти'; prog.classList.remove('on'); steps.innerHTML = '';
      err.textContent = ex && (ex.message === 'nofile' || ex instanceof TypeError) ? 'Не найдены файлы данных. Открывайте сайт по ссылке, а не с диска.' : 'Неверный логин или пароль';
      form.classList.remove('shake'); void form.offsetWidth; form.classList.add('shake'); pw.select();
    }
  });
  setTimeout(() => (u.value ? pw : u).focus(), 350);
}


/* ---------- иконки модулей (сквиркулы в стиле iOS) ---------- */
const ICO = {
  start: ['#3fb6ff', '#0a64a4', 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3.5 9h17M3.5 15h17M12 3c2.6 2.4 4 5.6 4 9s-1.4 6.6-4 9c-2.6-2.4-4-5.6-4-9s1.4-6.6 4-9z'],
  early: ['#36c2e0', '#0a64a4', 'M12 6.5a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM12 6.5V21M5 13.5a7 7 0 0 0 14 0M8.5 10h7'],
  infra: ['#5aa9ff', '#1d3d9a', 'M8 21l4-17 4 17M9.4 15h5.2M10.6 9.5h2.8M3.5 21h17M6 17.5h12'],
  build: ['#ffb340', '#e0712b', 'M4 21V4h11l4 4M4 8.5h15M15 4v11M13 15h4v3.5h-4zM2.5 21h9'],
  econ: ['#34d399', '#0f957a', 'M4 20V11M9.5 20V5M15 20v-6.5M20.5 20V8.5M3 20.5h18'],
  exec: ['#8f7bff', '#3b3ab8', 'M6 21V4.5M6 4.5h13M6 4.5l12 6M17.5 4.5v6M17.5 10.5v3.5M15.5 14h4M3 21h7'],
  logi: ['#2dd4bf', '#0d6e7a', 'M3 16.5l2.2 4h13.6l2.2-4zM5.5 16.5V11h13v5.5M9 11V6.5h6V11M12 3v3.5'],
  gov: ['#7aa2c8', '#0a2547', 'M3 9.5L12 4l9 5.5M5.5 9.5v8.5M10 9.5v8.5M14 9.5v8.5M18.5 9.5v8.5M3 20.5h18'],
  pmo: ['#60a5fa', '#2563eb', 'M10 6.5h10M10 12h10M10 17.5h10M3.8 6.5l1.4 1.4 2.4-2.6M3.8 12l1.4 1.4 2.4-2.6M3.8 17.5l1.4 1.4 2.4-2.6'],
  lc: ['#ff6b81', '#c81e45', 'M12 21s-7-6.2-7-11a7 7 0 0 1 14 0c0 4.8-7 11-7 11zM12 12.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z'],
  mA: ['#a3b3c8', '#3b5170', 'M3 7.5A2 2 0 0 1 5 5.5h4.2l2 2.2H19a2 2 0 0 1 2 2v8.8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z'],
};
const sq = (id, cls = '') => { const [a, b, d] = ICO[id] || ICO.start; return `<span class="sq ${cls}" style="--g1:${a};--g2:${b}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="${d}"/></svg></span>`; };

/* =====================================================================
   3. ОБОЛОЧКА
   ===================================================================== */
let ROUTE = { page: 'start', slide: null }, CLEAN = [];
const S = n => DATA.slides[String(n)];
const MOD_OF = {};
const seenKey = () => 'khz-seen-' + (USER.l || USER.e);
function logout() { IDB.del('sess').finally(() => location.reload()); }

function shell() {
  DATA.modules.forEach(m => m.slides.forEach(n => { MOD_OF[n] ||= m.id; }));
  (DATA.intro || []).forEach(n => { MOD_OF[n] ||= 'start'; });
  const initials = (USER.n || USER.l || '?').replace(/[.]/g, ' ').split(/\s+/).filter(Boolean).slice(0, 2).map(w => w[0]).join('').toUpperCase();
  $('#av').textContent = initials; $('#whoN').textContent = USER.n || USER.l; $('#whoR').textContent = USER.r || '—';
  $('#amN').textContent = USER.n || '—'; $('#amL').textContent = USER.l || '—'; $('#amE').textContent = USER.e || '—'; $('#amR').textContent = USER.r || '—';
  $('#amS').textContent = SESSION_EXP ? new Date(SESSION_EXP).toLocaleString('ru-RU', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }) : 'до закрытия вкладки';
  const m = DATA.meta, asof = m.asof ? m.asof.split('-').reverse().join('.') : '—';
  $('#railAsof').textContent = 'данные обновлены ' + asof;
  $('#ftL').textContent = `Стратегическая панорама проекта · ДКНП · данные обновлены ${asof} · ${m.count} слайдов · сборка ${CFG ? CFG.build : 'local'}`;
  const acct = $('#acct'), ab = $('#acctBtn');
  ab.addEventListener('click', e => { e.stopPropagation(); const o = acct.classList.toggle('open'); ab.setAttribute('aria-expanded', o); });
  document.addEventListener('click', e => { if (!acct.contains(e.target)) { acct.classList.remove('open'); ab.setAttribute('aria-expanded', 'false'); } });
  $('#logout').addEventListener('click', logout);
  // навигация
  $('#nav').innerHTML = `<div class="rail-sep">Разделы</div>` +
    DATA.modules.map(x => `${x.id === 'mA' ? '<div class="rail-sep">Приложение</div>' : ''}<a href="#${x.id}" data-p="${x.id}">${sq(x.id)}<span class="nv-t">${esc(x.s)}</span><span class="seen"></span></a>`).join('');
  $('#menuBtn').addEventListener('click', () => document.body.classList.toggle('nav'));
  $('#scrim').addEventListener('click', () => document.body.classList.remove('nav'));
  $('#nav').addEventListener('click', () => document.body.classList.remove('nav'));
  addEventListener('hashchange', route);
  // поиск
  initSearch();
  // бездействие
  let lastAct = Date.now();
  ['pointerdown', 'keydown', 'wheel', 'touchstart'].forEach(ev => addEventListener(ev, () => { lastAct = Date.now(); }, { passive: true }));
  setInterval(() => { if (Date.now() - lastAct > IDLE_MIN * 60e3 || (SESSION_EXP && Date.now() > SESSION_EXP)) logout(); }, 30e3);
  // параллакс фото
  let pr = 0; addEventListener('scroll', () => { if (pr || RM) return; pr = requestAnimationFrame(() => { pr = 0; const y = scrollY; $$('.par').forEach(el => { const r = el.parentElement.getBoundingClientRect(); if (r.bottom < 0 || r.top > innerHeight) return; el.style.translate = `0 ${clamp(r.top * -.08 / Z, -24, 24).toFixed(1)}px`; }); }); }, { passive: true });
}
function markSeen(id) {
  const seen = new Set(store.get(seenKey(), [])); seen.add(id); store.set(seenKey(), [...seen]);
  $$('#nav a').forEach(a => a.classList.toggle('v', seen.has(a.dataset.p)));
  const total = DATA.modules.length, k = [...seen].filter(x => DATA.modules.some(m => m.id === x)).length;
  $('#progT').textContent = `изучено ${k} / ${total}`; $('#progB').style.width = (k / total * 100) + '%';
}
function route() {
  const h = decodeURIComponent(location.hash.slice(1)); const [p, s] = h.split('/');
  const page = DATA.modules.some(m => m.id === p) ? p : 'start';
  const slide = s && s.startsWith('s') ? +s.slice(1) : null;
  const same = ROUTE.page === page && $('#main').children.length;
  ROUTE = { page, slide };
  $$('#nav a').forEach(a => a.classList.toggle('on', a.dataset.p === page));
  if (!same) render();
  markSeen(page);
  if (slide) {
    const el = $('#s' + (slide === 159 ? 158 : slide));
    if (el && el.matches('.tile,.tp-chip,.tp-pt')) setTimeout(() => openMore(slide), same ? 60 : 650);
    if (el) { el.classList.add('in'); $$('.reveal', el).forEach(x => x.classList.add('in')); setTimeout(() => { el.scrollIntoView({ behavior: RM ? 'auto' : 'smooth', block: 'start' }); el.classList.remove('hl'); void el.offsetWidth; el.classList.add('hl'); }, same ? 30 : 250); }
  } else if (!same) scrollTo({ top: 0 });
}
function render() {
  CLEAN.forEach(f => f()); CLEAN = [];
  const main = $('#main'), mods = DATA.modules;
  main.classList.remove('pg-in'); void main.offsetWidth; main.classList.add('pg-in');
  const i = Math.max(0, mods.findIndex(m => m.id === ROUTE.page)), m = mods[i];
  $('#crumb').innerHTML = `${sq(m.id)}<b>${m.n} · ${esc(m.s)}</b>`;
  if (m.id === 'start') main.innerHTML = pageStart(m);
  else {
    const flagged = m.slides.filter(n => S(n).flag).length;
    const prev = i > 0 ? mods[i - 1] : null, next = mods[i + 1];
    main.innerHTML = `<div class="page">
      <section class="banner slim reveal"><div class="ph par" style="${banImg(m)}"></div>
        <div class="ban-num">${m.n}</div><span class="ill">фото — иллюстрация</span>
        <div class="ban-card glass prism"><div class="eyebrow">${sq(m.id)}${m.id === 'mA' ? 'Приложение' : 'Раздел ' + m.n}<span class="chip">${m.slides.length} тем</span>${flagged ? `<span class="chip warn">⚠ ${flagged} на сверке</span>` : ''}</div>
          <h1>${esc(m.t)}</h1><p>${esc(m.d)}</p></div>
      </section>
      ${keyStrip(m)}
      ${m.topics.filter(t => t.t[0] !== '_').map((t, ti) => topicHTML(t, ti)).join('')}
      <nav class="pager">${prev ? `<a class="pg glass reveal" href="#${prev.id}"><span class="lbl">← ${prev.n}</span><b>${esc(prev.s)}</b></a>` : '<span></span>'}
        ${next ? `<a class="pg nx glass reveal" href="#${next.id}"><span class="lbl">${next.n} →</span><b>${esc(next.s)}</b></a>` : '<span></span>'}</nav>
    </div>`;
  }
  wireFx(main);
  $$('[data-w]', main).forEach(el => { const f = MOUNT[el.dataset.w]; if (f) try { f(el, S(+el.dataset.n)); } catch (e) { console.error(e); } });
  if (m.id === 'start') { try { live3D($('#live')); } catch (e) { console.error(e); } }
  try { abbrify(main); } catch (e) { console.error(e); }
}

/* ---------- стратегическая подача: главные мазки, группы, плитки, «Подробнее» ---------- */
const VIS_TYPES = new Set(['stats', 'flow', 'timeline', 'compare', 'quote']);
const VIS_TABLE = new Set([74, 131, 141, 144, 149]);
const isVis = s => !!(s.w || VIS_TYPES.has(s.type) || VIS_TABLE.has(s.n));
function shorten(t, max = 118) {
  t = String(t).trim();
  const c = t.search(/[.;:](\s|$)| — | – /);
  if (c >= 26 && c <= max) return t.slice(0, c).replace(/[,\s]+$/, '');
  if (t.length <= max) return t.replace(/\.$/, '');
  const k = t.lastIndexOf(' ', max); return t.slice(0, k > 40 ? k : max).replace(/[,;:\s]+$/, '') + '…';
}
function tileLines(s) {
  if (s.type === 'points') return s.items.slice(0, 2).map(x => shorten(x));
  if (s.type === 'table') return s.rows.slice(0, 3).map(r => shorten(r[0] + (r[1] ? ' — ' + r[1] : ''), 90));
  return (s.items || []).slice(0, 2).map(x => shorten(Array.isArray(x) ? x.join(' — ') : x));
}
function keyStrip(m) {
  if (!m.key || !m.key.length) return '';
  return `<section class="keys reveal"><div class="keys-h"><span class="kdot"></span><span class="lbl">Главное для руководства</span><span class="kh-r">нажмите карточку — подробности и источник</span></div>
    <div class="keys-g">${m.key.map((k, i) => `<button type="button" class="key glass prism" data-more="${k[3]}" style="--i:${i}">
      <span class="k-v">${numHTML(k[0])}</span><span class="k-l">${esc(k[1])}</span><span class="k-d">${esc(k[2])}</span><span class="k-s">СЛ ${pad3(k[3])}<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg></span></button>`).join('')}</div></section>`;
}
function tile(s, i) {
  const ph = SIMG[s.n] && HAS.has('s' + pad3(s.n) + '-sm.webp') ? `<span class="t-ph" style="background-image:url(s${pad3(s.n)}-sm.webp${VQ})"></span>` : '';
  const cnt = s.type === 'points' ? s.items.length : s.type === 'table' ? s.rows.length : 0;
  return `<button type="button" class="tile glass reveal${ph ? ' has-ph' : ''}" id="s${s.n}" data-more="${s.n}" style="--i:${i % 6}">${ph}
    <span class="t-top"><span class="sl">СЛ ${pad3(s.n)}</span>${s.flag ? '<span class="chip warn">⚠ сверка</span>' : ''}${cnt > 2 ? `<span class="t-cnt">${cnt} пунктов</span>` : ''}</span>
    <b class="tt-h">${esc(s.t)}</b>
    <ul class="t-l">${tileLines(s).map(l => `<li>${esc(l)}</li>`).join('')}</ul>
    <span class="t-more">Подробнее<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg></span></button>`;
}
function groupHTML(g, gi) {
  const sl = g.slides.map(S).filter(Boolean), vis = sl.filter(isVis), tl = sl.filter(s => !isVis(s));
  return `<section class="grp"><div class="grp-h reveal"><span class="grp-n">${String(gi + 1).padStart(2, '0')}</span><h2>${esc(g.t)}</h2><span class="grp-line"></span><span class="chip">${sl.length} ${sl.length === 1 ? 'тема' : sl.length < 5 ? 'темы' : 'тем'}</span></div>
    ${vis.length ? `<div class="blocks">${layout(vis.map(s => s.n)).map(x => block(x.s, { wide: x.wide })).join('')}</div>` : ''}
    ${tl.length ? `<div class="tiles">${tl.map(tile).join('')}</div>` : ''}</section>`;
}
function topicHTML(tp, ti) {
  const lead = tp.lead.map(S).filter(Boolean), more = tp.more.map(S).filter(Boolean), all = [...lead, ...more];
  const fl = all.filter(s => s.flag).length, first = all[0];
  const ph = tp.ph && HAS.has('s' + pad3(tp.ph) + '.webp') ? tp.ph : null;
  const cnt = all.length;
  const word = cnt === 1 ? 'материал' : cnt < 5 ? 'материала' : 'материалов';
  let vis;
  if (lead.length) vis = `<div class="tp-vis">${layout(lead.map(s => s.n)).map(x => block(x.s, { wide: x.wide, solo: lead.length === 1 })).join('')}</div>`;
  else vis = `<div class="tp-sum${ph ? ' has-ph' : ''}">${ph ? `<div class="tp-ph"><div class="tp-img" style="background-image:url(s${pad3(ph)}.webp${VQ})"></div><span class="ill">${esc(SIMG[ph] || 'иллюстрация')}</span>${tp.cta3d ? `<button type="button" class="btn-3d sm" data-open3d><span class="b3-ic">${I3D}</span>CPF в 3D<small>реальная модель</small></button>` : ''}</div>` : ''}
      <div class="tp-pts">${more.map((s, i) => `<button type="button" class="tp-pt" id="s${s.n}" data-more="${s.n}" style="--i:${i}"><span class="tp-n">${String(i + 1).padStart(2, '0')}</span><span class="tp-tx"><b>${esc(s.t)}${s.flag ? ' <i class="wf">⚠</i>' : ''}</b><span>${esc(tileLines(s)[0] || '')}</span></span><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><path d="M9 6l6 6-6 6"/></svg></button>`).join('')}</div></div>`;
  const chips = lead.length && more.length ? `<div class="tp-in"><span class="tp-lbl">Подробнее внутри темы</span><div class="tp-chips">${more.map(s => `<button type="button" class="tp-chip" id="s${s.n}" data-more="${s.n}"><span>${esc(s.t)}</span>${s.flag ? '<i class="wf">⚠</i>' : ''}</button>`).join('')}</div></div>` : '';
  return `<section class="topic glass reveal" id="tp${ti}">
    <div class="tp-h"><span class="grp-n">${String(ti + 1).padStart(2, '0')}</span><div class="tp-ht"><h2>${esc(tp.t)}</h2><span class="tp-sub">${cnt} ${word} внутри${fl ? ` · <em>⚠ ${fl} на сверке</em>` : ''}</span></div>
      <button type="button" class="tp-go" data-more="${first.n}">Подробнее<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg></button></div>
    ${vis}${chips}</section>`;
}
const I3D = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><path d="M12 2.8l8 4.6v9.2l-8 4.6-8-4.6V7.4z"/><path d="M4 7.4l8 4.6 8-4.6M12 12v9.2"/></svg>';

/* выезжающая панель «Подробнее» */
let MORE = { list: [], i: 0 };
function moreList(n) { const m = DATA.modules.find(x => x.id === MOD_OF[n]); const t = m && m.topics.find(tp => tp.lead.includes(n) || tp.more.includes(n)); return t ? [...t.lead, ...t.more].filter(x => x !== 159) : m ? m.slides : [n]; }
function openMore(n) {
  n = +n; if (n === 159) n = 158;
  const s = S(n); if (!s) return;
  MORE.list = moreList(n); MORE.i = MORE.list.indexOf(n);
  const d = $('#drw'), m = DATA.modules.find(x => x.id === MOD_OF[n]);
  const g = m && m.topics.map(t => ({ t: t.t, slides: [...t.lead, ...t.more] })).find(gr => gr.slides.includes(n));
  $('#drwSl').innerHTML = `${m ? sq(m.id) : ''}<span>${m ? esc(m.n + ' · ' + m.s) : ''}${g && g.t[0] !== '_' ? ' · ' + esc(g.t) : ''}</span><b>СЛ ${pad3(n)}</b>`;
  const extra = n === 158 ? body(S(159)) : '';
  $('#drwB').innerHTML = `<h2>${esc(n === 158 ? 'Глоссарий: 30 терминов и сокращений' : s.t)}</h2>${s.flag ? '<div class="chip warn" style="margin-bottom:12px">⚠ в материале есть оговорка: цифры и даты требуют сверки с первичным документом</div>' : ''}
    ${figHTML(n)}${n === 41 ? '<p class="drw-sub">Портфель ранних подпроектов — из чего состоит график:</p>' : ''}${body(s)}${extra}${notesHTML(s.notes, s.flag)}`;
  $('#drwP').disabled = MORE.i <= 0; $('#drwN').disabled = MORE.i < 0 || MORE.i >= MORE.list.length - 1;
  try { abbrify($('#drwB')); } catch (e) {}
  $('#drwB').scrollTop = 0; d.classList.add('on'); document.body.classList.add('drw-open');
  $$('[data-cu]', d).forEach(countUp);
}
function closeMore() { $('#drw').classList.remove('on'); document.body.classList.remove('drw-open'); }
function initMore() {
  document.addEventListener('click', e => { const b = e.target.closest('[data-more]'); if (b && !e.target.closest('#drw')) { e.preventDefault(); openMore(b.dataset.more); } });
  $('#drwX').addEventListener('click', closeMore); $('#drw').addEventListener('click', e => { if (e.target.id === 'drw') closeMore(); });
  $('#drwP').addEventListener('click', () => { if (MORE.i > 0) openMore(MORE.list[MORE.i - 1]); });
  $('#drwN').addEventListener('click', () => { if (MORE.i < MORE.list.length - 1) openMore(MORE.list[MORE.i + 1]); });
  addEventListener('keydown', e => { if (!$('#drw').classList.contains('on')) return; if (e.key === 'Escape') closeMore(); if (e.key === 'ArrowRight') $('#drwN').click(); if (e.key === 'ArrowLeft') $('#drwP').click(); });
  addEventListener('hashchange', closeMore);
}

/* ---------- эффекты ---------- */
function wireFx(root) {
  const io = new IntersectionObserver(es => es.forEach(e => {
    if (!e.isIntersecting) return;
    e.target.classList.add('in'); io.unobserve(e.target);
    $$('[data-cu]', e.target).forEach(countUp);
    e.target.dispatchEvent(new CustomEvent('seen'));
  }), { threshold: .08 });
  $$('.reveal', root).forEach(el => io.observe(el));
  CLEAN.push(() => io.disconnect());
  $$('.spot', root).forEach(el => {
    el.insertAdjacentHTML('afterbegin', '<span class="spot-l"></span>');
    el.addEventListener('pointermove', e => { const r = el.getBoundingClientRect(); el.style.setProperty('--mx', (e.clientX - r.left) / Z + 'px'); el.style.setProperty('--my', (e.clientY - r.top) / Z + 'px'); });
  });
}
function countUp(el) {
  const to = +el.dataset.cu, d = +(el.dataset.d || 0), pre = el.dataset.pre || '', suf = el.dataset.suf || '', t0 = performance.now(), dur = RM ? 0 : 1300;
  const f = now => { const k = dur ? clamp((now - t0) / dur, 0, 1) : 1; el.textContent = pre + fmt(to * (1 - Math.pow(1 - k, 3)), d) + suf; if (k < 1) requestAnimationFrame(f); };
  requestAnimationFrame(f);
}
/* «~86 млн т» → счётчик; даты, диапазоны и годы остаются текстом */
function numHTML(v) {
  const m = /^([~≈$№]*)(\d{1,3}(?:[  ]\d{3})*|\d+)(,\d+)?(.*)$/.exec(v);
  if (!m) return esc(v);
  const [, pre, int, frac, suf] = m; const n = parseFloat(int.replace(/\s/g, '') + (frac ? '.' + frac.slice(1) : ''));
  if (/^[.,:\d–\-/]/.test(suf) || (!pre && n >= 1900 && n <= 2100) || /\d/.test(suf.slice(0, 3))) return esc(v);
  return `<span data-cu="${n}" data-d="${frac ? frac.length - 1 : 0}" data-pre="${esc(pre)}" data-suf="${esc(suf)}">${esc(v)}</span>`;
}
let Z = 1;
function hover(box, svg, n, x0, x1, vbW, onMove) {
  const tip = $('.tip', box);
  const move = e => {
    const r = svg.getBoundingClientRect(); const sx = (e.clientX - r.left) / r.width * vbW;
    const i = clamp(Math.round((sx - x0) / ((x1 - x0) || 1) * (n - 1)), 0, n - 1);
    const html = onMove(i); if (html == null) return;
    tip.innerHTML = html; tip.classList.add('on');
    const br = box.getBoundingClientRect(), tr = tip.getBoundingClientRect(), tw = tr.width, th = tr.height;
    let lx = e.clientX - br.left + 16; if (lx + tw > br.width) lx = e.clientX - br.left - tw - 16;
    tip.style.transform = `translate(${Math.max(0, lx) / Z}px,${clamp(e.clientY - br.top - th / 2, -10, br.height - th) / Z}px)`;
  };
  svg.addEventListener('pointermove', move); svg.addEventListener('pointerleave', () => tip.classList.remove('on'));
}

/* =====================================================================
   4. ДВИЖОК БЛОКОВ
   ===================================================================== */
const notesHTML = (arr, warn) => arr && arr.length ? `<div class="notes${warn ? ' warn' : ''}">${arr.map(x => `<p>${esc(x)}</p>`).join('')}</div>` : '';
function body(s) {
  switch (s.type) {
    case 'points': return `<ol class="pts">${s.items.map((t, i) => `<li style="--i:${i}"><span class="k">${String(i + 1).padStart(2, '0')}</span><span>${esc(t)}</span></li>`).join('')}</ol>`;
    case 'stats': return `<div class="sts">${s.items.map(([v, l]) => `<div class="st"><b>${numHTML(v)}</b><span>${esc(l)}</span></div>`).join('')}</div>`;
    case 'flow': return flowHTML(s.steps);
    case 'timeline': return `<ol class="tl">${s.items.map(([d, x], i) => `<li style="--i:${i}"><span class="d">${esc(d)}</span><span class="x">${esc(x)}</span></li>`).join('')}</ol>`;
    case 'compare': {
      const col = h => /НЕ |НЕТ|ОТРИЦ|РИСК|ИНОСТР/.test(h) ? 'var(--crim)' : /ДОСТИГ|ПОЛОЖ/.test(h) ? 'var(--good)' : 'var(--brand)';
      return `<div class="cmp">${s.cols.map(c => `<div class="col" style="--cc:${col(c.h)}"><h4>${esc(c.h)}</h4><ul>${c.items.map(x => `<li>${esc(x)}</li>`).join('')}</ul></div>`).join('')}</div>`;
    }
    case 'table': return tableHTML(s.head, s.rows);
    case 'quote': return `<p class="quote">${esc(s.items[0])}</p>${s.items[1] ? `<p>${esc(s.items[1])}</p>` : ''}`;
    default: return `<div class="pts">${(s.items || []).map(t => `<p style="margin:0 0 6px">${esc(t)}</p>`).join('')}</div>`;
  }
}
function tableHTML(head, rows) {
  return `<div class="tw cards"><table><thead><tr>${head.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map((c, i) => `<td data-l="${esc(head[i] || '')}">${esc(c)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
}
function flowHTML(steps, nowIdx = -1) {
  const arr = '<span class="fa"><svg width="26" height="12" viewBox="0 0 26 12"><path class="dash" d="M1 6h20" stroke="currentColor" stroke-width="2" fill="none"/><path d="M18 1l6 5-6 5" stroke="currentColor" stroke-width="2" fill="none" stroke-linecap="round"/></svg></span>';
  return `<div class="flow">${steps.map((st, i) => `${i ? arr : ''}<div class="fs${i === nowIdx ? ' now' : ''}" style="--i:${i}"><span class="k">${esc(st.k)}</span><b>${esc(st.t)}</b></div>`).join('')}</div>`;
}

/* ---------- фото в блоках: свой файl sNNN.webp (если положить в корень), иначе фото из набора ---------- */
const SIMG = { 22: 'Мелководный ледовый Каспий', 29: 'Ледостойкая морская платформа', 34: 'Береговой комплекс CPF', 47: 'Обследование коридора UXO',
  53: 'Морские инженерные изыскания', 75: 'Изготовление на казахстанской верфи', 77: 'Буксировка модуля по каналу', 78: 'Long-lead оборудование' };

function figHTML(n) {
  const cap = SIMG[n], own = 's' + pad3(n) + '.webp';
  if (!cap || !HAS.has(own)) return '';
  return `<figure class="sfig"><img src="${own}${VQ}" alt="" loading="lazy"><figcaption>${esc(cap)} · иллюстрация</figcaption></figure>`;
}
const WIDE = new Set(['table', 'flow', 'compare', 'quote']);
const natWide = s => !!(s.w || s.n === 44 || WIDE.has(s.type) || (s.type === 'timeline' && s.items.length > 3) || JSON.stringify(s).length > 1100);
const weight = s => JSON.stringify(s).length + (SIMG[s.n] && HAS.has('s' + pad3(s.n) + '.webp') ? 700 : 0);
function layout(ns) {   // пары одинарных блоков выравниваем по объёму, одиночки растягиваем на всю ширину
  const L = ns.map(n => S(n)).filter(s => s && s.type !== 'divider' && s.n !== 159).map(s => ({ s, wide: natWide(s) }));
  for (let i = 0; i < L.length; i++) {
    if (L[i].wide) continue;
    const nx = L[i + 1];
    if (!nx || nx.wide) { L[i].wide = true; continue; }
    const a = weight(L[i].s), b = weight(nx.s);
    if (Math.max(a, b) / Math.min(a, b) > 2.1) { L[i].wide = true; continue; }
    i++;
  }
  return L;
}
function block(s, opts = {}) {
  if (!s || s.type === 'divider') return '';
  if (s.n === 159) return '';
  const len = JSON.stringify(s).length;
  const wide = opts.wide ?? natWide(s);
  const cls = { quote: 'glass ice prism', compare: 'glass hi' }[s.type] || (s.w ? 'glass hi tick' : 'glass');
  const title = s.n === 158 ? 'Глоссарий: 30 терминов и сокращений' : s.n === 41 ? 'Ранние работы: кто, что, когда и как' : s.t;
  let inner = s.w && W[s.w] ? W[s.w](s) : body(s) + notesHTML(s.notes, s.flag);
  if (s.n === 44) inner = `<div class="duo"><div>${body(s)}</div>${dredgeSVG()}</div>${notesHTML(s.notes, s.flag)}`;
  else inner = figHTML(s.n) + inner;
  return `<section class="blk ${cls} spot reveal${wide ? ' w2' : ''}${opts.solo ? ' solo' : ''}" id="s${s.n}" ${s.w && MOUNT[s.w] ? `data-w="${s.w}" data-n="${s.n}"` : ''}>
    <div class="b-h"><span class="sl">СЛ ${pad3(s.n)}</span><h3>${esc(title)}</h3>${s.flag ? '<span class="chip warn flag" title="В тексте слайда есть оговорка: цифры/даты требуют сверки с первичным документом">⚠ сверка</span>' : ''}<button type="button" class="b-more" data-more="${s.n}">Подробнее<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg></button></div>
    ${inner}</section>`;
}

/* ---------- главная: панорама проекта ---------- */
const STATUS = [
  { d: '27.02.2023', t: 'Контракт недропользования', s: 'done', n: 11 },
  { d: '10.10.2024', t: 'Контракт FEED', s: 'done', n: 11 },
  { d: '22.10.2025', t: 'Санкции OFAC против ЛУКОЙЛа', s: 'risk', n: 96 },
  { d: 'Дек. 2025', t: 'FEED 99,9% · ПДПР · КТЭО', s: 'done', n: 63 },
  { d: '28.07.2026', t: 'CNOOC — предпочтительный партнёр', s: 'done', n: 114 },
  { d: 'Нояб. 2026', t: 'OFAC рассматривает выход ЛУКОЙЛа', s: 'now', n: 96 },
  { d: 'III кв. 2027', t: 'FID — цель', s: 'plan', n: 128 },
  { d: 'IV кв. 2031', t: 'Первая нефть — ориентир', s: 'plan', n: 140 },
];
function statusRail() {
  const k = STATUS.findIndex(x => x.s === 'now');
  return `<section class="srail glass reveal"><div class="sr-h"><span class="lbl">Где проект сейчас</span><span class="sr-legend"><i class="done"></i>сделано<i class="risk"></i>риск<i class="now"></i>сейчас<i class="plan"></i>цель</span></div>
    <div class="sr-track" style="--p:${(k / (STATUS.length - 1) * 100).toFixed(1)}%"><span class="sr-line"></span><span class="sr-fill"></span>
    ${STATUS.map((x, i) => `<button type="button" class="sr-n ${x.s}" data-more="${x.n}" style="--x:${(i / (STATUS.length - 1) * 100).toFixed(2)}%;--i:${i}"><span class="dot"></span><span class="sr-d">${esc(x.d)}</span><span class="sr-t">${esc(x.t)}</span></button>`).join('')}</div></section>`;
}
function pageStart(m) {
  const s6 = S(6), mods = DATA.modules.filter(x => x.id !== 'start' && x.id !== 'learn');
  const seen = new Set(store.get(seenKey(), []));
  return `<div class="page">
    <section class="hero3d reveal in" id="h3">
      <div class="h3-fb"></div>
      <div class="h3-txt glass prism">
        <div class="eyebrow">Стратегическая панорама · данные обновлены ${DATA.meta.asof.split('-').reverse().join('.')}</div>
        <h1>Каламкас-море<span>– Хазар</span></h1>
        <p>${esc(s6.notes[0])} КМГ и ЛУКОЙЛ — по 50% в операторе ККО.</p>
        <div class="h3-btns"><button type="button" class="btn-3d" data-open3d><span class="b3-ic">${I3D}</span>Открыть 3D-модель<small>CPF и морская часть</small></button>
          <a class="btn-g" href="#start/s16">Карта проекта ↓</a></div>
      </div>
      <div class="live glass prism" id="live"><iframe title="3D-модель CPF — витрина" tabindex="-1" aria-hidden="true" src="about:blank"></iframe>
        <div class="lv-ph"><div class="v3d-cube"><i></i><i></i><i></i></div><span class="lv-st">готовлю 3D-модель…</span></div>
        <button type="button" class="lv-hit" data-open3d aria-label="Открыть 3D-модель на весь экран"></button>
        <div class="lv-bar"><span class="lv-dot"></span><b>Живая 3D-модель · береговой комплекс CPF</b><span class="lv-cta">${I3D}на весь экран</span></div></div>
      <div class="hero-kpi">${m.key.map(([v, l, d, n], i) => `<button type="button" class="hk glass prism" data-more="${n}" style="--i:${i}"><b>${numHTML(v)}</b><span class="hk-l">${esc(l)}</span><span>${esc(d)}</span></button>`).join('')}</div>
    </section>
    ${statusRail()}
    <div class="blocks">${block(S(7), { wide: true })}</div>
    ${m.topics.filter(t => t.t[0] !== '_').map((t, ti) => topicHTML(t, ti)).join('')}
    <section class="grp"><div class="grp-h reveal"><span class="grp-n">→</span><h2>Разделы проекта</h2><span class="grp-line"></span><span class="chip">изучено ${[...seen].filter(x => mods.some(mm => mm.id === x)).length} из ${mods.length}</span></div>
      <div class="mods">${mods.map((x, i) => `<a class="mod reveal" style="--d:${i * 40}ms;--k:${i}" href="#${x.id}"><div class="ph" style="${banImg(x, 1)}"></div>${sq(x.id, 'mico')}${seen.has(x.id) ? '<span class="chip good v">✓ изучено</span>' : ''}<div class="mod-c glass"><span class="no">${x.id === 'mA' ? 'ПРИЛОЖЕНИЕ' : 'РАЗДЕЛ ' + x.n}</span><b>${esc(x.s)}</b>${x.key[0] ? `<span class="mk"><em>${esc(x.key[0][0])}</em> ${esc(x.key[0][1])}</span>` : `<span class="clamp">${esc(x.d)}</span>`}</div></a>`).join('')}</div></section>
  </div>`;
}

/* ---------- полноэкранная 3D-модель (зашифрована тем же ключом, что и данные) ---------- */
let K3D_P = null; const K3D_L = new Set();
function getK3D() {
  return K3D_P ||= (async () => {
    if (!CFG.k3d || !DEK) throw new Error('nok3d');
    const r = await fetch(CFG.k3d + VQ); if (!r.ok) throw new Error('nofile');
    const total = +r.headers.get('content-length') || 0, rd = r.body.getReader(), chunks = []; let got = 0;
    for (;;) { const { done, value } = await rd.read(); if (done) break; chunks.push(value); got += value.length; K3D_L.forEach(f => f(total ? got / total : -got)); }
    const b = new Uint8Array(got); let o = 0; chunks.forEach(c => { b.set(c, o); o += c.length; });
    K3D_L.forEach(f => f(1.01));
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, DEK, b.slice(12));
    return URL.createObjectURL(new Blob([plain], { type: 'text/html' }));
  })().catch(e => { K3D_P = null; throw e; });
}
const progTxt = k => k > 1 ? 'расшифровка…' : k >= 0 ? `загрузка ${Math.round(k * 100)}%` : `загружено ${(-k / 1e6).toFixed(1)} МБ`;
function postLive(msg) { $$('#live iframe').forEach(f => { try { f.contentWindow.postMessage(msg, '*'); } catch (e) {} }); }
async function live3D(box) {
  if (!box) return;
  const fr = $('iframe', box), st = $('.lv-st', box);
  const onp = k => { st.textContent = progTxt(k); }; K3D_L.add(onp);
  let vis = true;
  const io = new IntersectionObserver(es => { vis = es[0].isIntersecting; postLive(vis && !$('#v3d').classList.contains('on') ? 'khz-resume' : 'khz-pause'); }); io.observe(box);
  const onMsg = e => { if (e.data === 'khz-kiosk-ready' && e.source === fr.contentWindow) { box.classList.add('ready'); if (!vis) postLive('khz-pause'); } };
  addEventListener('message', onMsg);
  CLEAN.push(() => { io.disconnect(); K3D_L.delete(onp); removeEventListener('message', onMsg); fr.src = 'about:blank'; });
  try { const url = await getK3D(); if (!document.body.contains(box)) return; st.textContent = 'строю площадку…'; fr.src = url + '#kiosk'; }
  catch (e) { console.error(e); box.classList.add('fail'); st.textContent = '3D-модель недоступна'; }
}
async function open3D() {
  const ov = $('#v3d'), pr = $('#v3dP'), bar = $('#v3dBar');
  ov.classList.remove('ready'); ov.classList.add('on'); document.body.classList.add('v3d-open'); postLive('khz-pause');
  const onp = k => { pr.textContent = progTxt(k); bar.style.width = Math.min(100, k > 0 ? k * 100 : 50) + '%'; };
  K3D_L.add(onp);
  try { const url = await getK3D(); pr.textContent = 'строю площадку…'; bar.style.width = '100%'; $('#v3dF').src = url; }
  catch (e) { console.error(e); pr.textContent = 'Не удалось открыть 3D-модель. Обновите страницу (Ctrl+F5).'; }
  finally { K3D_L.delete(onp); }
}
function close3D() { const ov = $('#v3d'); ov.classList.remove('on', 'ready'); document.body.classList.remove('v3d-open'); postLive('khz-resume'); setTimeout(() => { if (!ov.classList.contains('on')) $('#v3dF').src = 'about:blank'; }, 400); }
function init3D() {
  $('#v3dF').addEventListener('load', () => { if ($('#v3dF').src.startsWith('blob:')) $('#v3d').classList.add('ready'); });
  $('#v3dX').addEventListener('click', close3D);
  addEventListener('message', e => { if (e.data === 'khz-3d-close') close3D(); });
  document.addEventListener('click', e => { if (e.target.closest('[data-open3d]')) { e.preventDefault(); open3D(); } });
  addEventListener('keydown', e => { if (e.key === 'Escape' && $('#v3d').classList.contains('on')) close3D(); });
}

/* =====================================================================
   5. ВИДЖЕТЫ
   W[w](slide) → html; MOUNT[w](el, slide) → поведение
   ===================================================================== */
const W = {}, MOUNT = {};
const ptsMini = (arr, start = 0) => `<ol class="pts">${arr.map((t, i) => `<li style="--i:${i}"><span class="k">${String(i + 1 + start).padStart(2, '0')}</span><span>${esc(t)}</span></li>`).join('')}</ol>`;

/* ---- карта ---- */
/* ---- карта: реальная береговая линия (Natural Earth 1:10m), положение участков ориентировочное ---- */
const CASPIAN_D = 'M332.0 694.0L326.4 696.3L325.8 694.5L327.1 689.8L325.1 689.4L325.8 684.8L324.4 681.5L315.4 675.5L312.6 670.9L313.3 666.3L314.7 666.3L318.8 674.1L323.0 675.0L329.9 670.0L330.6 673.2L333.4 676.4L334.1 685.7L338.9 694.5L332.0 694.0ZM204.6 700.0L202.5 689.8L192.8 678.7L189.4 671.8L189.4 666.3L200.4 641.7L205.3 637.6L214.3 635.3L213.6 640.4L202.5 646.8L196.3 663.9L196.3 672.7L200.4 677.8L203.2 676.9L203.9 690.3L206.7 695.4L212.9 697.7L216.4 700.9L219.8 700.9L228.8 695.4L225.4 703.7L219.8 707.4L213.6 706.5L204.6 700.0ZM245.4 637.6L259.3 633.9L260.0 637.1L258.6 643.1L255.1 648.2L256.5 658.9L254.4 664.9L251.0 668.6L246.1 669.5L243.4 667.2L242.0 661.2L245.4 637.6ZM96.6 246.8L87.6 244.0L89.0 237.5L82.7 231.5L81.4 232.5L81.4 235.7L68.2 232.0L62.0 227.8L58.5 222.3L59.9 229.7L73.1 243.6L75.8 252.3L64.1 250.5L57.1 239.9L53.7 239.4L53.7 241.2L56.4 244.5L58.5 255.6L63.4 258.4L70.3 265.8L71.7 270.8L70.3 276.9L62.7 270.8L53.7 259.3L48.1 254.7L43.3 254.7L48.1 260.2L48.8 267.1L56.4 275.0L53.7 276.9L35.7 269.9L32.2 271.3L34.3 275.9L41.2 279.2L43.3 292.1L50.9 303.2L57.1 308.3L58.5 311.5L57.1 314.3L54.4 314.8L48.1 310.2L30.8 303.7L27.4 298.6L32.2 293.5L28.7 291.7L26.7 293.0L23.2 299.5L14.9 305.1L15.6 308.8L11.4 314.3L17.0 314.8L20.4 317.6L23.2 339.8L21.8 342.1L17.7 338.8L13.5 331.0L8.0 329.6L5.2 334.2L-1.0 336.5L-12.8 344.4L-8.6 354.1L-12.8 360.1L-14.2 358.7L-16.3 347.1L-19.7 343.0L-23.2 340.7L-21.8 354.1L-30.8 342.5L-32.2 344.4L-25.3 355.9L-23.9 361.9L-27.3 363.3L-34.9 349.5L-39.8 348.5L-32.9 359.6L-34.9 368.0L-37.0 368.0L-41.9 356.9L-48.8 350.8L-55.0 348.1L-57.7 351.8L-57.7 -82.2L1057.7 -82.2L1057.7 1177.7L514.7 1177.7L513.4 1174.1L516.1 1166.7L515.4 1161.6L513.4 1156.0L509.9 1152.8L502.3 1156.5L488.4 1156.9L482.2 1163.0L473.2 1158.8L455.2 1163.0L437.9 1163.0L435.1 1160.2L435.8 1153.7L442.8 1131.5L444.8 1119.9L446.2 1083.9L437.9 1063.5L437.2 1052.0L426.8 1042.7L424.1 1033.9L418.5 1035.3L414.4 1033.9L406.8 1024.2L388.8 985.8L385.3 971.0L382.5 965.0L383.2 956.2L375.6 947.9L365.9 928.0L357.6 924.3L356.2 920.6L357.6 912.3L355.5 879.5L350.0 872.5L342.4 866.5L326.4 858.6L258.6 846.2L245.4 839.2L237.8 830.0L236.4 824.0L237.8 811.9L236.4 800.8L237.8 798.5L235.8 793.4L235.8 775.9L237.8 770.8L241.3 778.6L244.1 774.9L246.8 762.9L248.9 761.5L249.6 751.8L252.4 750.0L257.9 753.7L288.4 759.7L311.2 756.0L313.3 760.1L332.7 761.1L337.5 765.7L340.3 763.8L343.1 757.8L360.4 758.8L371.4 767.5L377.0 774.9L385.3 776.3L386.7 778.2L386.0 780.0L383.2 781.9L386.0 786.5L406.8 797.6L412.3 798.5L423.4 796.7L428.2 794.4L440.7 780.0L455.2 777.7L458.0 777.7L456.6 786.5L462.1 788.3L475.3 785.6L487.8 791.6L492.6 791.1L494.7 787.9L494.0 783.7L491.2 780.5L476.7 771.7L469.1 764.3L464.2 763.4L446.2 768.0L440.7 762.9L434.4 742.6L429.6 734.2L403.3 713.0L394.3 711.1L391.5 707.4L379.1 699.1L377.7 694.5L377.7 682.9L382.5 679.7L383.2 672.7L375.6 670.4L374.9 667.2L377.0 663.0L386.0 658.4L397.1 657.9L399.8 656.1L403.3 650.5L413.7 642.7L422.7 639.4L433.1 650.1L437.2 650.5L438.6 646.8L431.7 629.7L434.4 620.5L431.7 613.1L435.1 604.7L441.4 595.5L444.1 586.7L460.8 566.4L462.8 561.7L464.2 550.6L467.0 553.0L472.5 562.2L479.4 565.4L489.1 565.4L498.8 563.1L511.3 551.6L517.5 551.1L522.4 545.1L526.5 534.9L530.7 532.1L534.8 538.6L536.9 546.5L556.3 550.2L561.8 555.7L565.3 556.6L578.4 549.3L595.1 553.0L654.6 545.1L662.9 547.4L676.8 545.6L685.8 547.4L718.3 562.2L737.7 565.0L751.5 571.4L769.5 569.6L790.3 575.1L806.9 567.7L811.1 564.0L816.6 565.9L819.4 563.6L820.8 561.3L820.1 558.5L816.6 556.2L796.5 552.0L791.0 546.0L775.8 542.8L745.3 528.4L740.4 522.0L731.4 520.1L722.4 516.0L719.0 513.2L719.7 509.9L717.6 505.8L719.7 500.2L719.0 487.3L720.4 482.2L722.4 479.0L729.4 475.7L734.9 460.9L741.8 448.0L745.3 443.8L753.6 439.2L763.3 425.3L769.5 409.1L777.1 400.8L780.6 389.2L786.1 377.7L784.1 370.3L784.8 366.6L791.0 356.9L793.8 333.3L799.3 308.8L799.3 289.8L793.8 275.5L785.4 264.4L775.8 254.7L779.2 255.1L788.9 262.1L788.9 259.7L785.4 257.4L784.1 253.3L783.4 248.2L784.8 243.1L773.0 252.3L768.8 250.5L768.8 245.4L770.9 238.0L777.1 226.4L777.1 231.5L783.4 234.3L786.1 232.0L787.5 227.8L788.2 217.7L790.3 213.0L791.7 218.6L793.8 217.2L796.5 209.3L806.9 208.4L808.3 203.8L809.0 193.1L805.5 186.7L789.6 181.6L788.2 177.9L788.9 169.1L785.4 149.7L779.2 137.2L767.4 138.1L757.1 123.3L753.6 121.0L727.3 125.2L716.9 123.3L695.4 123.3L687.1 120.1L680.2 112.7L664.3 109.4L660.8 109.9L658.8 112.2L657.4 124.7L645.6 138.6L627.6 145.0L622.1 145.5L615.8 140.9L613.1 141.3L611.7 143.7L612.4 147.4L620.0 151.1L622.8 155.7L624.1 161.7L598.5 160.8L590.9 156.1L590.2 150.1L588.8 150.6L577.1 139.5L576.4 136.3L581.2 129.8L580.5 127.0L577.1 125.6L569.4 140.9L566.0 142.3L559.8 142.3L548.7 138.1L557.0 128.4L552.8 127.0L539.7 134.4L535.5 134.4L527.9 129.8L516.8 120.1L514.8 115.5L518.2 103.9L518.2 98.3L515.4 93.7L510.6 93.3L507.1 96.0L502.3 112.7L498.8 113.1L489.8 98.8L481.5 92.8L433.1 81.2L425.4 76.6L420.6 77.5L404.7 87.7L379.1 93.3L366.6 104.4L359.0 99.3L354.8 99.3L353.4 103.4L354.8 104.4L338.2 132.6L334.8 135.3L332.7 130.7L338.2 118.2L336.8 116.4L327.8 125.2L323.0 127.9L317.4 129.3L310.5 127.0L309.1 145.5L307.8 150.1L305.0 154.3L301.5 156.1L298.1 154.8L304.3 146.0L303.6 142.7L299.4 141.8L292.5 143.7L289.1 146.9L279.4 139.0L275.2 137.6L272.4 141.8L266.2 159.4L262.8 162.6L264.1 158.9L264.1 149.2L261.4 151.5L257.9 160.8L249.6 164.0L240.6 180.2L236.4 184.8L233.0 183.9L235.1 175.1L233.0 173.7L224.7 178.3L207.4 196.4L199.1 209.3L194.9 211.2L185.2 211.2L178.3 218.6L172.1 221.8L170.0 225.5L161.7 224.6L158.9 226.9L157.5 235.2L152.0 233.4L148.5 228.3L146.4 229.2L145.7 238.0L137.4 229.7L135.4 230.1L135.4 241.2L122.9 225.5L119.4 223.7L120.8 241.2L116.7 238.9L111.1 246.8L109.7 240.3L107.0 237.1L95.9 232.0L90.4 226.4L91.1 233.8L93.8 237.1L96.6 246.8ZM697.5 545.1L689.9 538.6L685.1 532.1L683.0 526.1L685.8 522.0L691.3 517.8L692.0 512.7L703.1 514.6L706.5 519.2L711.4 536.3L712.1 546.5L707.2 548.8L697.5 545.1ZM-47.4 399.4L-49.5 406.8L-46.7 410.0L-46.7 414.2L-39.8 427.2L-45.3 423.9L-49.5 427.2L-53.6 427.6L-55.0 429.5L-54.3 434.6L-57.7 431.2L-57.7 417.7L-55.7 415.6L-57.7 415.9L-57.7 391.1L-47.4 392.9L-47.4 399.4ZM-52.3 378.1L-57.7 385.5L-57.7 368.6L-52.3 378.1ZM154.7 325.9L150.6 322.2L147.8 315.7L138.8 290.7L138.1 285.6L144.4 285.6L152.7 290.7L158.2 297.7L161.0 305.1L161.7 311.5L158.2 324.0L154.7 325.9Z';
const GEO = { k: 0.702153, sx: 273.8829 };
const geo = (lon, lat) => [+((lon - 49) * GEO.k * GEO.sx).toFixed(1), +((47.4 - lat) * GEO.sx).toFixed(1)];
W.map = s => {
  const [kx, ky] = geo(50.85, 45.80), [hx, hy] = geo(50.58, 45.60), [lx, ly] = geo(51.47, 45.39), [cx, cy] = geo(51.6, 45.32);
  const VB = [173, 315, 539, 370], km = 273.8829 / 111.2;
  const grid = [];
  for (let lat = 45; lat <= 46.25; lat += .25) { const y = geo(50, lat)[1]; grid.push(`<path d="M${VB[0]} ${y}H${VB[0] + VB[2]}" class="gl"/><text x="${VB[0] + 4}" y="${y - 3}" class="gt">${Math.floor(lat)}°${String(Math.round(lat % 1 * 60)).padStart(2, '0')}′ с.ш.</text>`); }
  for (let lon = 50; lon <= 52.5; lon += .5) { const x = geo(lon, 45)[0]; grid.push(`<path d="M${x} ${VB[1]}V${VB[1] + VB[3]}" class="gl"/><text x="${x + 3}" y="${VB[1] + VB[3] - 4}" class="gt">${Math.floor(lon)}°${String(Math.round(lon % 1 * 60)).padStart(2, '0')}′ в.д.</text>`); }
  return `<div class="map real" id="mapW"><svg viewBox="${VB.join(' ')}" aria-label="Карта расположения участков">
  <defs>
    <linearGradient id="wG" x1="0" y1="0" x2=".35" y2="1"><stop offset="0" stop-color="#9ed3da"/><stop offset=".5" stop-color="#6db4cf"/><stop offset="1" stop-color="#3f8fbd"/></linearGradient>
    <filter id="wN" x="0" y="0" width="100%" height="100%"><feTurbulence type="fractalNoise" baseFrequency=".55 .12" numOctaves="2" seed="4"/><feColorMatrix values="0 0 0 0 1 0 0 0 0 1 0 0 0 0 1 0 0 0 .5 -.18"/></filter>
    <linearGradient id="lG" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#e8dab6"/><stop offset=".55" stop-color="#d9c398"/><stop offset="1" stop-color="#c7a878"/></linearGradient>
    <filter id="terr" x="-5%" y="-5%" width="110%" height="110%"><feTurbulence type="fractalNoise" baseFrequency=".035" numOctaves="6" seed="9" result="n"/>
      <feDiffuseLighting in="n" surfaceScale="3.2" lighting-color="#ffffff" result="lt"><feDistantLight azimuth="225" elevation="48"/></feDiffuseLighting>
      <feComposite in="SourceGraphic" in2="lt" operator="arithmetic" k1="1.12" k2="0" k3="0" k4="0" result="sh"/><feComposite in="sh" in2="SourceAlpha" operator="in"/></filter>
    <filter id="cHalo" x="-10%" y="-10%" width="120%" height="120%"><feGaussianBlur stdDeviation="4"/></filter>
    <radialGradient id="kG"><stop offset="0" stop-color="#ffd27a" stop-opacity=".75"/><stop offset="1" stop-color="#e08a1e" stop-opacity=".25"/></radialGradient>
    <radialGradient id="hG"><stop offset="0" stop-color="#ff9aa8" stop-opacity=".7"/><stop offset="1" stop-color="#e0284a" stop-opacity=".22"/></radialGradient>
  </defs>
  <rect x="${VB[0]}" y="${VB[1]}" width="${VB[2]}" height="${VB[3]}" fill="url(#wG)"/>
  <rect x="${VB[0]}" y="${VB[1]}" width="${VB[2]}" height="${VB[3]}" filter="url(#wN)" opacity=".5"/>
  <path d="${CASPIAN_D}" fill="none" stroke="#d2f3ef" stroke-width="16" opacity=".8" filter="url(#cHalo)"/>
  <path d="${CASPIAN_D}" fill="url(#lG)" filter="url(#terr)"/>
  <path d="${CASPIAN_D}" fill="none" stroke="#fbf6e8" stroke-width=".9" opacity=".95"/>
  <g class="grid">${grid.join('')}</g>
  <text x="${VB[0] + 26}" y="${VB[1] + 40}" class="ml sea">СЕВЕРНЫЙ КАСПИЙ</text>
  <text x="${VB[0] + 26}" y="${VB[1] + 54}" class="ml sea2">мелководье · глубины 3–10 м · ледовый период</text>
  <text x="${geo(51.95, 45.1)[0]}" y="${geo(51.95, 45.1)[1]}" class="ml land">п-ов Бузачи</text>
  <text x="${VB[0] + VB[2] - 10}" y="${geo(52, 45.36)[1]}" text-anchor="end" class="ml land sm">м-я Каламкас (суша), Каражанбас</text>
  <g class="far"><text x="${geo(51.75, 46.2)[0]}" y="${VB[1] + 14}" class="ml far">↑ Атырау ~160 км</text><text x="${VB[0] + VB[2] - 10}" y="${geo(51, 45.98)[1]}" text-anchor="end" class="ml far">Кашаган ~120 км ↗</text><text x="${geo(50.4, 45)[0]}" y="${VB[1] + VB[3] - 20}" class="ml far">↓ Актау ~220 км · Баутино ~145 км</text></g>
  <path class="route-d pipe" d="M${kx + 6} ${ky + 4} Q${(kx + lx) / 2 + 30} ${(ky + ly) / 2 - 18} ${lx} ${ly} L${cx} ${cy}"/>
  <g class="rlab" transform="translate(${(kx + lx) / 2 + 20} ${(ky + ly) / 2 - 18})"><rect x="-46" y="-11" width="92" height="20" rx="6"/><text text-anchor="middle" y="3">~64 км до берега</text></g>
  <path class="route-d" d="M${hx + 4} ${hy - 3} L${kx - 6} ${ky + 4}" style="stroke:#e0284a"/>
  <g class="rlab" transform="translate(${(hx + kx) / 2 - 30} ${(hy + ky) / 2})"><rect x="-26" y="-11" width="52" height="20" rx="6"/><text text-anchor="middle" y="3">~30 км</text></g>
  <g class="mk" data-k="0"><ellipse cx="${kx}" cy="${ky}" rx="${(25 * km).toFixed(1)}" ry="${(3.2 * km).toFixed(1)}" transform="rotate(-24 ${kx} ${ky})" fill="url(#kG)" stroke="#b86a0a" stroke-width="1.1" class="core"/>
    <circle cx="${kx}" cy="${ky}" r="4.5" fill="#0a2547" stroke="#fff" stroke-width="1.6"/><circle class="halo" cx="${kx}" cy="${ky}" r="4.5"/>
    <text x="${kx - 6}" y="${ky - 22}" text-anchor="middle" class="ml fld">Каламкас-море</text><text x="${kx - 6}" y="${ky - 11}" text-anchor="middle" class="ml fld2">структура ~50 × 6 км</text></g>
  <g class="mk" data-k="1"><ellipse cx="${hx}" cy="${hy}" rx="${(9 * km).toFixed(1)}" ry="${(4 * km).toFixed(1)}" transform="rotate(-18 ${hx} ${hy})" fill="url(#hG)" stroke="#c81e45" stroke-width="1.1" class="core"/>
    <circle cx="${hx}" cy="${hy}" r="4.5" fill="#0a2547" stroke="#fff" stroke-width="1.6"/><circle class="halo" cx="${hx}" cy="${hy}" r="4.5"/>
    <text x="${hx}" y="${hy + 24}" text-anchor="middle" class="ml fld">Хазар</text></g>
  <g class="cpf" data-more="34"><rect x="${cx - 5}" y="${cy - 5}" width="10" height="10" rx="2" fill="#0f957a" stroke="#fff" stroke-width="1.6"/><text x="${cx + 9}" y="${cy + 4}" class="ml fld2 dk">CPF · берег (ориентир)</text></g>
  <g transform="translate(${VB[0] + VB[2] - 30} ${VB[1] + 92})" class="na"><circle r="15"/><path d="M0 -10 L5 5 L0 1.5 L-5 5 Z"/><text y="-19" text-anchor="middle">С</text></g>
  <g transform="translate(${VB[0] + 16} ${VB[1] + VB[3] - 44})" class="sb"><rect x="-6" y="-14" width="${(50 * km + 20).toFixed(0)}" height="30" rx="6"/><path d="M0 4h${(25 * km).toFixed(1)}" class="a"/><path d="M${(25 * km).toFixed(1)} 4h${(25 * km).toFixed(1)}" class="b"/><text x="0" y="-3">0</text><text x="${(25 * km).toFixed(1)}" y="-3" text-anchor="middle">25</text><text x="${(50 * km).toFixed(1)}" y="-3" text-anchor="end">50 км</text></g>
  </svg><div class="mapcard glass prism" id="mapCard"></div><span class="map-src">береговая линия — Natural Earth 1:10 млн; контуры и положение участков — ориентировочно, по открытым данным</span></div>
  <div class="yr" style="margin-top:12px"><button class="btn" data-k="0">Каламкас-море</button><button class="btn" data-k="1">Хазар</button><button class="btn" data-k="2">Ауэзов</button></div>`;
};
MOUNT.map = el => {
  const s18 = S(18), s17 = S(17);
  const info = [
    { t: 'Каламкас-море', c: 'var(--brand)', p: s18.items[0], x: `${s17.items[0][0]} от берега · структура ${s17.items[3][0]} · ${s17.notes[0]}` },
    { t: 'Хазар', c: 'var(--crim)', p: s18.items[1], x: `${s17.items[1][0]} к ЮЗ от Каламкас-море · ${s17.notes[1]}` },
    { t: 'Ауэзов', c: 'var(--warn)', p: s18.items[2], x: 'На схеме не показан: положение и фазу освоения брать из актуальной ПДПР / GIS.' },
  ];
  const card = $('#mapCard', el);
  const show = k => { const i = info[k]; card.innerHTML = `<span class="lbl" style="color:${i.c}">участок недр · СЛ 018</span><h4>${i.t}</h4><p>${esc(i.p)}</p><p style="margin-top:8px;font-size:12px">${esc(i.x)}</p>`; $$('.yr .btn', el).forEach(b => b.classList.toggle('on', +b.dataset.k === k)); };
  $$('.mk', el).forEach(g => g.addEventListener('click', () => show(+g.dataset.k)));
  $$('.yr .btn', el).forEach(b => b.addEventListener('click', () => show(+b.dataset.k)));
  show(0);
};

/* ---- ресурсы: версии оценок ---- */
W.resources = s => `<div class="wtop"><div class="seg" id="resSeg"><button class="on" data-k="1">Нефть, млн т</button><button data-k="2">Газ, млрд м³</button></div>
  <div class="legend"><span style="--c:var(--brand)"><i></i>оценка</span><span style="--c:var(--warn)"><i class="hatch"></i>категория не ясна — проверить</span></div></div>
  <div class="chart" id="resC"></div>${tableHTML(s.head, s.rows)}${notesHTML(s.notes, true)}`;
MOUNT.resources = (el, s) => {
  const parse = v => { const m = /([\d]+(?:,\d+)?)/.exec(v || ''); return m ? parseFloat(m[1].replace(',', '.')) : null; };
  const draw = k => {
    const rows = s.rows.map(r => ({ l: r[0], v: parse(r[k]), raw: r[k], odd: /238/.test(r[1]) }));
    const mx = Math.max(...rows.map(r => r.v || 0)) * 1.08;
    $('#resC', el).innerHTML = `<div style="display:grid;gap:9px;margin-bottom:16px">${rows.map((r, i) => `<div style="display:grid;grid-template-columns:minmax(120px,190px) 1fr 86px;gap:12px;align-items:center;font-size:13px">
      <span style="color:var(--ink-2)">${esc(r.l)}</span>
      <span style="height:14px;border-radius:7px;background:rgba(8,36,74,.06);overflow:hidden"><i style="display:block;height:100%;width:${r.v ? r.v / mx * 100 : 0}%;border-radius:7px;background:${r.odd ? 'repeating-linear-gradient(45deg,var(--warn) 0 3px,rgba(192,131,0,.35) 3px 7px)' : 'linear-gradient(90deg,var(--brand-2),var(--brand))'};transform-origin:left;animation:grow 1s var(--ease) ${i * 90}ms backwards"></i></span>
      <b class="mono" style="text-align:right;color:var(--navy)">${esc(r.raw)}</b></div>`).join('')}</div>`;
  };
  $('#resSeg', el).addEventListener('click', e => { const b = e.target.closest('button'); if (!b) return; $$('#resSeg button', el).forEach(x => x.classList.toggle('on', x === b)); draw(+b.dataset.k); });
  draw(1);
};
document.head.insertAdjacentHTML('beforeend', '<style>@keyframes grow{from{transform:scaleX(0)}}</style>');

/* ---- производство: конвертер + учебный симулятор ---- */
const SIM = { qi: 450, di: 18, b: .5, wells: 40, pace: 10 };
const SIM_CTL = [
  { k: 'qi', l: 'Начальный дебит скважины', u: 'т/сут', min: 50, max: 1000, st: 10, d: 0 },
  { k: 'di', l: 'Темп падения', u: '%/год', min: 5, max: 60, st: 1, d: 0 },
  { k: 'b', l: 'Показатель Арпса b', u: '', min: 0, max: 1, st: .05, d: 2 },
  { k: 'wells', l: 'Фонд скважин', u: 'скв.', min: 5, max: 120, st: 1, d: 0 },
  { k: 'pace', l: 'Темп ввода', u: 'скв./год', min: 2, max: 30, st: 1, d: 0 },
];
W.production = s => `${body(s)}${notesHTML(s.notes, s.flag)}
  <div class="sim" style="margin-top:18px">
    <div class="glass lo" style="padding:16px;border-radius:16px"><div class="lbl" style="margin-bottom:10px">Конвертер плато</div>
      <label class="ctl"><span class="ctl-h"><span>Добыча, барр./сут</span><output id="cvB"></output></span><input type="range" id="cvBr" min="20000" max="140000" step="1000" value="80000"></label>
      <label class="ctl" style="margin-top:10px"><span class="ctl-h"><span>Баррелей в тонне</span><output id="cvF"></output></span><input type="range" id="cvFr" min="6.8" max="7.8" step="0.05" value="7.3"></label>
      <div class="out" style="margin-top:12px"><small>годовая добыча</small><b id="cvO">—</b><small>млн т/год · целевое плато ~4</small></div>
      <p style="font-size:11.5px;color:var(--muted);margin:10px 0 0">Коэффициент зависит от плотности нефти; 7,3 — типовой ориентир, не паспорт нефти проекта.</p></div>
    <div><div class="wtop"><div><div class="eyebrow">Симулятор «что если»</div><b style="font:600 15px var(--display);color:var(--navy)">Профиль добычи «что если» (Арпс)</b></div></div>
      <div class="outs"><div class="out"><small>пик</small><b id="soPk">—</b><small id="soPkY">—</small></div><div class="out"><small>за 25 лет</small><b id="soCum">—</b><small>млн т</small></div><div class="out" id="soPlB"><small>лет ≥ 4 млн т/г</small><b id="soPl">—</b><small>плато к цели</small></div></div>
      <div class="chart" id="simC"><div class="tip"></div></div></div>
  </div>
  <div class="ctls" style="grid-template-columns:repeat(auto-fit,minmax(200px,1fr));display:grid;margin-top:14px">${SIM_CTL.map(c => `<label class="ctl"><span class="ctl-h"><span>${c.l}</span><output id="o_${c.k}"></output></span><input type="range" id="r_${c.k}" min="${c.min}" max="${c.max}" step="${c.st}" value="${SIM[c.k]}"></label>`).join('')}</div>
  <div class="notes warn"><p>Параметры симулятора не из ПДПР: фонд скважин и профиль по месторождениям — в списке технических пробелов (СЛ 167). Это инструмент для обсуждения, не прогноз.</p></div>`;
function simCalc(p) {
  const Y = 25, M = Y * 12, Di = p.di / 100, q = new Float64Array(M), w = new Int32Array(M);
  for (let k = 0; k < p.wells; k++) { const st = Math.floor(k * 12 / p.pace); if (st >= M) break; for (let m = st; m < M; m++) { const t = (m - st) / 12; q[m] += p.b < .01 ? p.qi * Math.exp(-Di * t) : p.qi / Math.pow(1 + p.b * Di * t, 1 / p.b); w[m]++; } }
  const yr = [], wy = []; for (let y = 0; y < Y; y++) { let s = 0; for (let m = 0; m < 12; m++) s += q[y * 12 + m] * 30.4167; yr.push(s / 1e6); wy.push(w[y * 12 + 11]); }
  return { yr, wy };
}
MOUNT.production = el => {
  const cv = () => { const b = +$('#cvBr', el).value, f = +$('#cvFr', el).value; $('#cvB', el).textContent = fmt(b); $('#cvF', el).textContent = fmt(f, 2); $('#cvO', el).textContent = fmt(b * 365 / f / 1e6, 2);
    ['#cvBr', '#cvFr'].forEach(id => { const r = $(id, el); r.style.setProperty('--p', ((r.value - r.min) / (r.max - r.min) * 100) + '%'); }); };
  $('#cvBr', el).addEventListener('input', cv); $('#cvFr', el).addEventListener('input', cv); cv();
  const box = $('#simC', el), Wd = 620, H = 240, l = 40, r = 10, t = 10, b = 26;
  box.insertAdjacentHTML('beforeend', `<svg viewBox="0 0 ${Wd} ${H}"><defs><linearGradient id="simG" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#0a64a4" stop-opacity=".45"/><stop offset="1" stop-color="#19a2df" stop-opacity=".04"/></linearGradient></defs>
    <g class="sg"></g><g class="sb"></g><path class="sa" fill="url(#simG)"/><path class="sl2" fill="none" stroke="#0a64a4" stroke-width="2.4" stroke-linejoin="round"/>
    <line class="tg" stroke="#e0284a" stroke-dasharray="5 4"/><text class="tgl" style="font:500 10px 'IBM Plex Mono',monospace;fill:#e0284a">цель ~4 млн т/г</text>
    <rect x="${l}" y="${t}" width="${Wd - l - r}" height="${H - t - b}" fill="transparent"/></svg>`);
  const svg = $('svg', box); let res, raf = 0;
  const draw = () => {
    raf = 0; res = simCalc(SIM); const { yr, wy } = res, n = 25, pk = Math.max(...yr), pi = yr.indexOf(pk);
    const top = Math.max(5, Math.ceil(pk * 1.15)), X = i => l + (i + .5) / n * (Wd - l - r), Y = v => t + (1 - v / top) * (H - t - b);
    let g = ''; for (let k = 0; k <= 4; k++) { const v = top * k / 4; g += `<line class="gl" x1="${l}" x2="${Wd - r}" y1="${Y(v)}" y2="${Y(v)}"/><text class="ax" x="${l - 6}" y="${Y(v) + 3.5}" text-anchor="end">${fmt(v, v < 10 ? 1 : 0)}</text>`; }
    for (let i = 0; i < n; i += 4) g += `<text class="ax" x="${X(i)}" y="${H - 7}" text-anchor="middle">${i + 1} г.</text>`;
    $('.sg', svg).innerHTML = g;
    const mw = Math.max(...wy) || 1; $('.sb', svg).innerHTML = wy.map((v, i) => `<rect x="${X(i) - 4}" y="${H - b - v / mw * 30}" width="8" height="${v / mw * 30}" rx="2" fill="rgba(8,36,74,.1)"/>`).join('');
    const d = yr.map((v, i) => `${i ? 'L' : 'M'}${X(i).toFixed(1)} ${Y(v).toFixed(1)}`).join('');
    $('.sl2', svg).setAttribute('d', d); $('.sa', svg).setAttribute('d', `${d}L${X(n - 1)} ${H - b}L${X(0)} ${H - b}Z`);
    const ty = Y(4); [['x1', l], ['x2', Wd - r], ['y1', ty], ['y2', ty]].forEach(([a, v]) => $('.tg', svg).setAttribute(a, v)); $('.tgl', svg).setAttribute('x', Wd - r - 96); $('.tgl', svg).setAttribute('y', ty - 5);
    const pl = yr.filter(v => v >= 4).length;
    $('#soPk', el).textContent = fmt(pk, 2) + ' млн т'; $('#soPkY', el).textContent = `${pi + 1}-й год`; $('#soCum', el).textContent = fmt(yr.reduce((a, v) => a + v, 0), 0); $('#soPl', el).textContent = pl;
    $('#soPlB', el).className = 'out ' + (pl >= 5 ? 'ok' : pl ? '' : 'no');
    SIM_CTL.forEach(c => { const r = $('#r_' + c.k, el); $('#o_' + c.k, el).textContent = `${fmt(SIM[c.k], c.d)} ${c.u}`.trim(); r.style.setProperty('--p', ((SIM[c.k] - c.min) / (c.max - c.min) * 100) + '%'); });
  };
  SIM_CTL.forEach(c => $('#r_' + c.k, el).addEventListener('input', e => { SIM[c.k] = +e.target.value; if (!raf) raf = requestAnimationFrame(draw); }));
  draw();
  hover(box, svg, 25, l + (Wd - l - r) / 50, Wd - r - (Wd - l - r) / 50, Wd, i => `<div class="t-h">${i + 1}-й год</div><div class="t-r"><span><i style="--c:#0a64a4"></i>Добыча</span><b>${fmt(res.yr[i], 2)} млн т</b></div><div class="t-r"><span>Скважин</span><b>${res.wy[i]}</b></div>`);
};

/* ---- схема объектов ---- */
const SCH = [
  { k: 'OFFSHORE', t: 'Пласт /|скважины', n: 30, c: '#0a2547' },
  { k: 'ICE-RESISTANT', t: 'Платформы|1–2', n: 29, c: '#0a64a4' },
  { k: 'SUBSEA', t: 'Трубопроводы', n: 32, c: '#19a2df' },
  { k: 'ONSHORE', t: 'CPF', n: 34, c: '#0f957a' },
  { k: 'EXPORT', t: 'Сбыт /|газ', n: 36, c: '#e0284a' },
];
W.scheme = s => {
  const xs = SCH.map((_, i) => 20 + i * 196);
  return `<div class="scheme"><svg viewBox="0 0 980 280">
    <defs>${SCH.map((n, i) => i < 4 ? `<path id="lk${i}" d="M${xs[i] + 156} 92 L${xs[i + 1]} 92"/>` : '').join('')}<path id="bus" d="M30 228 L950 228"/></defs>
    ${SCH.map((n, i) => i < 4 ? `<use href="#lk${i}" stroke="${n.c}" stroke-opacity=".35" stroke-width="3"/>${[0, 1, 2].map(k => `<circle r="3.5" class="particle" fill="${SCH[i + 1].c}"><animateMotion dur="1.6s" begin="${k * .53}s" repeatCount="indefinite"><mpath href="#lk${i}"/></animateMotion></circle>`).join('')}` : '').join('')}
    ${SCH.map((n, i) => `<g class="sn" data-i="${i}" tabindex="0"><rect class="card" x="${xs[i]}" y="40" width="156" height="104" rx="16" fill="#fff" fill-opacity=".85" stroke="${n.c}" stroke-opacity=".5"/>
      <rect x="${xs[i]}" y="40" width="156" height="5" rx="2.5" fill="${n.c}"/>
      <text x="${xs[i] + 14}" y="66" style="font:500 10px 'IBM Plex Mono',monospace;letter-spacing:.1em;fill:${n.c}">${n.k}</text>
      <text x="${xs[i] + 14}" y="${n.t.includes('|') ? 89 : 98}" style="font:700 14.5px Montserrat,Onest,sans-serif;fill:#0a2547;letter-spacing:-.01em">${n.t.split('|').map((w, j) => `<tspan x="${xs[i] + 14}" dy="${j ? 17 : 0}">${w}</tspan>`).join('')}</text>
      <text x="${xs[i] + 14}" y="132" style="font:500 10.5px 'IBM Plex Mono',monospace;fill:#7689a3">подробнее · СЛ ${pad3(n.n)}</text>
      <line x1="${xs[i] + 78}" y1="144" x2="${xs[i] + 78}" y2="228" stroke="#7689a3" stroke-dasharray="2 4"/><circle cx="${xs[i] + 78}" cy="228" r="4" fill="#fff" stroke="#0a64a4" stroke-width="2"/></g>`).join('')}
    <use href="#bus" stroke="#0a64a4" stroke-width="2" stroke-dasharray="8 6" style="animation:dashmove 1.2s linear infinite"/>
    <rect x="250" y="240" width="480" height="26" rx="8" fill="#fff" fill-opacity=".9"/>
    <text x="490" y="257" text-anchor="middle" style="font:500 10.5px 'IBM Plex Mono',monospace;fill:#0a2547">ПОТОК ДАННЫХ И ЭНЕРГИИ · кабели + телеком + ESD/F&amp;G + SCADA/DCS</text>
  </svg></div><div id="snD"></div>${notesHTML([s.notes[s.notes.length - 1]])}`;
};
MOUNT.scheme = el => {
  const show = i => { const n = SCH[i], sl = S(n.n); $$('.sn', el).forEach(g => g.classList.toggle('on', +g.dataset.i === i));
    $('#snD', el).innerHTML = `<div class="sn-detail"><h4><span>${esc(n.t.replace('|', ' '))} · ${esc(sl.t)}</span><button class="lnk" data-go="${n.n}">к слайду ${pad3(n.n)} →</button></h4><ul>${(sl.items || []).slice(0, 3).map(x => `<li>${esc(x)}</li>`).join('')}</ul></div>`; };
  $$('.sn', el).forEach(g => { g.addEventListener('click', () => show(+g.dataset.i)); g.addEventListener('keydown', e => { if (e.key === 'Enter') show(+g.dataset.i); }); });
  el.addEventListener('click', e => { const b = e.target.closest('[data-go]'); if (b) location.hash = `${MOD_OF[+b.dataset.go]}/s${b.dataset.go}`; });
  show(1);
};

/* ---- канал через Уральскую седловину: разрез ---- */
const CAN = { dl: 0, dr: 4.0, uk: .5 };
W.canal = s => `${body(s)}
  <div class="sim" style="margin-top:16px">
    <div class="ctls">
      <div class="eyebrow">Разрез канала · «что если»</div>
      <label class="ctl"><span class="ctl-h"><span>Снижение уровня Каспия</span><output id="cnO1"></output></span><input type="range" id="cnR1" min="0" max="1.5" step="0.05" value="0"></label>
      <label class="ctl"><span class="ctl-h"><span>Осадка транспортной баржи</span><output id="cnO2"></output></span><input type="range" id="cnR2" min="2.5" max="5.5" step="0.1" value="4"></label>
      <label class="ctl"><span class="ctl-h"><span>Запас под килем</span><output id="cnO3"></output></span><input type="range" id="cnR3" min="0.2" max="1" step="0.05" value="0.5"></label>
      <div class="verdict" id="cnV"></div>
    </div>
    <div><div class="chart"><svg viewBox="0 0 620 250" id="cnS">
      <defs><linearGradient id="wat" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#19a2df" stop-opacity=".35"/><stop offset="1" stop-color="#0a64a4" stop-opacity=".12"/></linearGradient>
      <pattern id="soil" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="7" stroke="#b89b64" stroke-opacity=".5" stroke-width="2"/></pattern></defs>
      <rect id="cnW" x="0" width="620" fill="url(#wat)"/>
      <path id="cnWl" fill="none" stroke="#0a64a4" stroke-width="2"/>
      <line x1="0" x2="620" y1="40" y2="40" stroke="#0a2547" stroke-dasharray="4 4" stroke-opacity=".4"/><text x="8" y="34" class="ax">проектный уровень</text>
      <path d="M0 105 L200 105 L240 190 L380 190 L420 105 L620 105 L620 250 L0 250 Z" fill="#f2ead8"/><path d="M0 105 L200 105 L240 190 L380 190 L420 105 L620 105 L620 250 L0 250 Z" fill="url(#soil)" stroke="#b89b64" stroke-width="1.5"/>
      <text x="310" y="210" text-anchor="middle" class="ax">дно канала −4,8 м · ширина 120 м</text>
      <g id="cnB"><rect id="cnBr" x="250" width="120" rx="8" fill="#0a2547"/><rect id="cnBt" x="262" width="96" height="16" rx="4" fill="#e0284a"/></g>
      <line id="cnK" x1="230" x2="390" stroke="#e0284a" stroke-dasharray="3 3"/>
    </svg></div>
    <div class="outs"><div class="out"><small>доступная глубина</small><b id="cnA">—</b><small>м</small></div><div class="out"><small>нужно</small><b id="cnN">—</b><small>осадка + запас, м</small></div><div class="out"><small>доп. выемка</small><b id="cnX">—</b><small>млн м³ к 17,4</small></div></div></div>
  </div>${notesHTML(s.notes.concat(['Разрез укрупнённый: L×B×Δh без откосов и заносимости — порядок величины, не смета. Стоимость оптимизации нельзя считать пропорцией без bathymetry и sediment study (СЛ 046).']), true)}`;
MOUNT.canal = el => {
  const k = 30, base = 40;
  const draw = () => {
    const wl = base + CAN.dl * k, avail = 4.8 - CAN.dl, need = CAN.dr + CAN.uk, extra = Math.max(0, need - avail);
    const vol = 75000 * 120 * extra / 1e6;
    $('#cnW', el).setAttribute('y', wl); $('#cnW', el).setAttribute('height', 250 - wl);
    let d = ''; for (let x = 0; x <= 620; x += 10) d += `${x ? 'L' : 'M'}${x} ${(wl + Math.sin(x * .05) * 1.6).toFixed(1)}`; $('#cnWl', el).setAttribute('d', d);
    const keel = wl + CAN.dr * k; $('#cnBr', el).setAttribute('y', wl - 14); $('#cnBr', el).setAttribute('height', keel - wl + 14); $('#cnBt', el).setAttribute('y', wl - 30);
    const ky = wl + need * k; ['y1', 'y2'].forEach(a => $('#cnK', el).setAttribute(a, ky));
    $('#cnA', el).textContent = fmt(avail, 2); $('#cnN', el).textContent = fmt(need, 2); $('#cnX', el).textContent = extra ? '+' + fmt(vol, 1) : '0';
    const v = $('#cnV', el);
    if (!extra) { v.className = 'verdict ok'; v.innerHTML = `<span class="ic">✓</span><div><b>Проход по расчёту возможен</b>запас ${fmt(avail - need, 2)} м при выбранной осадке</div>`; }
    else { v.className = 'verdict no'; v.innerHTML = `<span class="ic">!</span><div><b>Не хватает ${fmt(extra, 2)} м глубины</b>углубление, другая баржа/модульность или маршрут — только после инженерного сравнения</div>`; }
    [['cnR1', 'cnO1', CAN.dl, ' м'], ['cnR2', 'cnO2', CAN.dr, ' м'], ['cnR3', 'cnO3', CAN.uk, ' м']].forEach(([r, o, val, u]) => { const rr = $('#' + r, el); $('#' + o, el).textContent = fmt(val, 2) + u; rr.style.setProperty('--p', ((rr.value - rr.min) / (rr.max - rr.min) * 100) + '%'); });
  };
  [['cnR1', 'dl'], ['cnR2', 'dr'], ['cnR3', 'uk']].forEach(([id, key]) => $('#' + id, el).addEventListener('input', e => { CAN[key] = +e.target.value; draw(); }));
  draw();
};


/* ---- анимированная схема земснаряда (СЛ 044) ---- */
function dredgeSVG() {
  return `<div><div class="dredge"><svg viewBox="0 0 600 300" aria-label="Схема дноуглубления">
  <defs><linearGradient id="dw" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#5cc3ef" stop-opacity=".55"/><stop offset="1" stop-color="#0a64a4" stop-opacity=".35"/></linearGradient>
  <pattern id="ds" width="9" height="9" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="9" stroke="#b89b64" stroke-opacity=".45" stroke-width="2.5"/></pattern>
  <clipPath id="dcut"><rect x="0" y="0" height="300" width="0"><animate attributeName="width" values="40;600;600" keyTimes="0;.85;1" dur="12s" repeatCount="indefinite"/></rect></clipPath></defs>
  <rect x="0" y="92" width="600" height="208" fill="url(#dw)"/>
  ${[0, 1, 2].map(k => `<path d="M0 ${92 + k * 6} Q 75 ${88 + k * 6} 150 ${92 + k * 6} T 300 ${92 + k * 6} T 450 ${92 + k * 6} T 600 ${92 + k * 6}" fill="none" stroke="#fff" stroke-opacity="${.8 - k * .25}" stroke-width="1.5"><animateTransform attributeName="transform" type="translate" values="0 0;-40 0;0 0" dur="${5 + k}s" repeatCount="indefinite"/></path>`).join('')}
  <path d="M0 170 C120 165 220 175 300 168 S480 172 600 166 L600 300 L0 300 Z" fill="#efe4cc"/><path d="M0 170 C120 165 220 175 300 168 S480 172 600 166 L600 300 L0 300 Z" fill="url(#ds)" stroke="#b89b64" stroke-width="1.5"/>
  <g clip-path="url(#dcut)"><path d="M0 172 L0 222 L600 222 L600 168 Z" fill="url(#dw)"/><line x1="0" x2="600" y1="222" y2="222" stroke="#0a64a4" stroke-dasharray="6 5" stroke-width="1.5"/></g>
  <g><animateTransform attributeName="transform" type="translate" values="0 0;520 0;520 0" keyTimes="0;.85;1" dur="12s" repeatCount="indefinite"/>
    <path d="M10 92 L20 76 L110 76 L100 92 Z" fill="#0a2547"/><rect x="36" y="58" width="40" height="18" rx="3" fill="#fff" stroke="#0a2547" stroke-width="2"/><rect x="42" y="63" width="8" height="6" fill="#19a2df"/><rect x="56" y="63" width="8" height="6" fill="#19a2df"/>
    <rect x="80" y="44" width="5" height="32" fill="#e0284a"/><path d="M28 90 L54 214" stroke="#0a2547" stroke-width="5" stroke-linecap="round"/><circle cx="54" cy="216" r="9" fill="#c08300" stroke="#0a2547" stroke-width="2"><animateTransform attributeName="transform" type="rotate" values="0 54 216;360 54 216" dur="1s" repeatCount="indefinite"/></circle>
    <path d="M110 80 C150 70 170 74 200 82" fill="none" stroke="#7689a3" stroke-width="4" stroke-dasharray="2 5"><animate attributeName="stroke-dashoffset" values="0;-14" dur=".6s" repeatCount="indefinite"/></path>
    ${[0, 1, 2, 3, 4].map(k => `<circle r="${2 + k % 2}" fill="#b89b64"><animateMotion dur="1.6s" begin="${k * .32}s" repeatCount="indefinite" path="M54 214 L28 92"/></circle>`).join('')}</g>
  <g transform="translate(14 254)"><rect width="300" height="34" rx="10" fill="#fff" fill-opacity=".85"/><text x="12" y="21" style="font:500 11px 'IBM Plex Mono',monospace;fill:#0a2547">земснаряд · 75 км × 120 м × −4,8 м · 17,4 млн м³</text></g>
  <text x="586" y="238" text-anchor="end" style="font:500 10px 'IBM Plex Mono',monospace;fill:#0a64a4">проектное дно канала</text>
  </svg></div><p style="margin:8px 0 0;font-size:11.5px;color:var(--muted)">Анимированная схема, не технология работ. </p></div>`;
}

/* ---- Ключевые понятия: два трека — инвестрешение и сделка ---- */
const TERMS = {
  eng: [
    { k: 'FEED', f: 'Front-End Engineering Design', t: 'Базовое проектирование: конфигурация объектов, технические решения и смета.', st: 'done', sv: '≈99,9%; ДС и АВР на согласовании', n: 63 },
    { k: 'ПДПР', f: 'проектный документ на разработку', t: 'Документ недропользования: профиль добычи, скважины, система разработки.', st: 'done', sv: '28.11.2025', n: 67 },
    { k: 'КТЭО', f: 'технико-экономическое обоснование', t: 'Экономика проекта для корпоративных органов КМГ.', st: 'done', sv: '23.12.2025; при CAPEX ~$9 млрд нужна оптимизация', n: 68 },
    { k: 'JTS', f: 'Joint Technical Study', t: 'Совместное с CNOOC исследование: подтвердить FEED и найти оптимизацию CAPEX.', st: 'now', sv: 'бюджет до $20 млн', n: 123 },
    { k: 'Class 3', f: 'смета класса 3 (AACE)', t: 'Смета точности, достаточной для инвестрешения; пересчёт после JTS.', st: 'plan', sv: 'ожидается после JTS', n: 69 },
    { k: 'FID', f: 'Final Investment Decision', t: 'Окончательное инвестрешение: одобрение конкретной бизнес-модели, бюджета и обязательств.', st: 'plan', sv: 'цель III кв. 2027', n: 128 },
    { k: 'EPC', f: 'Engineering · Procurement · Construction', t: 'Контракты «проектирование — поставка — строительство», 7 пакетов.', st: 'plan', sv: 'после FID', n: 74 },
    { k: 'CFO', f: 'Commercial First Oil', t: 'Первая коммерческая нефть.', st: 'plan', sv: 'ориентир IV кв. 2031', n: 140 },
  ],
  deal: [
    { k: 'OFAC', f: 'Office of Foreign Assets Control (США)', t: 'Лицензия OFAC на сделку выхода ЛУКОЙЛа: без неё ККО заблокирован правилом 50%.', st: 'now', sv: 'на рассмотрении, нояб. 2026', n: 96 },
    { k: 'SPA', f: 'Sale and Purchase Agreement', t: 'Договор купли-продажи 50% доли ЛУКОЙЛа в ККО и прав требования по займам.', st: 'now', sv: '~$260 млн; разногласия в работе', n: 107 },
    { k: 'Closing', f: 'закрытие сделки', t: 'Оплата, перерегистрация доли, переход прав и снятие блокировки.', st: 'plan', sv: 'после лицензии OFAC', n: 110 },
    { k: 'HoA', f: 'Heads of Agreement', t: 'Рамочное соглашение с CNOOC об основных условиях входа.', st: 'done', sv: 'подписан к 08.10.2026', n: 117 },
    { k: 'JVA · СП', f: 'Joint Venture Agreement', t: 'Соглашение о новом совместном предприятии КМГ — CNOOC 50/50.', st: 'now', sv: 'модель на согласовании', n: 118 },
  ],
};
W.terms = s => {
  const node = (x, tr, i) => `<button type="button" class="tm-n ${x.st}" data-tr="${tr}" data-i="${i}" style="--i:${i}"><span class="tm-d"></span><b>${esc(x.k)}</b><small>${esc(x.sv)}</small></button>`;
  return `<div class="terms"><div class="tm-tr"><span class="tm-lb">Путь к инвестрешению</span><div class="tm-row">${TERMS.eng.map((x, i) => node(x, 'eng', i)).join('<i class="tm-a"></i>')}</div></div>
    <div class="tm-tr"><span class="tm-lb">Сделка и новый партнёр</span><div class="tm-row">${TERMS.deal.map((x, i) => node(x, 'deal', i)).join('<i class="tm-a"></i>')}</div></div>
    <div class="tm-card glass" id="tmC"></div>
    <div class="g-leg"><span><i class="done"></i>сделано</span><span><i class="risk" style="background:var(--brand-2)"></i>в работе</span><span><i class="plan"></i>впереди</span></div></div>`;
};
MOUNT.terms = el => {
  const c = $('#tmC', el);
  const show = (tr, i) => { const x = TERMS[tr][i]; $$('.tm-n', el).forEach(b => b.classList.toggle('on', b.dataset.tr === tr && +b.dataset.i === i));
    c.innerHTML = `<div class="tm-ch"><b>${esc(x.k)}</b><span>${esc(x.f)}</span><em class="${x.st}">${{ done: 'сделано', now: 'в работе', plan: 'впереди' }[x.st]} · ${esc(x.sv)}</em></div><p>${esc(x.t)}</p><button type="button" class="b-more" data-more="${x.n}">Подробнее · СЛ ${pad3(x.n)}</button>`; };
  $$('.tm-n', el).forEach(b => b.addEventListener('click', () => show(b.dataset.tr, +b.dataset.i)));
  show('eng', 5);
};

/* ---- Землеотвод и береговые изыскания: один виджет ---- */
const LAND = [['Изыскания площадки и трасс', 'done', 54], ['Выбор и кадастр участков', 'done', 56], ['Согласования с акиматом и земельными органами', 'risk', 55], ['Правоустанавливающий акт', 'plan', 56], ['Разрешение на строительство', 'plan', 56]];
const LANDO = ['площадка CPF', 'подъездные дороги', 'энергообеспечение', 'кабели и связь', 'нефтепровод / газопровод', 'временные стройплощадки'];
W.land = s => `<div class="land"><div class="ld-steps">${LAND.map(([t, st, n], i) => `<button type="button" class="ld-s ${st}" data-more="${n}" style="--i:${i}"><span class="ld-k">${i + 1}</span><b>${esc(t)}</b><small>${{ done: 'выполнено', risk: 'отставание', plan: 'впереди' }[st]}</small></button>`).join('')}</div>
  <div class="ld-grid"><div class="ld-box"><span class="lbl">Что оформить до EPC</span><div class="ld-ob">${LANDO.map(o => `<span>${esc(o)}</span>`).join('')}</div></div>
    <div class="ld-box warn"><span class="lbl">Статус · ноябрь 2026</span><p>Устное поручение ускорить землеотвод не исполнено в ожидаемые сроки — КМГ направил письменное требование. Без земли нельзя выпускать EPC и выходить на FID.</p></div></div></div>`;

/* ---- Обустройство в разрезе: натуральная схема ---- */
const XS = [
  { x: 200, y: 452, t: 'Пласт и скважины', d: 'Наклонно-направленные скважины с платформ вскрывают продуктивные горизонты; программа бурения — один из крупнейших пакетов CAPEX.', n: 30 },
  { x: 258, y: 120, t: 'Ледостойкие платформы', d: 'Две платформы на ледостойком основании; минимальный постоянный персонал — концепция FEED-2025.', n: 29 },
  { x: 560, y: 226, t: 'Морские трубопроводы', d: 'Продукция идёт по подводным трубопроводам ~64 км до берега; параллельно — кабели, связь и система безопасности.', n: 32 },
  { x: 1000, y: 62, t: 'Береговой комплекс CPF', d: 'Подготовка нефти, газа и воды, резервуары, энергоснабжение, факел; модульная сборка или stick-build — ключевая дискуссия 2026.', n: 34 },
  { x: 1170, y: 140, t: 'Экспорт нефти', d: 'Товарная нефть уходит в систему магистральных трубопроводов.', n: 36 },
  { x: 1100, y: 214, t: 'Газ', d: 'Возможная поставка до 330 млн м³/год Каражанбасмунаю — проработка, а не контракт.', n: 37 },
];
W.xsec = s => `<div class="xsec" id="xsec"><svg viewBox="0 0 1200 520" aria-label="Схема обустройства в разрезе">
  <defs>
    <linearGradient id="xsSky" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#e9f3fb"/><stop offset="1" stop-color="#fbfdff"/></linearGradient>
    <linearGradient id="xsSea" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#6fb9d6"/><stop offset="1" stop-color="#2d7fae"/></linearGradient>
    <linearGradient id="xsL1" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#cdb68a"/><stop offset="1" stop-color="#b39669"/></linearGradient>
    <linearGradient id="xsRes" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#5a3d1c"/><stop offset=".5" stop-color="#7a5326"/><stop offset="1" stop-color="#5a3d1c"/></linearGradient>
    <pattern id="xsDots" width="10" height="10" patternUnits="userSpaceOnUse"><circle cx="2" cy="3" r="1" fill="#000" opacity=".12"/><circle cx="7" cy="8" r=".8" fill="#fff" opacity=".12"/></pattern>
    <pattern id="xsOil" width="9" height="9" patternUnits="userSpaceOnUse"><circle cx="3" cy="3" r="1.4" fill="#f2b705" opacity=".55"/></pattern>
    <linearGradient id="xsMetal" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#9aa6b2"/><stop offset=".5" stop-color="#e4e9ee"/><stop offset="1" stop-color="#8a96a3"/></linearGradient>
    <linearGradient id="xsTank" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#cfd7df"/><stop offset=".45" stop-color="#ffffff"/><stop offset="1" stop-color="#b9c4cf"/></linearGradient>
    <radialGradient id="xsFire"><stop offset="0" stop-color="#fff3b0"/><stop offset=".5" stop-color="#ff9a3d"/><stop offset="1" stop-color="#ff5a1f" stop-opacity="0"/></radialGradient>
  </defs>
  <rect width="1200" height="520" fill="url(#xsSky)"/>
  <path d="M0 196 H800 C840 196 870 150 905 141 C940 136 980 140 1200 138 V520 H0 Z" fill="url(#xsL1)"/><path d="M800 196 C840 196 870 150 905 141 C940 136 980 140 1200 138" fill="none" stroke="#a88a5c" stroke-width="2"/>
  <path d="M0 300 C200 292 420 306 640 298 S980 300 1200 292 V520 H0 Z" fill="#a98a5e"/><path d="M0 300 C200 292 420 306 640 298 S980 300 1200 292" stroke="#8d7049" fill="none"/>
  <path d="M0 360 C240 352 470 368 700 356 S1000 362 1200 352 V520 H0 Z" fill="#94754d"/>
  <path d="M0 430 C150 410 300 404 470 418 C640 432 780 438 1200 430 V476 C800 484 600 482 450 470 C300 458 150 466 0 480 Z" fill="url(#xsRes)"/>
  <path d="M0 430 C150 410 300 404 470 418 C640 432 780 438 1200 430 V476 C800 484 600 482 450 470 C300 458 150 466 0 480 Z" fill="url(#xsOil)"/>
  <rect width="1200" height="520" fill="url(#xsDots)" opacity=".7"/>
  <text x="560" y="458" class="xs-t lt">продуктивный пласт · нефть и газ</text><text x="980" y="336" class="xs-t lt" text-anchor="middle">осадочные породы</text>
  <path d="M0 150 H882 C860 160 830 190 800 196 H0 Z" fill="url(#xsSea)" opacity=".92"/>
  <clipPath id="xsSeaC"><rect x="0" y="140" width="870" height="20"/></clipPath><path class="xs-wave" clip-path="url(#xsSeaC)" d="M0 150 q20 -5 40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0" fill="none" stroke="#fff" stroke-opacity=".8" stroke-width="2"/>
  ${[[60, 8], [130, 5], [420, 7], [610, 6], [720, 4]].map(([x, w]) => `<path d="M${x} 151 l${w * 3} -4 l${w * 4} 1 l${w * 2} 4 z" fill="#fff" opacity=".95"/>`).join('')}
  <text x="40" y="186" class="xs-t lt">Северный Каспий · 6–8 м · лёд зимой</text>
  <g class="xs-wells" fill="none" stroke="#0a2547" stroke-width="2" stroke-dasharray="5 4">
    <path d="M250 196 C250 300 220 380 150 438"/><path d="M256 196 C258 320 262 380 270 440"/><path d="M262 196 C270 300 330 380 400 432"/><path d="M106 196 C100 300 90 380 60 446" opacity=".5"/></g>
  ${[[150, 438], [270, 440], [400, 432], [60, 446]].map(([x, y]) => `<circle cx="${x}" cy="${y}" r="5" fill="#f2b705" stroke="#5a3d1c"/>`).join('')}
  <g opacity=".55" transform="translate(70 0) scale(.62) translate(0 120)"><path d="M40 196 L54 120 H112 L126 196 Z" fill="#b7c0c8"/><rect x="34" y="96" width="98" height="26" fill="#8995a3"/><rect x="44" y="70" width="40" height="26" fill="#f4f6f8"/><rect x="88" y="78" width="36" height="18" fill="#0a64a4"/></g>
  <text x="104" y="104" text-anchor="middle" class="xs-t">Хазар</text>
  <g><path d="M210 196 L226 112 H290 L306 196 Z" fill="#b7c0c8"/><path d="M226 112 L218 150 H298 L290 112 Z" fill="#f2b705"/><rect x="198" y="88" width="120" height="26" rx="2" fill="#7f8b98"/>
    <rect x="206" y="52" width="46" height="36" fill="#f4f6f8" stroke="#cfd7df"/><rect x="256" y="60" width="40" height="28" fill="#0a64a4"/><rect x="298" y="68" width="18" height="20" fill="#dbe3ea"/>
    <rect x="268" y="18" width="5" height="42" fill="#d6362f"/><path d="M270 20 L238 52" stroke="#f2b705" stroke-width="4"/><ellipse cx="216" cy="50" rx="18" ry="3.5" fill="#2f9e6e"/></g>
  <text x="258" y="14" text-anchor="middle" class="xs-t">Каламкас-море</text>
  <path id="xsPipe" d="M280 196 C320 198 360 200 420 201 L790 201 C835 200 865 160 900 147 C930 140 960 142 990 142" fill="none" stroke="#0a2547" stroke-width="5" stroke-linecap="round"/>
  <path d="M280 196 C320 198 360 200 420 201 L790 201 C835 200 865 160 900 147 C930 140 960 142 990 142" fill="none" stroke="#5aa9ff" stroke-width="1.6" stroke-dasharray="2 10" class="xs-flow"/>
  <g transform="translate(880 -58) scale(.93)">
    <rect x="40" y="196" width="280" height="6" fill="#c9cfd6"/>
    ${[0, 1, 2].map(i => `<g transform="translate(${54 + i * 44} 150)"><rect width="36" height="46" rx="2" fill="url(#xsTank)" stroke="#b9c4cf"/><ellipse cx="18" cy="0" rx="18" ry="4" fill="#eef2f6" stroke="#b9c4cf"/></g>`).join('')}
    <rect x="190" y="132" width="54" height="64" fill="url(#xsMetal)" stroke="#8a96a3"/><rect x="198" y="112" width="10" height="20" fill="#8a96a3"/><rect x="222" y="104" width="10" height="28" fill="#8a96a3"/>
    <rect x="248" y="156" width="40" height="40" fill="#0a64a4"/><rect x="252" y="160" width="32" height="6" fill="#19a2df"/><rect x="292" y="170" width="24" height="26" fill="#dbe3ea"/>
    <path d="M60 140 H300" stroke="#7f8c99" stroke-width="3"/><rect x="306" y="60" width="4" height="136" fill="#9aa6b2"/>
    <circle cx="308" cy="56" r="11" fill="url(#xsFire)" class="xs-fire"/>
  </g>
  <text x="1040" y="30" text-anchor="middle" class="xs-t">CPF · береговой комплекс</text>
  <path d="M1150 142 V172 H1186" fill="none" stroke="#0a2547" stroke-width="4"/><path d="M1182 166 l12 6 l-12 6" fill="#0a2547"/><text x="1194" y="190" text-anchor="end" class="xs-t sm">нефть → экспорт</text>
  <path d="M1120 142 V214 H1186" fill="none" stroke="#0f957a" stroke-width="4" stroke-dasharray="8 4"/><path d="M1182 208 l12 6 l-12 6" fill="#0f957a"/><text x="1194" y="234" text-anchor="end" class="xs-t sm">газ → потребитель</text>
  ${XS.map((p, i) => `<g class="xs-pin" data-i="${i}" transform="translate(${p.x} ${p.y})"><circle r="13"/><text y="4.5" text-anchor="middle">${i + 1}</text></g>`).join('')}
  <circle r="4" fill="#ffc93c"><animateMotion dur="7s" repeatCount="indefinite"><mpath href="#xsPipe"/></animateMotion></circle>
  <circle r="4" fill="#ffc93c"><animateMotion dur="7s" begin="2.3s" repeatCount="indefinite"><mpath href="#xsPipe"/></animateMotion></circle>
  <circle r="4" fill="#ffc93c"><animateMotion dur="7s" begin="4.6s" repeatCount="indefinite"><mpath href="#xsPipe"/></animateMotion></circle>
  <text x="1190" y="510" text-anchor="end" class="xs-t sm">схема в разрезе · не в масштабе</text>
  </svg><div class="xs-card glass prism" id="xsC"></div></div>`;
MOUNT.xsec = el => {
  const c = $('#xsC', el);
  const show = i => { const p = XS[i]; $$('.xs-pin', el).forEach(g => g.classList.toggle('on', +g.dataset.i === i));
    c.innerHTML = `<span class="lbl">${i + 1} из ${XS.length}</span><h4>${esc(p.t)}</h4><p>${esc(p.d)}</p><div class="xs-cb"><button type="button" class="b-more" data-more="${p.n}">Подробнее · СЛ ${pad3(p.n)}</button>${i === 3 ? `<button type="button" class="b-more" data-open3d>3D-модель CPF</button>` : ''}</div>`; };
  $$('.xs-pin', el).forEach(g => g.addEventListener('click', () => show(+g.dataset.i)));
  show(1);
};

/* ---- Верфи и компании ---- */
const YARDS = [{ k: 'ERSAI', d: 'верфь, Мангистауская обл.' }, { k: 'COMC', d: 'верфь / морское строительство' }, { k: 'KCOI', d: 'верфь / морское строительство' }];
const YCRIT = ['Грузоподъёмность и lifting plan', 'Производственные мощности и загрузка', 'Причал, док и осадка', 'Складирование и логистика', 'Кадры и offshore QC'];
W.yards = s => { const c76 = (S(76) || {}).cols || [];
  return `<div class="yards"><div class="yd-cards">${YARDS.map((y, i) => `<div class="yd glass" style="--i:${i}"><div class="yd-h"><span class="yd-lg">${y.k.slice(0, 2)}</span><div><b>${y.k}</b><small>${esc(y.d)}</small></div></div>
      <div class="yd-st"><span class="chip">меморандум · переговоры 2025</span></div>
      <ul>${YCRIT.map(c => `<li><span>${esc(c)}</span><i>проверить</i></li>`).join('')}</ul></div>`).join('')}</div>
    <div class="yd-rule"><b>Меморандум ≠ EPC-контракт</b><span>Предложения сравниваются по полному TIC: CAPEX платформ, сроки, транспортировка, местное содержание — не только по цене изготовления.</span></div>
    ${c76.length ? `<div class="cmp yd-cmp">${c76.map((c, i) => `<div class="col ${i ? 'cr' : 'gd'}"><h4>${esc(c.h)}</h4><ul>${c.items.map(x => `<li>${esc(x)}</li>`).join('')}</ul></div>`).join('')}</div>` : ''}</div>`; };

/* ---- Финансовая модель, УМК и банки ---- */
W.fin = s => `<div class="fin"><div class="fm-flow">
    <div class="fm-col"><span class="lbl">Входные данные</span>${['Профиль добычи нефти и газа', 'Price deck и курс', 'CAPEX / OPEX по годам', 'Налоги и условия УМК', 'Финансирование'].map((x, i) => `<span class="fm-in" style="--i:${i}">${esc(x)}</span>`).join('')}</div>
    <div class="fm-core"><div class="fm-model"><b>Финансовая модель</b><small>сценарии stress · base · upside</small></div></div>
    <div class="fm-col"><span class="lbl">Результат</span>${[['NPV', 'чистая приведённая стоимость'], ['IRR', 'внутренняя норма доходности'], ['Payback', 'срок окупаемости']].map(([a, b], i) => `<span class="fm-out" style="--i:${i}"><b>${a}</b>${b}</span>`).join('')}<span class="fm-fid">→ FID: одобрение конкретной бизнес-модели и обязательств</span></div></div>
  <div class="fm-two">
    <button type="button" class="fm-box" data-more="90"><span class="lbl">Улучшенный модельный контракт (УМК)</span>
      <div class="fm-chain">${['Норма контракта', 'Льгота / обязательство', 'Применимость', 'Подтверждение'].map(x => `<span>${x}</span>`).join('<i>→</i>')}</div>
      <p>Контракт 27.02.2023 — один из первых по механизму УМК. Льготы не считаются действующими без текста контракта и актуального Налогового кодекса.</p></button>
    <button type="button" class="fm-box" data-more="92"><span class="lbl">Банки и платежи ККО</span>
      <div class="fm-banks"><span class="bad">Halyk Bank<small>обслуживание прекращено</small></span><span class="bad">Freedom Bank<small>обслуживание прекращено</small></span><span class="mid">Заман-Банк<small>открытие счёта обсуждается</small></span></div>
      <div class="fm-req">${['KYC / AML', 'санкционное заключение', 'полномочия подписантов'].map(x => `<span>${x}</span>`).join('')}</div></button>
  </div></div>`;

/* ---- Кто решает: лестница органов ---- */
W.ladder = s => `<div class="ladder">${s.rows.map((r, i) => `<div class="ld-r" style="--i:${i};--w:${(52 + i * 48 / Math.max(1, s.rows.length - 1)).toFixed(1)}%"><div class="ld-bar"><b>${esc(r[0])}</b><span>${esc(r[1])}</span></div><em>${esc(r[2])}</em></div>`).join('')}
  <div class="ld-ax"><span>операционные решения</span><span>стратегические и внешние решения →</span></div></div>`;

/* ---- Статус ключевых вопросов (табло для руководства) ---- */
const STAT = [
  { k: 'OFAC', t: 'Лицензия на выход ЛУКОЙЛа', s: 'wait', v: 'на рассмотрении', d: 'Ожидаются дополнительные вопросы; решение не поступило.', n: 96 },
  { k: 'FEED', t: 'Базовое проектирование', s: 'mid', v: 'технически завершён', d: 'ДС и АВР на согласовании; полное закрытие не подтверждено.', n: 63 },
  { k: 'CNOOC', t: 'Новый партнёр', s: 'mid', v: 'HoA подписан', d: 'Предпочтительный партнёр; сделка и одобрения ещё не завершены.', n: 114 },
  { k: 'CAPEX', t: 'Стоимость проекта', s: 'wait', v: '~$9 млрд · текущая оценка', d: 'FEED-2025 — ~$8,5 млрд; Class 3 после JTS ожидается.', n: 83 },
  { k: 'СП', t: 'Новое совместное предприятие', s: 'wait', v: 'модель прорабатывается', d: 'Нужны правовая и экономическая оценка и согласования.', n: 118 },
];
const ST_L = { ok: 'решено', mid: 'частично', wait: 'в ожидании' };
W.status = s => `<div class="stb">${STAT.map((x, i) => `<button type="button" class="stb-r ${x.s}" data-more="${x.n}" style="--i:${i}">
  <span class="stb-k">${esc(x.k)}</span><span class="stb-t"><b>${esc(x.t)}</b><small>${esc(x.d)}</small></span>
  <span class="stb-v"><em>${esc(x.v)}</em><i>${ST_L[x.s]}</i></span></button>`).join('')}
  <p class="stb-n">Формулировки для докладов: что подтверждено, что в процессе и чего ждём — без забегания вперёд.</p></div>`;

/* ---- Гант ранних работ: кто, что, когда, как ---- */
const GY0 = 2023, GY1 = 2032, NOWY = 2026 + 320 / 365;
const GANTT = [
  { k: 'Морские изыскания', who: 'ККО · подрядчики изысканий', how: 'батиметрия, геофизика, геотехника, гидрометео → Basis of Design и FEED', n: 53,
    seg: [[2023.15, 2024.9, 'done', 'выполнены для FEED'], [2026.95, 2027.7, 'plan', 'проверить актуальность после паузы 2025–2026']] },
  { k: 'Береговые изыскания и земля под CPF', who: 'ККО · акимат и земельные органы', how: 'кадастр → согласования → правоустанавливающий акт → разрешение на строительство', n: 55,
    seg: [[2023.5, 2025.5, 'done', 'изыскания площадки CPF и трасс'], [2025.5, 2026.85, 'risk', 'устное поручение ускорить не исполнено в срок'], [2026.88, 2027.72, 'plan', 'оформить до FID и выхода EPC']], ms: [[2026.86, 'КМГ: письменное требование ускорить, нояб. 2026']] },
  { k: 'UXO · зона №200', who: 'МО РК · Минэнерго · оператор', how: 'меморандум → оборудование → обследование → обезвреживание силами МО → акт очистки', n: 48,
    seg: [[2025.05, 2025.8, 'done', 'перечень оборудования: 71 → 63 позиции, $29,2 млн'], [2025.8, 2026.95, 'risk', 'налоговая развилка ~$10 млн и санкции'], [2027.0, 2028.5, 'plan', 'очистка коридора 31 × 1 км до морских работ']], ms: [[2025.41, 'Меморандум МО — Минэнерго — оператор, 30.05.2025']] },
  { k: 'Исторические скважины (9)', who: 'ККО', how: 'реестр скважин, мониторинг состояния, обязательства недропользователя', n: 52,
    seg: [[2024.0, 2024.95, 'done', '6 скважин приняты на баланс, мониторинг выполнен'], [2025.0, 2025.98, 'risk', 'мониторинг 2025 не выполнен — санкции'], [2026.95, 2027.8, 'plan', 'возобновить мониторинг, закрыть статус 3 скважин']] },
  { k: 'ОВОС и разрешения', who: 'ККО · FEED-консорциум · госэкспертиза', how: 'ОВОС в составе ПСД → общественные процедуры → экспертиза → разрешения', n: 57,
    seg: [[2024.78, 2025.95, 'done', 'ОВОС в контракте FEED'], [2026.95, 2028.0, 'plan', 'актуализация под оптимизацию JTS']] },
  { k: 'Дноуглубление канала', who: 'ККО · инженерный блок · подрядчик флота', how: 'батиметрия → проект и разрешения → флот → выемка 17,4 млн м³ → приёмка', n: 43,
    seg: [[2023.0, 2023.95, 'done', 'Pre-FEED: ~$200 млн в CAPEX'], [2025.0, 2025.95, 'done', 'FEED: $250–300 млн'], [2026.5, 2027.72, 'plan', 'пересмотр объёмов после JTS'], [2028.0, 2030.0, 'plan', 'работы до транспортировки платформ']] },
];
const GMS = [[2025.81, 'Санкции OFAC · 22.10.2025', 'risk', 2], [2027.72, 'FID · цель III кв. 2027', 'plan', 0]];
const gx = y => ((y - GY0) / (GY1 - GY0) * 100).toFixed(2) + '%';
W.gantt = s => `<div class="gnt" id="gnt"><div class="tip"></div>
  <div class="g-head"><span></span><div class="g-yrs">${Array.from({ length: GY1 - GY0 }, (_, i) => `<span style="left:${gx(GY0 + i)};width:${(100 / (GY1 - GY0)).toFixed(2)}%">${GY0 + i}</span>`).join('')}</div></div>
  <div class="g-body">${GANTT.map((r, i) => `<div class="g-row" style="--i:${i}" data-more="${r.n}"><div class="g-lab"><b>${esc(r.k)}</b><span>${esc(r.who)}</span></div>
    <div class="g-tr">${r.seg.map((g, j) => `<span class="g-bar ${g[2]}" data-r="${i}" data-s="${j}" style="left:${gx(g[0])};width:${((g[1] - g[0]) / (GY1 - GY0) * 100).toFixed(2)}%;--j:${j}"></span>`).join('')}${(r.ms || []).map(m => `<span class="g-ms" style="left:${gx(m[0])}" title="${esc(m[1])}"></span>`).join('')}</div></div>`).join('')}
    <div class="g-grid"><span></span><div class="g-vls">${GMS.map(m => `<span class="g-vl ${m[2]}" style="left:${gx(m[0])};--lv:${m[3]}"><em>${esc(m[1])}</em></span>`).join('')}<span class="g-vl now" style="left:${gx(NOWY)};--lv:1"><em>сейчас · 16.11.2026</em></span></div></div></div>
  <div class="g-leg"><span><i class="done"></i>выполнено</span><span><i class="risk"></i>задержка / риск</span><span><i class="plan"></i>окно-ориентир</span><span><i class="ms"></i>веха</span><span class="g-note">Где в материалах нет точных дат, окно выведено из логики «до FID / до морских работ» и подлежит сверке с master schedule.</span></div>
</div>`;
MOUNT.gantt = el => {
  const box = $('#gnt', el), tip = $('.tip', box);
  $$('.g-bar', box).forEach(b => {
    b.addEventListener('pointerenter', () => { const r = GANTT[+b.dataset.r], g = r.seg[+b.dataset.s];
      const yr = y => { const yy = Math.floor(y), q = Math.min(4, Math.floor((y - yy) * 4) + 1); return `${q} кв. ${yy}`; };
      tip.innerHTML = `<div class="t-h">${esc(r.k)}</div><div class="t-r"><span>Когда</span><b>${yr(g[0])} — ${yr(g[1] - .01)}</b></div><div class="t-r"><span>Что</span><b>${esc(g[3])}</b></div><div class="t-r"><span>Кто</span><b>${esc(r.who)}</b></div><div class="t-r"><span>Как</span><b>${esc(r.how)}</b></div>`;
      tip.classList.add('on'); const br = box.getBoundingClientRect(), rr = b.getBoundingClientRect(), tw = tip.getBoundingClientRect().width;
      tip.style.transform = `translate(${clamp(rr.left - br.left, 0, br.width - tw) / Z}px,${(rr.bottom - br.top + 8) / Z}px)`; });
    b.addEventListener('pointerleave', () => tip.classList.remove('on'));
  });
};

/* ---- UXO: эволюция перечня ---- */
const pairBar = (l, a, b, u, d = 0) => { const mx = Math.max(a, b); return `<div style="display:grid;gap:6px;padding:12px 14px;border-radius:14px;background:rgba(255,255,255,.6);border:1px solid var(--glass-b)">
  <div class="ctl-h"><span>${l}</span><span class="chip good">−${fmt(a - b, d)} ${u} · −${fmt((a - b) / a * 100, 0)}%</span></div>
  ${[[a, 'первый перечень', 'var(--faint)'], [b, 'после оптимизации МО РК', 'linear-gradient(90deg,var(--brand-2),var(--brand))']].map(([v, t, c], i) => `<div style="display:grid;grid-template-columns:1fr 70px;gap:10px;align-items:center;font-size:12px;color:var(--ink-2)"><span><span style="display:block;height:12px;border-radius:6px;width:${v / mx * 100}%;background:${c};transform-origin:left;animation:grow 1s var(--ease) ${i * 150}ms backwards"></span>${t}</span><b class="mono" style="text-align:right;color:var(--navy)">${fmt(v, d)}</b></div>`).join('')}</div>`; };
W.uxo = s => `<div class="grid" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:16px;align-items:start">${body(s)}<div style="display:grid;gap:10px">${pairBar('Позиций оборудования', 71, 63, 'поз.')}${pairBar('Ориентировочная стоимость, $ млн', 35.7, 29.2, '$ млн', 1)}
  <div class="verdict mid"><span class="ic">₸</span><div><b>≈ $10 млн налогов</b>при безвозмездной передаче — механизм снижения нагрузки прорабатывался</div></div></div></div>${notesHTML(s.notes, true)}`;

/* ---- 9 исторических скважин ---- */
W.wells9 = s => `<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,280px),1fr));gap:18px;align-items:start">
  <div><div class="lbl">9 ранее ликвидированных скважин</div><div class="dots">${Array.from({ length: 9 }, (_, i) => `<i class="${i < 6 ? 'a' : 'q'}" title="${i < 6 ? 'принята на баланс (2024)' : 'история / правовой статус уточняется'}">${i < 6 ? 'Б' : '?'}</i>`).join('')}</div>
    <div class="legend" style="margin-bottom:12px"><span style="--c:var(--brand)"><i></i>6 приняты на баланс в 2024</span><span style="--c:var(--warn)"><i class="hatch"></i>3 — уточнение статуса</span></div>
    <div class="yr"><span class="chip good">мониторинг 2024 ✓</span><span class="chip bad">мониторинг 2025 ✕ (санкции)</span></div></div>
  ${ptsMini(s.items)}</div>${notesHTML(s.notes)}`;

/* ---- кольца ---- */
function ringSVG(v, color, id) {
  const r = 52, C = 2 * Math.PI * r;
  return `<svg viewBox="0 0 130 130"><defs><linearGradient id="rg${id}" x1="0" x2="1"><stop offset="0" stop-color="#19a2df"/><stop offset="1" stop-color="${color}"/></linearGradient></defs>
    <circle cx="65" cy="65" r="${r}" fill="none" stroke="rgba(8,36,74,.07)" stroke-width="11"/>
    <circle class="arc" cx="65" cy="65" r="${r}" fill="none" stroke="url(#rg${id})" stroke-width="11" stroke-linecap="round" stroke-dasharray="${C}" stroke-dashoffset="${C}" data-off="${C * (1 - v / 100)}" transform="rotate(-90 65 65)"/>
    ${Array.from({ length: 40 }, (_, i) => { const a = i / 40 * Math.PI * 2 - Math.PI / 2; return `<line x1="${65 + 62 * Math.cos(a)}" y1="${65 + 62 * Math.sin(a)}" x2="${65 + 64.5 * Math.cos(a)}" y2="${65 + 64.5 * Math.sin(a)}" stroke="${i / 40 * 100 <= v ? color : 'rgba(8,36,74,.15)'}" stroke-width="1.5"/>`; }).join('')}</svg>`;
}
const armRings = el => el.addEventListener('seen', () => $$('.arc', el).forEach(a => a.style.strokeDashoffset = a.dataset.off), { once: true });
W.feed = s => `<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:16px;align-items:center">
  <div class="rings">${s.items.slice(0, 2).map(([v, l], i) => `<div class="ring">${ringSVG(parseFloat(v.replace(',', '.')), i ? '#0a2547' : '#0a64a4', 'f' + i)}<b>${numHTML(v)}</b><span>${esc(l)}</span></div>`).join('')}</div>
  <div style="display:grid;gap:10px">${s.items.slice(2).map(([v, l]) => `<div class="out"><small>${esc(l)}</small><b>${esc(v)}</b></div>`).join('')}
    <div class="verdict no"><span class="ic">≠</span><div><b>FEED 99,9% ≠ FID</b>инженерия почти готова; инвестрешение, структура, финансирование и санкционная чистота — нет</div></div></div></div>${notesHTML(s.notes)}`;
MOUNT.feed = el => armRings(el);
W.lc = s => `<div class="rings">${ringSVG(21.07, '#0a64a4', 'l1').replace(/^/, '<div class="ring">')}<b>21,07%</b><span>местное содержание в товарах</span></div>
  <div class="ring">${ringSVG(29.55, '#e0284a', 'l2')}<b>29,55%</b><span>в работах и услугах</span></div>
  <div class="ring" style="align-content:center"><b data-cu="30">30</b><span>компаний Мангистау, 2023–2025</span><b style="margin-top:6px"><span data-cu="16.7" data-d="1">16,7</span> млрд ₸</b><span>общая сумма</span></div>
  <div class="ring" style="align-content:center"><b data-cu="1820">1 820</b><span>человек через EPC по ресурсному плану FEED</span><div class="yr" style="justify-content:center;margin-top:6px"><span class="chip info">50%</span>→<span class="chip info">70%</span>→<span class="chip info">100%</span></div><span>национализация персонала (годы уточнить)</span></div></div>
  <div style="margin-top:14px">${ptsMini(s.items.slice(4), 4)}</div>${notesHTML(s.notes)}`;
MOUNT.lc = el => armRings(el);

/* ---- CAPEX ---- */
W.capex = s => `<div class="chart" id="cxC"><div class="tip"></div></div>${body(s)}${notesHTML(s.notes, true)}`;
MOUNT.capex = (el, s) => {
  const Wd = 760, H = 300, l = 44, r = 10, t = 22, b = 42, top = 10, bw = 100;
  const Y = v => t + (1 - v / top) * (H - t - b);
  const cols = [{ x: 140, v: 6.6, lo: 6.4, txt: '$6,4–6,6', l: '2023 · Pre-FEED', c: '#9aa9bd', it: 0 }, { x: 315, v: 8.5, txt: '~$8,5', l: 'дек. 2025 · FEED', c: '#19a2df', it: 1 },
    { x: 490, v: 9, txt: '~$9', l: '2026 · текущая оценка', c: '#0a2547', it: 2, now: 1 }, { x: 665, v: 9, txt: '?', l: 'после JTS · Class 3', c: '#e0284a', it: 4, ghost: 1 }];
  let g = ''; for (let v = 0; v <= top; v += 2) g += `<line class="gl" x1="${l}" x2="${Wd - r}" y1="${Y(v)}" y2="${Y(v)}"/><text class="ax" x="${l - 8}" y="${Y(v) + 3.5}" text-anchor="end">${v}</text>`;
  const bars = cols.map((c, i) => c.ghost
    ? `<g class="cxb" data-i="${i}"><rect x="${c.x - bw / 2}" y="${Y(c.v)}" width="${bw}" height="${Y(0) - Y(c.v)}" rx="12" fill="rgba(224,40,74,.05)" stroke="${c.c}" stroke-width="1.6" stroke-dasharray="6 5"/><text x="${c.x}" y="${Y(c.v / 2) + 10}" text-anchor="middle" style="font:800 34px Montserrat,Onest,sans-serif;fill:${c.c}">?</text><text x="${c.x}" y="${H - 16}" text-anchor="middle" class="ax">${c.l}</text></g>`
    : `<g class="cxb" data-i="${i}"><rect x="${c.x - bw / 2}" y="${Y(c.v)}" width="${bw}" height="${Y(0) - Y(c.v)}" rx="12" fill="${c.c}" style="transform-box:fill-box;transform-origin:bottom;animation:growY 1.1s var(--ease) ${i * .15}s both"/>
       ${c.now ? `<rect x="${c.x - bw / 2 - 5}" y="${Y(c.v) - 5}" width="${bw + 10}" height="${Y(0) - Y(c.v) + 5}" rx="15" fill="none" stroke="#19a2df" stroke-width="2" opacity=".6"><animate attributeName="opacity" values=".7;.15;.7" dur="2.4s" repeatCount="indefinite"/></rect>` : ''}
       <text x="${c.x}" y="${Y(c.v) - 12}" text-anchor="middle" style="font:800 18px Montserrat,Onest,sans-serif;fill:#0a2547">${c.txt} млрд</text><text x="${c.x}" y="${H - 16}" text-anchor="middle" class="ax"${c.now ? ' style="fill:#0a2547;font-weight:700"' : ''}>${c.l}</text></g>`).join('');
  $('#cxC', el).insertAdjacentHTML('beforeend', `<svg viewBox="0 0 ${Wd} ${H}"><style>@keyframes growY{from{transform:scaleY(0)}}</style>${g}${bars}
    <defs><marker id="ar" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L10 5L0 10z" fill="#e0284a"/></marker></defs>
    <path d="M140 ${Y(6.6) - 34} C220 ${Y(9.6) - 30} 420 ${Y(9.6) - 30} 476 ${Y(9) - 34}" fill="none" stroke="#e0284a" stroke-width="1.8" stroke-dasharray="4 4" marker-end="url(#ar)"/>
    <rect x="262" y="${Y(9.6) - 50}" width="106" height="22" rx="7" fill="#fff" stroke="rgba(224,40,74,.35)"/><text x="315" y="${Y(9.6) - 35}" text-anchor="middle" style="font:600 11.5px 'IBM Plex Mono',monospace;fill:#e0284a">+≈$2,5 млрд</text>
    <text x="${l}" y="12" class="ax">$ млрд</text></svg>`);
  const tip = $('.tip', el);
  $$('.cxb', el).forEach(g => { g.style.cursor = 'pointer'; g.addEventListener('pointerenter', () => { const it = s.items[cols[+g.dataset.i].it]; if (!it) return; tip.innerHTML = `<div class="t-h">${esc(it[0])}</div>${esc(it[1])}`; tip.classList.add('on'); const br = $('#cxC', el).getBoundingClientRect(), gr = g.getBoundingClientRect(); tip.style.transform = `translate(${clamp(gr.left - br.left, 0, br.width - 260 * Z) / Z}px,${(gr.top - br.top - 10) / Z}px)`; }); g.addEventListener('pointerleave', () => tip.classList.remove('on')); });
};

/* ---- донат задолженности ---- */
W.debt = s => `<div style="display:grid;grid-template-columns:auto 1fr;gap:22px;align-items:center" class="debt-g">
  <div style="position:relative;width:220px;margin:auto"><svg viewBox="0 0 220 220" id="dbS"></svg><div style="position:absolute;inset:0;display:grid;place-content:center;text-align:center"><b style="font:600 30px Unbounded,Onest,sans-serif;color:var(--navy)">~$<span data-cu="17.5" data-d="1">17,5</span></b><span class="lbl">млн · FEED-долг</span></div></div>
  <div style="display:grid;gap:8px">
    <div class="out" style="border-left:4px solid #0a64a4"><small>КМГ Инжиниринг</small><b>~$11,8 млн</b></div>
    <div class="out" style="border-left:4px solid #19a2df"><small>FES</small><b>~$5,7 млн</b></div>
    <div class="out" style="border-left:4px dashed #c08300"><small>прочие обязательства</small><b>~$6 млн</b></div>
    <div class="out" style="border-left:4px dashed #c08300"><small>потенциальный TSA FES · подлежит сверке</small><b>~$7,7 млн</b></div></div></div>
  <div style="margin-top:14px">${ptsMini(s.items.slice(1), 1)}</div>${notesHTML(s.notes, s.flag)}`;
MOUNT.debt = el => {
  const parts = [[11.8, '#0a64a4'], [5.7, '#19a2df']], tot = 17.5, r = 86, C = 2 * Math.PI * r; let off = 0;
  $('#dbS', el).innerHTML = `<circle cx="110" cy="110" r="${r}" fill="none" stroke="rgba(8,36,74,.06)" stroke-width="22"/>` + parts.map(([v, c], i) => { const len = v / tot * C; const h = `<circle cx="110" cy="110" r="${r}" fill="none" stroke="${c}" stroke-width="22" stroke-dasharray="0 ${C}" data-da="${len - 3} ${C}" stroke-dashoffset="${-off}" transform="rotate(-90 110 110)" style="transition:stroke-dasharray 1.3s var(--ease) ${i * .25}s"/>`; off += len; return h; }).join('');
  el.addEventListener('seen', () => $$('#dbS circle[data-da]', el).forEach(c => c.setAttribute('stroke-dasharray', c.dataset.da)), { once: true });
  if (innerWidth < 640) $('.debt-g', el).style.gridTemplateColumns = '1fr';
};

/* ---- правило OFAC 50% ---- */
const R50 = { lk: 50, oth: 0, cn: 0 };
const R50P = { 'Сейчас': { lk: 50, oth: 0, cn: 0 }, 'После выхода ЛУКОЙЛа': { lk: 0, oth: 0, cn: 0 }, 'Целевая КМГ/CNOOC': { lk: 0, oth: 0, cn: 50 }, 'Гипотеза 49%': { lk: 49, oth: 0, cn: 0 }, 'Совокупно 30+25': { lk: 30, oth: 25, cn: 0 } };
W.rule50 = s => `<div class="sim">
  <div class="ctls"><div class="eyebrow">Тренажёр правила 50%</div>
    <label class="ctl"><span class="ctl-h"><span>ЛУКОЙЛ (SDN)</span><output id="q1"></output></span><input type="range" id="r1" min="0" max="100" step="1"></label>
    <label class="ctl"><span class="ctl-h"><span>Иные блокированные лица</span><output id="q2"></output></span><input type="range" id="r2" min="0" max="50" step="1"></label>
    <label class="ctl"><span class="ctl-h"><span>CNOOC</span><output id="q3"></output></span><input type="range" id="r3" min="0" max="50" step="1"></label>
    <div class="presets" id="r50p">${Object.keys(R50P).map(k => `<button type="button" data-k="${k}">${k}</button>`).join('')}</div></div>
  <div><div class="lbl" style="margin-bottom:8px">Структура участия в ККО</div>
    <div id="r50bar" style="display:flex;height:54px;border-radius:14px;overflow:hidden;box-shadow:inset 0 0 0 1px var(--glass-b)"></div>
    <div style="position:relative;height:22px"><span style="position:absolute;left:50%;top:0;transform:translateX(-50%);font:500 10.5px 'IBM Plex Mono',monospace;color:var(--crim)">▲ порог 50%</span></div>
    <div class="verdict" id="r50v" style="margin-top:6px"></div>
    </div></div>
  ${notesHTML(['Тренажёр иллюстрирует арифметику агрегирования долей блокированных лиц. Это не юридическое заключение: контроль, вторичные санкции, timing и пост-сделочный статус оцениваются юристами (СЛ 097, п.4–5).'], true)}`;
MOUNT.rule50 = el => {
  const draw = () => {
    R50.lk = clamp(R50.lk, 0, 100 - R50.cn - R50.oth); const kmg = 100 - R50.lk - R50.oth - R50.cn, blocked = R50.lk + R50.oth;
    [['r1', 'q1', R50.lk], ['r2', 'q2', R50.oth], ['r3', 'q3', R50.cn]].forEach(([r, q, v]) => { const rr = $('#' + r, el); rr.value = v; $('#' + q, el).textContent = v + '%'; rr.style.setProperty('--p', ((v - rr.min) / (rr.max - rr.min) * 100) + '%'); });
    const seg = (v, c, t) => v > 0 ? `<div style="flex:${v};background:${c};display:grid;place-items:center;color:#fff;font:600 12px Unbounded,Onest,sans-serif;transition:flex .5s var(--ease);min-width:0;overflow:hidden;white-space:nowrap">${v >= 9 ? `${t} ${v}%` : ''}</div>` : '';
    $('#r50bar', el).innerHTML = seg(kmg, 'linear-gradient(135deg,#19a2df,#0a64a4)', 'КМГ') + seg(R50.cn, 'linear-gradient(135deg,#0f957a,#0b6f5c)', 'CNOOC') + seg(R50.oth, 'repeating-linear-gradient(45deg,#e0284a 0 6px,#b81f3b 6px 12px)', 'SDN') + seg(R50.lk, 'linear-gradient(135deg,#ff5a6e,#e0284a)', 'ЛУКОЙЛ');
    const v = $('#r50v', el);
    if (blocked >= 50) { v.className = 'verdict no'; v.innerHTML = `<span class="ic">⛔</span><div><b>Блокировано по правилу 50% · ${blocked}%</b>доли блокированных лиц агрегируются; ККО рассматривается как блокированное, даже без отдельного внесения в SDN</div>`; }
    else if (blocked > 0) { v.className = 'verdict mid'; v.innerHTML = `<span class="ic">!</span><div><b>Ниже порога · ${blocked}% у блокированных лиц</b>автоматической «безопасности» нет: контроль, вторичные риски и комплаенс контрагентов — отдельный анализ</div>`; }
    else { v.className = 'verdict ok'; v.innerHTML = `<span class="ic">✓</span><div><b>Блокированных долей нет</b>после полного выхода и соблюдения условий — то, что КМГ просил подтвердить у OFAC (СЛ 100, п.3)</div>`; }
  };
  [['r1', 'lk'], ['r2', 'oth'], ['r3', 'cn']].forEach(([id, k]) => $('#' + id, el).addEventListener('input', e => { R50[k] = +e.target.value; if (R50.lk + R50.oth + R50.cn > 100) R50.lk = 100 - R50.oth - R50.cn; $$('#r50p button', el).forEach(b => b.classList.remove('on')); draw(); }));
  $('#r50p', el).addEventListener('click', e => { const b = e.target.closest('button'); if (!b) return; Object.assign(R50, R50P[b.dataset.k]); $$('#r50p button', el).forEach(x => x.classList.toggle('on', x === b)); draw(); });
  $('#r50p button', el).classList.add('on'); draw();
};

/* ---- цена выхода ЛУКОЙЛа: версии ---- */
W.price = s => `<div class="chart" id="prC"><div class="tip"></div></div><div class="legend" style="margin:6px 0 14px"><span style="--c:#0a64a4"><i></i>цена доли</span><span style="--c:#19a2df"><i></i>требования по займам</span><span style="--c:#7689a3"><i></i>проценты</span><span style="--c:#e0284a"><i class="hatch"></i>общий ориентир без разбивки</span><span style="--c:#c08300"><i class="hatch"></i>диапазон сценариев KPMG — не цена</span></div>${body(s)}${notesHTML(s.notes, true)}`;
MOUNT.price = el => {
  const V = [{ d: '19.05.2026', t: 'Запрос ЛУКОЙЛа', p: [[270, 'общий ориентир', 'url(#hx)']] }, { d: '24.10.2026', t: 'Пояснительная модель', p: [[187, 'доля', '#0a64a4'], [64.5, 'требования', '#19a2df'], [5.5, 'проценты (до ~257)', '#7689a3']] }, { d: '06.11.2026', t: 'Описание для OFAC', p: [[190, 'доля', '#0a64a4'], [70, 'loan claims', '#19a2df']] }];
  const Wd = 720, l = 150, r = 60, top = 320, X = v => l + v / top * (Wd - l - r), H = 40 + V.length * 62;
  let g = ''; for (let v = 0; v <= 300; v += 50) g += `<line class="gl" x1="${X(v)}" x2="${X(v)}" y1="20" y2="${H - 24}"/><text class="ax" x="${X(v)}" y="${H - 8}" text-anchor="middle">${v}</text>`;
  const band = `<rect x="${X(174)}" y="20" width="${X(303) - X(174)}" height="${H - 44}" fill="url(#hk)" opacity=".55"/><text x="${X(238)}" y="16" text-anchor="middle" style="font:500 10px 'IBM Plex Mono',monospace;fill:#c08300">KPMG: $174 млн без upside · $303 млн с upside</text>`;
  const rows = V.map((v, i) => { let x = l; const y = 36 + i * 62; const segs = v.p.map(([val, n, c], j) => { const w = X(val) - X(0); const h = `<rect class="prs" data-i="${i}" x="${x}" y="${y}" width="${w}" height="30" rx="${j === 0 && v.p.length === 1 ? 8 : 4}" fill="${c}" style="transform-box:fill-box;transform-origin:left;animation:grow .9s var(--ease) ${i * 150 + j * 120}ms backwards"/>`; x += w; return h; }).join('');
    const tot = v.p.reduce((a, b) => a + b[0], 0);
    return `<text x="${l - 12}" y="${y + 13}" text-anchor="end" style="font:600 12.5px Onest,sans-serif;fill:#0a2547">${v.t}</text><text x="${l - 12}" y="${y + 27}" text-anchor="end" class="ax">${v.d}</text>${segs}<text x="${x + 8}" y="${y + 20}" style="font:600 14px Unbounded,Onest,sans-serif;fill:#0a2547">~$${fmt(tot, 0)}</text>`; }).join('');
  $('#prC', el).insertAdjacentHTML('beforeend', `<svg viewBox="0 0 ${Wd} ${H}" id="prS"><defs><pattern id="hx" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="7" height="7" fill="#e0284a" opacity=".25"/><line x1="0" y1="0" x2="0" y2="7" stroke="#e0284a" stroke-width="3"/></pattern><pattern id="hk" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(-45)"><line x1="0" y1="0" x2="0" y2="8" stroke="#c08300" stroke-opacity=".35" stroke-width="2"/></pattern></defs>${band}${g}${rows}<text x="${Wd - r}" y="${H - 8}" class="ax">$ млн</text></svg>`);
  const tip = $('.tip', el), box = $('#prC', el);
  $$('.prs', el).forEach(rc => { rc.style.cursor = 'pointer'; rc.addEventListener('pointermove', e => { const v = V[+rc.dataset.i]; tip.innerHTML = `<div class="t-h">${v.d} · ${v.t}</div>${v.p.map(([val, n, c]) => `<div class="t-r"><span><i style="--c:${c.startsWith('url') ? '#e0284a' : c}"></i>${n}</span><b>$${fmt(val, 1)} млн</b></div>`).join('')}`; tip.classList.add('on'); const br = box.getBoundingClientRect(); tip.style.transform = `translate(${clamp(e.clientX - br.left + 14, 0, br.width - 260 * Z) / Z}px,${(e.clientY - br.top + 14) / Z}px)`; }); rc.addEventListener('pointerleave', () => tip.classList.remove('on')); });
};

/* ---- предложение CNOOC: водопад ---- */
W.waterfall = s => `<div class="chart" id="wfC"></div>${notesHTML(s.notes)}`;
MOUNT.waterfall = (el, s) => {
  const it = [[200, 'входной платёж', '#0a64a4'], [70, '≈50% исторических расходов', '#19a2df'], [100, 'платёж после CFO', '#0f957a']];
  const Wd = 720, H = 290, l = 40, top = 400, Y = v => 20 + (1 - v / top) * (H - 70), bw = 110; let acc = 0;
  let g = ''; for (let v = 0; v <= 400; v += 100) g += `<line class="gl" x1="${l}" x2="${Wd - 10}" y1="${Y(v)}" y2="${Y(v)}"/><text class="ax" x="${l - 6}" y="${Y(v) + 3.5}" text-anchor="end">${v}</text>`;
  const bars = it.map(([v, n, c], i) => { const x = 90 + i * 150, y1 = Y(acc + v), y0 = Y(acc); const h = `<rect x="${x}" y="${y1}" width="${bw}" height="${y0 - y1}" rx="8" fill="${c}" style="transform-box:fill-box;transform-origin:bottom;animation:growY .8s var(--ease) ${i * 250}ms backwards"/>
    <text x="${x + bw / 2}" y="${y1 - 8}" text-anchor="middle" style="font:600 15px Unbounded,Onest,sans-serif;fill:#0a2547">+$${v}</text><text x="${x + bw / 2}" y="${H - 30}" text-anchor="middle" style="font:500 11.5px Onest,sans-serif;fill:#3b5170">${n}</text>
    ${i < 2 ? `<line x1="${x + bw}" x2="${x + 150}" y1="${Y(acc + v)}" y2="${Y(acc + v)}" stroke="#7689a3" stroke-dasharray="3 3"/>` : ''}`; acc += v; return h; }).join('');
  const tx = 90 + 3 * 150;
  $('#wfC', el).innerHTML = `<svg viewBox="0 0 ${Wd} ${H}"><style>@keyframes growY{from{transform:scaleY(0)}}</style>${g}${bars}
    <rect x="${tx}" y="${Y(370)}" width="${bw}" height="${Y(0) - Y(370)}" rx="8" fill="url(#wfg)" style="transform-box:fill-box;transform-origin:bottom;animation:growY .9s var(--ease) .8s backwards"/>
    <defs><linearGradient id="wfg" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#e0284a"/><stop offset="1" stop-color="#0a2547"/></linearGradient></defs>
    <text x="${tx + bw / 2}" y="${Y(370) - 8}" text-anchor="middle" style="font:700 17px Unbounded,Onest,sans-serif;fill:#e0284a">~$370</text><text x="${tx + bw / 2}" y="${H - 30}" text-anchor="middle" style="font:600 11.5px Onest,sans-serif;fill:#0a2547">ориентир пакета</text>
    <text x="${l}" y="12" class="ax">$ млн · за 50% участия CNOOC</text></svg>`;
};

/* ---- структура: вариант А / Б ---- */
W.structure = s => `<div class="wtop"><div class="seg" id="stSeg"><button class="on" data-v="A">А · вход через ККО</button><button data-v="B">Б · новое СП 50/50</button></div><div class="presets" id="stSteps"></div></div>
  <div class="stru" id="stD"></div><div id="stT" style="margin-top:12px"></div>${notesHTML(s.notes, true)}`;
MOUNT.structure = el => {
  const node = (x, y, w, t, sub, c, cls = '') => `<g class="node fade ${cls}"><rect x="${x - w / 2}" y="${y - 30}" width="${w}" height="60" rx="16" fill="#fff" fill-opacity=".9" stroke="${c}" stroke-width="1.6"/><rect x="${x - w / 2}" y="${y - 30}" width="6" height="60" rx="3" fill="${c}"/><text x="${x}" y="${y - 2}" text-anchor="middle" style="font:600 14px Unbounded,Onest,sans-serif;fill:#0a2547">${t}</text><text x="${x}" y="${y + 17}" text-anchor="middle" style="font:500 10.5px 'IBM Plex Mono',monospace;fill:${c}">${sub}</text></g>`;
  const arr = (x1, y1, x2, y2, lab, cls = '', c = '#0a64a4') => `<g class="fade ${cls}"><path class="ln" d="M${x1} ${y1} C${x1} ${(y1 + y2) / 2} ${x2} ${(y1 + y2) / 2} ${x2} ${y2}" style="stroke:${c}"/>${lab ? `<rect x="${(x1 + x2) / 2 - lab.length * 3.4}" y="${(y1 + y2) / 2 - 12}" width="${lab.length * 6.8}" height="22" rx="6" fill="#fff"/><text x="${(x1 + x2) / 2}" y="${(y1 + y2) / 2 + 3}" text-anchor="middle" style="font:500 10.5px 'IBM Plex Mono',monospace;fill:${c}">${lab}</text>` : ''}</g>`;
  const SC = {
    A: { steps: ['1 · сейчас', '2 · выкуп', '3 · вход CNOOC'], text: ['КМГ 50% и ЛУКОЙЛ 50% в ККО — по правилу 50% ККО блокировано.', 'КМГ выкупает 50% доли и права требования по займам → 100% КМГ. Нужны OFAC и одобрения.', 'CNOOC входит на 50% в ККО после разрешений. Исторические обязательства ККО требуют DD.'],
      svg: st => `<svg viewBox="0 0 760 300">${node(160, 50, 190, st >= 2 ? 'КМГ 100%' : 'КМГ 50%', 'национальный участник', '#0a64a4')}${node(600, 50, 190, 'ЛУКОЙЛ 50%', 'SDN с 22.10.2025', '#e0284a', st >= 2 ? 'gone' : '')}
        ${node(380, 230, 300, 'ККО · оператор', st >= 3 ? 'КМГ 50 / CNOOC 50 · legacy DD' : st >= 2 ? '100% КМГ' : 'блокировано по 50% rule', st >= 2 ? '#0f957a' : '#e0284a')}
        ${arr(160, 80, 330, 200, '')}${arr(600, 80, 430, 200, st >= 2 ? 'выкуп доли + займы' : '', st >= 2 ? 'gone' : '', '#e0284a')}
        ${st >= 3 ? node(600, 130, 170, 'CNOOC 50%', 'после разрешений', '#0f957a') + arr(600, 160, 470, 210, '') : ''}</svg>` },
    B: { steps: ['1 · новое СП', '2 · перенос периметра', '3 · ring-fence ККО'], text: ['КМГ и CNOOC создают чистое СП 50/50. Мешает мораторий на новые юрлица → обращение в Самрук-Қазына / АП.', 'В СП передаются права недропользования по №5181-УВС-СП, FEED/IP/DBD, активы и договоры — с разрешениями.', 'Старые долги и обязательства ККО отделяются; новое СП не наследует санкционный «след».'],
      svg: st => `<svg viewBox="0 0 760 300">${node(130, 50, 170, 'КМГ 50%', 'участник', '#0a64a4')}${node(380, 50, 170, 'CNOOC 50%', 'стратегический партнёр', '#0f957a')}
        ${node(255, 230, 250, 'Новое СП 50/50', st >= 2 ? 'оператор / участник проекта' : 'нужно разрешение', '#0a64a4')}
        ${arr(130, 80, 210, 200, '')}${arr(380, 80, 300, 200, '')}
        ${node(630, 230, 200, 'ККО', st >= 3 ? 'legacy · ring-fence' : 'текущий оператор', st >= 3 ? '#7689a3' : '#e0284a', st >= 3 ? '' : '')}
        ${st >= 2 ? arr(630, 200, 380, 215, 'недра · FEED/IP · активы', '', '#19a2df') : ''}
        ${node(630, 70, 200, 'Самрук-Қазына / АП', 'мораторий на юрлица', '#c08300')}${arr(630, 100, 330, 205, '', '', '#c08300')}</svg>` },
  };
  let v = 'A', st = 1;
  const draw = () => { const c = SC[v]; $('#stSteps', el).innerHTML = c.steps.map((t, i) => `<button type="button" data-s="${i + 1}" class="${st === i + 1 ? 'on' : ''}">${t}</button>`).join('');
    $('#stD', el).innerHTML = c.svg(st); $('#stT', el).innerHTML = `<div class="verdict ${v === 'A' && st === 1 ? 'no' : 'mid'}"><span class="ic">${st}</span><div>${esc(c.text[st - 1])}</div></div>`; };
  $('#stSeg', el).addEventListener('click', e => { const b = e.target.closest('button'); if (!b) return; v = b.dataset.v; st = 1; $$('#stSeg button', el).forEach(x => x.classList.toggle('on', x === b)); draw(); });
  $('#stSteps', el).addEventListener('click', e => { const b = e.target.closest('button'); if (!b) return; st = +b.dataset.s; draw(); });
  draw();
};

/* ---- дорожная карта ---- */
W.roadmap = s => `<div class="chart" id="rmC" style="overflow-x:auto"><div class="tip"></div></div>${body(s)}${notesHTML(s.notes, true)}`;
MOUNT.roadmap = el => {
  const asof = DATA.meta.asof.split('-').map(Number), now = asof[0] + (asof[1] - 1 + asof[2] / 30) / 12;
  const EV = [[2023.16, 'УМК-контракт', '27.02.2023', '#0a64a4', 1], [2024.78, 'Контракт FEED', '10.10.2024 · FES/КМГИ', '#0a64a4', -1], [2025.81, 'Санкции OFAC', '22.10.2025', '#e0284a', 1], [2025.93, 'ПДПР · КТЭО', '28.11 / 23.12.2025', '#19a2df', -2],
    [2026.57, 'CNOOC — партнёр', '28.07.2026', '#0f957a', 2], [2027.62, 'Целевой FID', 'III кв. 2027 · условно', '#c08300', -1], [2031.88, 'Первая нефть', 'IV кв. 2031 · ревизия', '#e0284a', 1]];
  const Wd = 960, H = 320, l = 24, r = 24, inner = Wd - l - r;
  const X = y => y <= 2028 ? l + (y - 2023) / 5 * inner * .74 : l + inner * .74 + (y - 2028) / 4 * inner * .26;
  const Y0 = 160, LY = { 1: 14, 2: 74, '-1': 206, '-2': 262 };
  let ax = ''; for (let y = 2023; y <= 2032; y++) ax += `<line x1="${X(y)}" x2="${X(y)}" y1="${Y0 - 6}" y2="${Y0 + 6}" stroke="#7689a3"/><text class="ax" x="${X(y)}" y="${Y0 + 24}" text-anchor="middle">${y}</text>`;
  const ev = EV.map(([y, t, d, c, lv], i) => {
    const w = Math.max(t.length * 7.6, d.length * 6.4) + 26, yy = LY[lv], bx = clamp(X(y), l + w / 2, Wd - r - w / 2), up = lv > 0;
    return `<g style="animation:rise .5s var(--ease) ${i * 110}ms backwards"><path d="M${X(y)} ${Y0 + (up ? -7 : 7)} L${X(y)} ${up ? yy + 50 : yy - 10} L${bx} ${up ? yy + 44 : yy - 4}" fill="none" stroke="${c}" stroke-opacity=".45"/>
    <rect x="${bx - w / 2}" y="${yy}" width="${w}" height="44" rx="11" fill="#fff" fill-opacity=".95" stroke="${c}" stroke-opacity=".4"/>
    <text x="${bx}" y="${yy + 19}" text-anchor="middle" style="font:700 12px Montserrat,Onest,sans-serif;fill:#0a2547">${t}</text><text x="${bx}" y="${yy + 34}" text-anchor="middle" style="font:500 10px 'IBM Plex Mono',monospace;fill:${c}">${d}</text>
    <circle cx="${X(y)}" cy="${Y0}" r="6" fill="#fff" stroke="${c}" stroke-width="3"/></g>`; }).join('');
  $('#rmC', el).insertAdjacentHTML('beforeend', `<svg viewBox="0 0 ${Wd} ${H}" style="min-width:720px"><defs><linearGradient id="rmG" x1="0" x2="1"><stop offset="0" stop-color="#0a64a4"/><stop offset=".5" stop-color="#e0284a"/><stop offset="1" stop-color="#19a2df" stop-opacity=".35"/></linearGradient></defs>
    <rect x="${X(2025.81)}" y="${Y0 - 11}" width="${X(now) - X(2025.81)}" height="22" rx="4" fill="#e0284a" opacity=".08"/>
    <line x1="${l}" x2="${Wd - r}" y1="${Y0}" y2="${Y0}" stroke="url(#rmG)" stroke-width="4" stroke-linecap="round"/>
    <line x1="${X(now)}" x2="${Wd - r}" y1="${Y0}" y2="${Y0}" stroke="#fff" stroke-width="2" stroke-dasharray="4 6"/>${ax}
    <text x="${(X(2025.81) + X(now)) / 2}" y="${Y0 + 40}" text-anchor="middle" style="font:500 9.5px 'IBM Plex Mono',monospace;fill:#e0284a">пауза · санкции</text>
    <text x="${X(2029.6)}" y="${Y0 - 18}" text-anchor="middle" style="font:500 10.5px Onest,sans-serif;fill:#9aa8ba;text-decoration:line-through">первая нефть 2028 — устарело</text>
    ${ev}
    <g transform="translate(${X(now)},${Y0})"><circle r="8" fill="#e0284a"/><circle r="8" fill="none" stroke="#e0284a"><animate attributeName="r" from="8" to="24" dur="1.8s" repeatCount="indefinite"/><animate attributeName="opacity" from=".8" to="0" dur="1.8s" repeatCount="indefinite"/></circle>
      <rect x="10" y="-34" width="64" height="18" rx="5" fill="#e0284a"/><text x="42" y="-21" text-anchor="middle" style="font:600 9.5px 'IBM Plex Mono',monospace;fill:#fff">СЕЙЧАС</text></g></svg>`);
};

/* ---- правильно / неправильно ---- */
W.rightwrong = s => `<div class="rw">${s.items.map(t => { const [a, b] = t.split(/\s*Правильно:\s*/); return `<div class="rw-i"><div class="no">${esc(a.replace(/^Неправильно:\s*/, ''))}</div><div class="ok">${esc(b || '')}</div></div>`; }).join('')}</div>`;

/* ---- маршрут 30 дней ---- */
W.route = s => `<div class="wtop"><span class="lbl">Отмечайте пройденное — прогресс сохраняется в этом браузере для вашей учётки</span><span class="chip info" id="rtP"></span></div><div class="route">${s.items.map(([d, x], i) => `<div class="rt" data-i="${i}" role="checkbox" tabindex="0"><label class="chk" style="pointer-events:none"><input type="checkbox"><i></i></label><span class="d">${esc(d)}</span><span class="x">${esc(x)}</span></div>`).join('')}</div>`;
MOUNT.route = el => {
  const key = 'khz-route-' + (USER.l || USER.e), done = new Set(store.get(key, []));
  const draw = () => { $$('.rt', el).forEach(r => { const on = done.has(+r.dataset.i); r.classList.toggle('done', on); $('input', r).checked = on; r.setAttribute('aria-checked', on); }); $('#rtP', el).textContent = `${done.size} / ${$$('.rt', el).length} этапов`; };
  const tog = r => { const i = +r.dataset.i; done.has(i) ? done.delete(i) : done.add(i); store.set(key, [...done]); draw(); };
  $$('.rt', el).forEach(r => { r.addEventListener('click', () => tog(r)); r.addEventListener('keydown', e => { if (e.key === ' ' || e.key === 'Enter') { e.preventDefault(); tog(r); } }); });
  draw();
};

/* ---- глоссарий (СЛ 158 + 159) ---- */
function glossItems() {
  const out = [];
  [158, 159].forEach(n => S(n).items.forEach(it => it.split(/;\s*/).forEach(p => { const i = p.indexOf(' — '); if (i > 0) out.push([p.slice(0, i).trim(), p.slice(i + 3).replace(/\.$/, '').trim(), n]); })));
  return out;
}
W.glossary = s => `<div class="gls-s"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#7689a3" stroke-width="2.2"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg><input id="glQ" placeholder="Найти термин: FID, UXO, TIC…"><span class="chip" id="glN"></span></div><div class="gls" id="glL"></div>`;
MOUNT.glossary = el => {
  const items = glossItems(), list = $('#glL', el);
  const draw = q => { const re = q ? new RegExp('(' + q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + ')', 'ig') : null; const f = items.filter(([a, b]) => !q || (a + ' ' + b).toLowerCase().includes(q.toLowerCase()));
    const hl = t => re ? esc(t).replace(re, '<mark>$1</mark>') : esc(t);
    list.innerHTML = f.map(([a, b, n]) => `<div class="gl-i"><b>${hl(a)}</b>${hl(b)}</div>`).join('') || '<div class="gl-i">Ничего не найдено</div>'; $('#glN', el).textContent = `${f.length} из ${items.length}`; };
  $('#glQ', el).addEventListener('input', e => draw(e.target.value.trim())); draw('');
};

/* ---- мини-экзамен ---- */
const ANS = [
  ['FEED — инженерная база и смета (СЛ 061). FID — одобрение проверенной бизнес-модели: нужны санкционно чистая структура, Class 3, экономика, финансирование и решения органов (СЛ 081, 089).', '061, 081, 089'],
  ['Это две юридически разные операции: SPA на 50% долю в ТОО (~$190 млн) и уступка требований по займам с процентами (~$70 млн). Уступка делает покупателя кредитором ККО, а не даёт долю.', '104, 106'],
  ['Без канала через Уральскую седловину платформы не доставить и не смонтировать; UXO — компетенция МО РК, без акта очистки нельзя механически воздействовать на дно. Плюс сезонные окна и уровень Каспия.', '042, 047, 058'],
  ['Новое СП 50/50 отсекает санкционный «след» и legacy-обязательства ККО и снимает полный DD. Но нужно передать права недропользования, FEED/IP/DBD, активы и договоры и пройти мораторий на юрлица.', '118, 121, 122'],
  ['Подписанное дополнительное соглашение №1 (с перечнем результатов) и акты выполненных работ (АВР), подписанные обеими сторонами.', '066, 166'],
  ['«CAPEX снижен» — утверждённая Class 3 смета с BoE против принятого baseline (дек. 2025). «OFAC согласовал» — формальная лицензия или официальный ответ с точным scope, а не направленное обращение.', '069, 100, 143'],
];
W.exam = s => `<div class="exam">${s.items.map((q, i) => `<div class="fc" tabindex="0"><div class="fc-in"><div class="fc-f"><span class="lbl">вопрос ${i + 1} / ${s.items.length}</span><b>${esc(q)}</b><small>нажмите, чтобы проверить себя →</small></div><div class="fc-b"><span class="lbl" style="color:var(--good)">ответ по материалу</span><span>${esc(ANS[i] ? ANS[i][0] : '')}</span><small>слайды ${ANS[i] ? ANS[i][1] : ''}</small></div></div></div>`).join('')}</div>`;
MOUNT.exam = el => $$('.fc', el).forEach(c => { c.addEventListener('click', () => c.classList.toggle('flip')); c.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); c.classList.toggle('flip'); } }); });

/* ---- критический путь ---- */
W.flowbig = s => `${flowHTML(s.steps, 0)}${notesHTML(s.notes.concat(['Маркер «сейчас»: на 16.11.2026 OFAC рассматривает кейс, разрешение не подтверждено (СЛ 096, 112).']))}`;

/* ---- КПД 2027 ---- */
W.kpd = s => `<div class="sts" style="grid-template-columns:repeat(auto-fit,minmax(min(100%,220px),1fr))">${s.items.slice(0, 3).map((t, i) => `<div class="st" style="padding:18px"><span class="lbl" style="color:var(--crim)">КПД ${i + 1} · 2027</span><b style="font-size:15px;line-height:1.35;margin-top:8px">${esc(t)}</b></div>`).join('')}</div><div style="margin-top:12px">${ptsMini(s.items.slice(3), 3)}</div>`;

/* =====================================================================
   ПОИСК (Ctrl/⌘ K)
   ===================================================================== */
function initSearch() {
  const idx = Object.values(DATA.slides).filter(s => s.type !== 'divider').map(s => {
    const parts = [s.t, ...(s.items || []).flat(), ...(s.notes || []), ...(s.head || []), ...(s.rows || []).flat(), ...(s.steps || []).map(x => x.t), ...(s.cols || []).flatMap(c => [c.h, ...c.items])];
    return { n: s.n, t: s.t, x: parts.join(' · ') };
  });
  const pal = $('#pal'), q = $('#palQ'), res = $('#palR'); let sel = 0, cur = [];
  const open = () => { pal.classList.add('on'); q.value = ''; draw(''); setTimeout(() => q.focus(), 30); };
  const close = () => pal.classList.remove('on');
  const go = r => { close(); const m = MOD_OF[r.n] || 'start'; location.hash = `${m}/s${r.n}`; };
  const draw = v => {
    const terms = v.toLowerCase().split(/\s+/).filter(t => t.length > 1);
    if (!terms.length) { cur = []; res.innerHTML = '<div class="pal-empty">Начните вводить: OFAC, канал, CPF, KPMG, Class 3, землеотвод…</div>'; $('#palN').textContent = `${idx.length} слайдов в индексе`; return; }
    cur = idx.map(r => { const lx = r.x.toLowerCase(); let sc = 0; for (const t of terms) { const c = lx.split(t).length - 1; if (!c) return null; sc += c + (r.t.toLowerCase().includes(t) ? 6 : 0); } return { ...r, sc }; }).filter(Boolean).sort((a, b) => b.sc - a.sc).slice(0, 30);
    sel = 0; $('#palN').textContent = `найдено ${cur.length}`;
    const re = new RegExp('(' + terms.map(t => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|') + ')', 'ig');
    res.innerHTML = cur.map((r, i) => { const p = r.x.toLowerCase().indexOf(terms[0]); const snip = r.x.slice(Math.max(0, p - 60), p + 140); const m = DATA.modules.find(mm => mm.id === MOD_OF[r.n]);
      return `<div class="pr${i ? '' : ' on'}" data-i="${i}"><span class="sl">СЛ ${pad3(r.n)}</span><div><b>${esc(r.t).replace(re, '<mark>$1</mark>')}</b><span>${m ? esc(m.n + ' · ' + m.s) + ' — ' : ''}…${esc(snip).replace(re, '<mark>$1</mark>')}…</span></div></div>`; }).join('') || '<div class="pal-empty">Ничего не нашлось</div>';
  };
  q.addEventListener('input', () => draw(q.value));
  q.addEventListener('keydown', e => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); sel = clamp(sel + (e.key === 'ArrowDown' ? 1 : -1), 0, cur.length - 1); $$('.pr', res).forEach((x, i) => x.classList.toggle('on', i === sel)); $$('.pr', res)[sel]?.scrollIntoView({ block: 'nearest' }); }
    if (e.key === 'Enter' && cur[sel]) go(cur[sel]);
  });
  res.addEventListener('click', e => { const p = e.target.closest('.pr'); if (p) go(cur[+p.dataset.i]); });
  pal.addEventListener('click', e => { if (e.target === pal) close(); });
  $('#searchBtn').addEventListener('click', open);
  addEventListener('keydown', e => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' || (e.key === '/' && !/INPUT|TEXTAREA/.test(document.activeElement.tagName))) { e.preventDefault(); open(); } if (e.key === 'Escape') { close(); document.body.classList.remove('nav'); } });
}

/* =====================================================================
   6. ЗАПУСК
   ===================================================================== */

/* ---------- живой фон: «поток данных» ---------- */
function bgFx() {
  if (RM) return;
  const cv = document.createElement('canvas'); cv.id = 'bgFx'; document.body.prepend(cv);
  const ctx = cv.getContext('2d'); let W, H, P = [], last = 0;
  const init = () => { const d = Math.min(1.5, devicePixelRatio || 1); W = innerWidth; H = innerHeight; cv.width = W * d; cv.height = H * d; ctx.setTransform(d, 0, 0, d, 0, 0);
    const n = Math.round(Math.min(70, W * H / 26000)); P = Array.from({ length: n }, () => ({ x: Math.random() * W, y: Math.random() * H, vx: (Math.random() - .5) * .25, vy: (Math.random() - .5) * .25, r: Math.random() * 1.6 + .6, c: Math.random() < .18 ? '224,40,74' : '10,100,164' })); };
  init(); addEventListener('resize', init);
  const frame = t => {
    requestAnimationFrame(frame);
    if (document.hidden || t - last < 33) return; last = t;
    ctx.clearRect(0, 0, W, H);
    for (const p of P) { p.x += p.vx; p.y += p.vy; if (p.x < -10) p.x = W + 10; if (p.x > W + 10) p.x = -10; if (p.y < -10) p.y = H + 10; if (p.y > H + 10) p.y = -10; }
    for (let i = 0; i < P.length; i++) for (let j = i + 1; j < P.length; j++) { const a = P[i], b = P[j], dx = a.x - b.x, dy = a.y - b.y, d2 = dx * dx + dy * dy; if (d2 < 15000) { ctx.strokeStyle = `rgba(10,100,164,${(.09 * (1 - d2 / 15000)).toFixed(3)})`; ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke(); } }
    for (const p of P) { ctx.fillStyle = `rgba(${p.c},.32)`; ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, 6.283); ctx.fill(); }
    // медленная «сканирующая» волна по экрану
    const sy = (t / 40) % (H + 300) - 150, g = ctx.createLinearGradient(0, sy - 120, 0, sy);
    g.addColorStop(0, 'rgba(25,162,223,0)'); g.addColorStop(1, 'rgba(25,162,223,.05)'); ctx.fillStyle = g; ctx.fillRect(0, sy - 120, W, 120);
  };
  requestAnimationFrame(frame);
}

/* ---- масштаб интерфейса: авто под большой экран + ручная подстройка ---- */
const ZK = 'khz-zoom';
function zoomAuto() { const w = innerWidth; return w < 1700 ? 1 : clamp(w / 1520, 1, 2.2); }
function zoomMax() { return innerWidth < 1000 ? 1 : clamp(innerWidth / 1180, 1, 2.6); }
function applyZoom() {
  let man = null; try { man = JSON.parse(localStorage.getItem(ZK)); } catch (e) {}
  const auto = man == null; let z = auto ? zoomAuto() : man;
  z = innerWidth < 1000 ? 1 : clamp(z, .7, zoomMax());
  Z = +z.toFixed(2); document.documentElement.style.setProperty('--z', Z);
  const v = $('#zmV'); if (v) { v.textContent = Math.round(Z * 100) + '%'; v.classList.toggle('auto', auto); }
  dispatchEvent(new Event('khz-zoom'));
}
function zoomStep(d) { const steps = [.7, .8, .9, 1, 1.1, 1.25, 1.4, 1.6, 1.8, 2, 2.2, 2.4];
  let i = steps.findIndex(x => x >= Z - .001); if (i < 0) i = steps.length - 1;
  if (d > 0 && steps[i] <= Z + .001) i++; if (d < 0) i--;
  const z = clamp(steps[clamp(i, 0, steps.length - 1)], .7, zoomMax());
  try { localStorage.setItem(ZK, JSON.stringify(z)); } catch (e) {} applyZoom(); }
function zoomInit() {
  applyZoom(); addEventListener('resize', applyZoom);
  $('#zmM')?.addEventListener('click', () => zoomStep(-1)); $('#zmP')?.addEventListener('click', () => zoomStep(1));
  $('#zmV')?.addEventListener('click', () => { try { localStorage.removeItem(ZK); } catch (e) {} applyZoom(); });
  addEventListener('keydown', e => { if (!e.altKey || /INPUT|TEXTAREA/.test(document.activeElement.tagName)) return;
    if (e.key === '=' || e.key === '+') { e.preventDefault(); zoomStep(1); } else if (e.key === '-') { e.preventDefault(); zoomStep(-1); } else if (e.key === '0') { e.preventDefault(); $('#zmV').click(); } });
}

/* =====================================================================
   АББРЕВИАТУРЫ: наведение — расшифровка
   ===================================================================== */
const ABBR = {
  'ККО': 'Kalamkas-Khazar Operating — ТОО-оператор проекта (КМГ 50% / ЛУКОЙЛ 50%)', 'КМГ': 'АО «НК «КазМунайГаз»', 'ДКНП': 'Департамент крупных нефтегазовых проектов КМГ',
  'КМГИ': 'ТОО «КМГ Инжиниринг»', 'FES': 'Forward Energy Solutions — лидер консорциума FEED', 'КХ': 'проект Каламкас-море – Хазар',
  'FEED': 'Front-End Engineering Design — базовое проектирование', 'Pre-FEED': 'предварительное базовое проектирование', 'DBD': 'Design Basis Document — исходные данные для проектирования',
  'FID': 'Final Investment Decision — окончательное инвестиционное решение', 'CFO': 'Commercial First Oil — первая коммерческая нефть', 'NTP': 'Notice to Proceed — допуск подрядчика к работам',
  'CAPEX': 'капитальные затраты', 'OPEX': 'операционные затраты', 'TIC': 'Total Installed Cost — полная стоимость с монтажом', 'BoE': 'Basis of Estimate — основа сметы', 'BoD': 'Basis of Design — основа проекта',
  'Class 3': 'смета класса 3 по AACE — точность, достаточная для инвестрешения', 'ПДПР': 'проектный документ на разработку месторождения (документ недропользования)',
  'КТЭО': 'технико-экономическое обоснование инвестпроекта', 'ПСД': 'проектно-сметная документация', 'ОВОС': 'оценка воздействия на окружающую среду',
  'UXO': 'Unexploded Ordnance — неразорвавшиеся взрывоопасные предметы', 'OFAC': 'Office of Foreign Assets Control — санкционный регулятор Минфина США',
  'SDN': 'Specially Designated Nationals — санкционный список OFAC', 'GL': 'General License — генеральная лицензия OFAC', 'LIG': 'Lukoil International GmbH',
  'HoA': 'Heads of Agreement — рамочное соглашение об основных условиях', 'JTS': 'Joint Technical Study — совместное техническое исследование с CNOOC',
  'ToR': 'Terms of Reference — техническое задание', 'JVA': 'Joint Venture Agreement — соглашение о совместном предприятии', 'SPA': 'Sale and Purchase Agreement — договор купли-продажи доли',
  'СП': 'совместное предприятие', 'EPC': 'Engineering, Procurement, Construction — проектирование, поставка и строительство под ключ',
  'CPF': 'Central Processing Facility — береговой комплекс подготовки нефти и газа', 'LC': 'Local Content — казахстанское (местное) содержание',
  'CNOOC': 'China National Offshore Oil Corporation — предпочтительный новый партнёр', 'УМК': 'улучшенный модельный контракт недропользования',
  'NPV': 'чистая приведённая стоимость', 'IRR': 'внутренняя норма доходности', 'PES': 'Project Execution Strategy — стратегия реализации проекта',
  'КПД': 'ключевые показатели деятельности', 'МО РК': 'Министерство обороны Республики Казахстан', 'МСБ': 'малый и средний бизнес', 'ТОО': 'товарищество с ограниченной ответственностью',
  'АВР': 'акт выполненных работ', 'ДС': 'дополнительное соглашение', 'ИК': 'инвестиционный комитет', 'СД': 'совет директоров', 'НС': 'наблюдательный совет',
  'КСУП': 'комитет КМГ по управлению проектами', 'ГТЭС': 'газотурбинная электростанция', 'HSE': 'охрана труда, промышленная безопасность и экология',
  'GBS': 'Gravity Base Structure — гравитационное основание платформы', 'LQ': 'Living Quarters — жилой модуль', 'T&I': 'транспортировка и монтаж',
  'PFD': 'технологическая схема процесса', 'P&ID': 'схема трубопроводов и КИП', 'MTO': 'ведомость материалов и количеств', 'ESD': 'система аварийного отключения',
  'F&G': 'система обнаружения пожара и газа', 'SCADA': 'система диспетчерского управления', 'DCS': 'распределённая система управления',
  'DD': 'due diligence — комплексная проверка', 'NDA': 'соглашение о конфиденциальности', 'KYC': 'Know Your Customer — проверка клиента банком', 'AML': 'противодействие отмыванию денег',
  'KPMG': 'независимый оценщик доли (Big Four)', 'АП': 'Администрация Президента РК', 'МИД': 'Министерство иностранных дел', 'АЗРК': 'Агентство по защите и развитию конкуренции',
};
const AB_RE = new RegExp('(?<![A-Za-zА-Яа-яЁё0-9-])(' + Object.keys(ABBR).sort((a, b) => b.length - a.length).map(k => k.replace(/[.*+?^${}()|[\]\\&]/g, '\\$&')).join('|') + ')(?![A-Za-zА-Яа-яЁё0-9])', 'g');
function abbrify(root) {
  if (!root) return;
  const tw = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, { acceptNode: n => {
    const p = n.parentElement; if (!p || !n.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
    if (p.closest('svg,script,style,abbr,input,textarea,.tip,.k-v,.hk b,.sl,.ab-tip,.lbl,.eyebrow,.tm-n b,.sr-d,.ai-src,.ai-sg')) return NodeFilter.FILTER_REJECT;
    AB_RE.lastIndex = 0; return AB_RE.test(n.nodeValue) ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT; } });
  const list = []; while (tw.nextNode()) list.push(tw.currentNode);
  list.forEach(n => { const f = document.createDocumentFragment(), t = n.nodeValue; let last = 0; AB_RE.lastIndex = 0; let m;
    while ((m = AB_RE.exec(t))) { if (m.index > last) f.append(t.slice(last, m.index)); const a = document.createElement('abbr'); a.className = 'ab'; a.dataset.ab = m[1]; a.textContent = m[1]; f.append(a); last = m.index + m[1].length; }
    if (last < t.length) f.append(t.slice(last)); n.replaceWith(f); });
}
function initAbbr() {
  const tip = $('#abTip'); let cur = null;
  const show = a => { cur = a; tip.innerHTML = `<b>${esc(a.dataset.ab)}</b>${esc(ABBR[a.dataset.ab] || '')}`; tip.classList.add('on');
    const r = a.getBoundingClientRect(), tr = tip.getBoundingClientRect();
    let x = r.left + r.width / 2 - tr.width / 2, y = r.top - tr.height - 8; if (y < 6) y = r.bottom + 8;
    tip.style.transform = `translate(${clamp(x, 6, innerWidth - tr.width - 6)}px,${y}px)`; };
  document.addEventListener('pointerover', e => { const a = e.target.closest && e.target.closest('abbr.ab'); if (a) show(a); else if (cur) { cur = null; tip.classList.remove('on'); } });
  addEventListener('scroll', () => { if (cur) { cur = null; tip.classList.remove('on'); } }, { passive: true, capture: true });
}

/* =====================================================================
   ПОМОЩНИК: локальный поиск и ответы по материалу (без внешних сервисов)
   ===================================================================== */
const stem = w => w.toLowerCase().replace(/ё/g, 'е').replace(/[^a-zа-я0-9]/g, '').replace(/(иями|ями|ами|ого|ему|ому|ыми|ими|ией|иях|ях|ах|ов|ев|ей|ий|ый|ой|ая|яя|ое|ее|ие|ые|ия|ья|ью|ую|юю|ом|ем|ам|ям|а|я|о|е|ы|и|у|ю|ь)$/, '');
const toks = q => q.split(/[\s,.;:!?«»"()/]+/).map(stem).filter(w => w.length > 1);
const STOP = new Set(['что', 'как', 'где', 'когд', 'кто', 'какой', 'как', 'по', 'на', 'в', 'и', 'с', 'о', 'об', 'для', 'это', 'про', 'у', 'мне', 'нам', 'сейчас', 'расскаж', 'покаж', 'скаж', 'такое', 'так', 'ли', 'есть', 'проект', 'проекта']);
let AI_IDX = null;
function aiIndex() {
  if (AI_IDX) return AI_IDX;
  AI_IDX = Object.values(DATA.slides).filter(s => s.type !== 'divider' && MOD_OF[s.n]).map(s => {
    const txt = [s.t, ...(s.items || []).flat(), ...(s.rows || []).flat(), ...(s.cols || []).flatMap(c => [c.h, ...c.items]), ...(s.notes || [])].join(' ');
    const tt = toks(s.t), all = toks(txt); const tf = {}; all.forEach(w => tf[w] = (tf[w] || 0) + 1);
    return { s, txt, tt: new Set(tt), tf };
  });
  return AI_IDX;
}
const FAQ = [
  { re: /capex|капекс|капзатрат|стоимост|сколько стоит|бюджет проект/, a: 'Текущая оценка CAPEX — **~$9 млрд**. Рост: ~$6,4–6,6 млрд (Pre-FEED 2023) → ~$8,5 млрд (FEED, дек. 2025) → ~$9 млрд сейчас. Утверждённого пересчёта после JTS (Class 3) пока нет.', n: [83, 84] },
  { re: /\bfid\b|инвестрешен|инвестиционн.*решен/, a: 'Цель по FID — **III кв. 2027**, но это target, а не гарантия: нужны лицензия OFAC, новое СП с CNOOC, итоги JTS и смета Class 3.', n: [128, 132] },
  { re: /перв.*нефт|\bcfo\b|добыч.*когда|когда.*добыч/, a: 'Первая коммерческая нефть — рабочий ориентир **IV кв. 2031** (поздний базовый сценарий; ранее говорили о 2028–2030).', n: [140, 21] },
  { re: /ofac|санкц|50 ?%|блокир/, a: 'С 22.10.2025 ЛУКОЙЛ под санкциями OFAC; по **правилу 50%** заблокирован весь ККО. Запрос КМГ на разрешение выхода ЛУКОЙЛа — **на рассмотрении** (ноябрь 2026).', n: [96, 97, 99] },
  { re: /cnooc|партн[её]р|китай|hoa|jva/, a: 'CNOOC выбран предпочтительным партнёром 28.07.2026, **HoA подписан**. Рабочая модель — новое СП КМГ–CNOOC 50/50, на согласовании. Пакет CNOOC ~$370 млн.', n: [114, 117, 118, 116] },
  { re: /лукойл|выход|spa|цена дол/, a: 'Выход ЛУКОЙЛа: ориентир **~$260 млн** (доля ~$190 млн + займы ~$70 млн). Нужны лицензия OFAC, SPA и закрытие сделки.', n: [104, 103, 110] },
  { re: /запас|ресурс|сколько нефт|газ.*сколько|млн т/, a: 'По ПДПР-2025: нефть **~86 млн т** (извлекаемые), газ **~24 млрд м³**. Добыча на плато ~4 млн т/год; длительность плато — **TBC**.', n: [6, 20, 21] },
  { re: /\buxo\b|взрыв|боеприпас|зона ?200/, a: 'UXO: коридор в зоне №200 (31 × 1 км), очистка — компетенция МО РК. Оборудование — 63 позиции, **$29,2 млн**; налоговая развилка ~$10 млн.', n: [48, 49, 50] },
  { re: /земл|землеотвод|участ.*cpf|акимат/, a: 'Землеотвод под CPF и инфраструктуру отстаёт: в ноябре 2026 КМГ направил **письменное требование ускорить**. Без земли нельзя выпускать EPC и выходить на FID.', n: [55, 56] },
  { re: /канал|дноуглуб|седловин/, a: 'Канал через Уральскую седловину: **75 км**, 120 м × 4,8 м, ~17,4 млн м³ грунта, ~$257 млн. Главный риск — падение уровня Каспия.', n: [43, 44, 46] },
  { re: /местн.*содерж|казсодерж|\blc\b|local content/, a: 'Целевое местное содержание: **21,07%** по товарам и **29,55%** по работам и услугам; за 2023–2025 — ~30 компаний Мангистау на 16,7 млрд ₸; через EPC планировалось ~1 820 человек.', n: [80, 136] },
  { re: /долг|задолжен|обязательств.*ккo|feed.*долг/, a: 'Долг ККО по FEED — **~$17,5 млн** (КМГ Инжиниринг ~$11,8 млн, FES ~$5,7 млн, апрель 2026); есть прочие и потенциальные обязательства — на сверке.', n: [91] },
  { re: /риск/, a: 'Топ-риски: санкции и лицензия OFAC, структура нового СП, рост CAPEX, график, земля и UXO. Подробно — в «Проектном офисе».', n: [141, 146] },
  { re: /кпд|kpi|показател/, a: '3 КПД руководства КМГ на 2027: **новый партнёр**, **оптимизация CAPEX**, **FID**.', n: [143] },
  { re: /верф|ersai|comc|kcoi/, a: 'Обсуждались верфи **ERSAI, COMC и KCOI** (меморандумы 2025). Меморандум ≠ EPC-контракт: сравнивать по полному TIC, срокам, транспортировке и местному содержанию.', n: [75, 76] },
  { re: /jts/, a: '**JTS** — совместное с CNOOC техническое исследование: подтвердить FEED-базу и найти оптимизацию CAPEX; бюджет до $20 млн.', n: [123, 117] },
];
const AI_SUG = ['Сколько стоит проект?', 'Когда FID?', 'Что с OFAC?', 'Что такое HoA?', 'Открой 3D-модель', 'Сделай справку для руководства'];
function aiAnswer(q) {
  const ql = q.toLowerCase().replace(/ё/g, 'е').trim();
  // команды
  if (/(откр|покаж|запуст).*(3d|3д|модел|cpf)/.test(ql) || /^3d$|^3д$/.test(ql)) { setTimeout(open3D, 300); return { a: 'Открываю 3D-модель: береговой комплекс CPF и морская часть.' }; }
  if (/(справк|выгруз|презентац|pptx|pdf|docx|word|ворд|документ для)/.test(ql)) { setTimeout(() => $('#exportBtn').click(), 300); return { a: 'Открыл окно выгрузки: отметьте разделы, выберите формат (PDF, PPTX или Word) и режим «кратко» или «полно».' }; }
  if (/(крупн|увелич).*(шрифт|масштаб|экран)|масштаб.*(\+|больш)/.test(ql)) { zoomStep(1); return { a: `Масштаб — ${Math.round(Z * 100)}%.` }; }
  if (/(мельч|уменьш).*(шрифт|масштаб|экран)/.test(ql)) { zoomStep(-1); return { a: `Масштаб — ${Math.round(Z * 100)}%.` }; }
  const go = /(откр|перейд|покаж|раздел|страниц)/.test(ql) && DATA.modules.find(m => toks(m.s).some(w => w.length > 3 && toks(ql).includes(w)));
  if (go) { setTimeout(() => location.hash = go.id, 250); return { a: `Перехожу в раздел «${go.s}».` }; }
  // аббревиатура
  const ab = /(что так|что значит|расшифр|что за)/.test(ql) && Object.keys(ABBR).find(k => new RegExp('(^|[^a-zа-я])' + k.toLowerCase().replace(/[.*+?^${}()|[\]\\&]/g, '\\$&') + '($|[^a-zа-я])').test(ql));
  if (ab) { const f = FAQ.find(x => x.re.test(ab.toLowerCase())); const tm = [...TERMS.eng, ...TERMS.deal].find(t => t.k.toLowerCase().startsWith(ab.toLowerCase()));
    return { a: `**${ab}** — ${ABBR[ab]}.${tm ? ' ' + tm.t + ' Статус: ' + tm.sv + '.' : ''}`, n: tm ? [tm.n] : f ? f.n.slice(0, 2) : [] }; }
  const f = FAQ.find(x => x.re.test(ql)); if (f) return f;
  // поиск по материалу
  const qt = toks(ql).filter(w => !STOP.has(w)); if (!qt.length) return { a: 'Уточните вопрос — например, «когда FID?», «что с землёй под CPF?» или «открой экономику».' };
  const res = aiIndex().map(x => { let sc = 0; qt.forEach(w => { const hit = Object.keys(x.tf).filter(k => k.startsWith(w) || (w.length > 4 && w.startsWith(k) && k.length > 3)); hit.forEach(k => sc += Math.min(3, x.tf[k])); if ([...x.tt].some(k => k.startsWith(w))) sc += 4; }); return { x, sc }; })
    .filter(r => r.sc > 0).sort((a, b) => b.sc - a.sc).slice(0, 3);
  if (!res.length) return { a: 'В материалах сайта прямого ответа не нашёл. Попробуйте другие слова или откройте поиск (Ctrl+K).' };
  const best = res[0].x.s; const line = (best.items && best.items.length ? (Array.isArray(best.items[0]) ? best.items.map(i => i.join(' — ')) : best.items) : (best.rows || []).map(r => r.join(' — ')));
  const score = l => { const tl = toks(l); return qt.filter(w => tl.some(k => k.startsWith(w))).length; }; const hit = line.slice().sort((a, b) => score(b) - score(a))[0] || '';
  return { a: `Ближе всего — «${best.t}»: ${shorten(hit, 220)}`, n: res.map(r => r.x.s.n) };
}
function md(t) { return esc(t).replace(/\*\*(.+?)\*\*/g, '<b>$1</b>'); }
function aiSay(who, html, src) {
  const log = $('#aiLog'); const d = document.createElement('div'); d.className = 'ai-m ' + who;
  d.innerHTML = `<div class="ai-b">${html}</div>${src && src.length ? `<div class="ai-src">${src.map(n => S(n) ? `<button type="button" data-more="${n}"><span>СЛ ${pad3(n)}</span><em>${esc(shorten(S(n).t, 44))}</em></button>` : '').join('')}</div>` : ''}`;
  log.appendChild(d); abbrify(d); log.scrollTop = log.scrollHeight;
}
function initAI() {
  document.body.classList.add('app-on');
  const box = $('#ai'), open = () => { box.classList.add('on'); document.body.classList.add('ai-open'); setTimeout(() => $('#aiQ').focus(), 250); }, close = () => { box.classList.remove('on'); document.body.classList.remove('ai-open'); };
  $('#aiFab').addEventListener('click', () => box.classList.contains('on') ? close() : open()); $('#aiBtn').addEventListener('click', open); $('#aiX').addEventListener('click', close);
  $('#aiSg').innerHTML = AI_SUG.map(q => `<button type="button">${esc(q)}</button>`).join('');
  const ask = q => { if (!q.trim()) return; aiSay('me', esc(q)); const t = document.createElement('div'); t.className = 'ai-m bot typing'; t.innerHTML = '<div class="ai-b"><i></i><i></i><i></i></div>'; $('#aiLog').appendChild(t); $('#aiLog').scrollTop = 1e6;
    setTimeout(() => { t.remove(); const r = aiAnswer(q); aiSay('bot', md(r.a), r.n); }, 420); };
  $$('#aiSg button').forEach(b => b.addEventListener('click', () => ask(b.textContent)));
  $('#aiF').addEventListener('submit', e => { e.preventDefault(); const q = $('#aiQ').value; $('#aiQ').value = ''; ask(q); });
  addEventListener('keydown', e => { if (e.key === 'Escape' && box.classList.contains('on')) close(); });
  aiSay('bot', `Здравствуйте${USER && USER.n ? ', ' + esc(USER.n.split(' ').slice(1, 3).join(' ') || USER.n) : ''}! Я подскажу цифры и статусы по проекту, объясню термины, открою нужный раздел, 3D-модель или выгрузку. Отвечаю только по материалам сайта.`);
}

function startApp() { zoomInit(); bgFx(); initMore(); init3D(); initAbbr(); shell(); route(); try { initAI(); } catch (e) { console.error(e); } try { xpInit(); } catch (e) { console.error(e); } }
gate();
