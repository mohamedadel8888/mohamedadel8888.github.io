/* MohamedAdel — the whole app. Vanilla JS, no libraries, no external fonts.
 *
 * The data file on the host is AES-GCM ciphertext. The password typed at the
 * gate is the only key: nothing in this file, or in index.html, opens it.
 */
'use strict';

var DATA_URL = 'data.enc.json';
var LS_PAYLOAD = 'ma.payload.v1';
var LS_CLOSED = 'ma.closed.v1';
var LS_LAST = 'ma.last.v1';

var DATA = null;
var PW = null;              // kept in memory only, so a refresh does not ask twice
var STALE_AT = null;        // set when the data came from cache
var CLOSED = loadClosed();

var MONTHS = ['يناير', 'فبراير', 'مارس', 'أبريل', 'مايو', 'يونيو', 'يوليو', 'أغسطس', 'سبتمبر', 'أكتوبر', 'نوفمبر', 'ديسمبر'];
var DAY = 86400000;

/* ---------------------------------------------------------------- helpers */
function $(id) { return document.getElementById(id); }
function el(tag, cls, html) {
  var n = document.createElement(tag);
  if (cls) n.className = cls;
  if (html != null) n.innerHTML = html;
  return n;
}
function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}
function fmtDate(ts) {
  var d = new Date(ts);
  return d.getDate() + ' ' + MONTHS[d.getMonth()];
}
function fmtDateTime(ts) {
  var d = new Date(ts);
  var h = d.getHours(), m = d.getMinutes();
  var ap = h < 12 ? 'ص' : 'م';
  var h12 = h % 12; if (h12 === 0) h12 = 12;
  return fmtDate(ts) + ' · ' + h12 + ':' + (m < 10 ? '0' : '') + m + ' ' + ap;
}
function plural(n, one, two, few, many) {
  if (n === 1) return one;
  if (n === 2) return two;
  if (n >= 3 && n <= 10) return n + ' ' + few;
  return n + ' ' + many;
}
function ago(ts) {
  var d = Date.now() - ts;
  if (d < 3600000) return 'من ' + plural(Math.max(1, Math.round(d / 60000)), 'دقيقة', 'دقيقتين', 'دقايق', 'دقيقة');
  if (d < DAY) return 'من ' + plural(Math.round(d / 3600000), 'ساعة', 'ساعتين', 'ساعات', 'ساعة');
  var n = Math.round(d / DAY);
  if (n === 1) return 'من يوم';
  if (n === 2) return 'من يومين';
  if (n >= 3 && n <= 10) return 'من ' + n + ' أيام';
  return 'من ' + n + ' يوم';
}
function days(ts) { return (Date.now() - ts) / DAY; }
function tryLS(fn, fallback) { try { return fn(); } catch (e) { return fallback; } }

function loadClosed() {
  return tryLS(function () { return JSON.parse(localStorage.getItem(LS_CLOSED) || '[]'); }, []) || [];
}
function saveClosed() {
  tryLS(function () { localStorage.setItem(LS_CLOSED, JSON.stringify(CLOSED)); });
}

/* ---------------------------------------------------------------- crypto */
function b64ToBytes(b64) {
  var s = atob(b64), a = new Uint8Array(s.length);
  for (var i = 0; i < s.length; i++) a[i] = s.charCodeAt(i);
  return a;
}

function deriveKey(pw, salt, iter) {
  var enc = new TextEncoder();
  return crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey']).then(function (base) {
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: salt, iterations: iter, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
    );
  });
}

function decryptEnvelope(env, pw) {
  var salt = b64ToBytes(env.salt), iv = b64ToBytes(env.iv), ct = b64ToBytes(env.ct);
  return deriveKey(pw, salt, env.iter).then(function (key) {
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, ct);
  }).then(function (buf) {
    return JSON.parse(new TextDecoder().decode(buf));
  });
}

/* Fetch the envelope. Network first; the service worker answers from its cache
 * when the network is gone and marks the response, so old data is never
 * presented as fresh. */
function loadEnvelope() {
  return fetch(DATA_URL, { cache: 'no-store' }).then(function (res) {
    if (!res.ok) throw new Error('http ' + res.status);
    var fromCache = res.headers.get('x-data-cache') === '1';
    return res.json().then(function (env) {
      tryLS(function () { localStorage.setItem(LS_PAYLOAD, JSON.stringify(env)); });
      return { env: env, fromCache: fromCache };
    });
  }).catch(function () {
    var raw = tryLS(function () { return localStorage.getItem(LS_PAYLOAD); }, null);
    return { env: raw ? JSON.parse(raw) : null, fromCache: true };
  });
}

/* ---------------------------------------------------------------- gate */
function gateError(msg) {
  var e = $('gate-err');
  e.textContent = msg;
  e.hidden = false;
}

function unlock() {
  $('gate').hidden = true;
  $('app').hidden = false;
  if (STALE_AT) {
    var s = $('stale');
    s.innerHTML = '';
    s.appendChild(document.createTextNode('دي بيانات قديمة من ' + fmtDateTime(STALE_AT) +
      ' — مفيش اتصال بالنت دلوقتي، والصفحة فتحت من الكاش.'));
    var again = el('button', 'ghost-btn', 'جرّب تحديث');
    again.type = 'button';
    again.style.margin = '8px 0 0';
    again.addEventListener('click', refreshData);
    s.appendChild(again);
    s.hidden = false;
  }
  renderAll();
}

function refreshData() {
  if (!PW) return;
  loadEnvelope().then(function (r) {
    if (!r.env || r.fromCache) { toast('لسه مفيش نت. البيانات المعروضة هي آخر نسخة محفوظة.'); return; }
    return decryptEnvelope(r.env, PW).then(function (data) {
      DATA = data;
      STALE_AT = null;
      $('stale').hidden = true;
      renderAll();
      toast('اتحدثت البيانات ✓');
    });
  }).catch(function () {
    toast('مقدرتش أجيب بيانات جديدة. اللي معروض لسه النسخة المحفوظة.');
  });
}

function onGateSubmit(ev) {
  ev.preventDefault();
  var pw = $('pw').value;
  if (!pw) return;
  var btn = $('gate-btn');
  $('gate-err').hidden = true;
  btn.disabled = true;
  btn.textContent = 'بفتح…';
  loadEnvelope().then(function (r) {
    if (!r.env) throw new Error('nodata');
    return decryptEnvelope(r.env, pw).then(function (data) {
      DATA = data;
      PW = pw;
      STALE_AT = r.fromCache ? data.generatedAt : null;
      tryLS(function () { localStorage.setItem(LS_LAST, String(Date.now())); });
      unlock();
    });
  }).catch(function (err) {
    if (err && err.message === 'nodata') {
      gateError('مفيش نت ومفيش نسخة محفوظة على الجهاز. افتح الصفحة مرة والنت شغال.');
    } else {
      gateError('كلمة السر مش مظبوطة. جرّب تاني.');
    }
    $('pw').select();
  }).then(function () {
    btn.disabled = false;
    btn.textContent = 'افتح';
  });
}

/* ---------------------------------------------------------------- derived numbers */
function projectById(id) {
  for (var i = 0; i < DATA.projects.length; i++) if (DATA.projects[i].id === id) return DATA.projects[i];
  return null;
}
function openTodos() {
  return DATA.todos.filter(function (t) { return t.status === 'open'; });
}
function isDone(t) { return CLOSED.indexOf(t.id) >= 0; }
function openLeft() { return openTodos().filter(function (t) { return !isDone(t); }); }
function inWindow(ts, win) { return ts && ts >= Date.now() - win; }

function weekStats() {
  var win = 7 * DAY, added = 0, closed = 0, dropped = 0;
  var perProject = {};
  function bump(id, n) { if (!id) return; perProject[id] = (perProject[id] || 0) + n; }
  DATA.todos.forEach(function (t) {
    if (inWindow(t.created, win)) { added++; bump(t.project, 1); }
    if (inWindow(t.closed, win)) { closed++; bump(t.project, 1); }
    if (inWindow(t.dropped, win)) { dropped++; bump(t.project, 1); }
  });
  var list = Object.keys(perProject).map(function (id) {
    return { project: projectById(id) || { ar: 'بدون مشروع', id: id }, n: perProject[id] };
  }).sort(function (a, b) { return b.n - a.n; });
  return { added: added, closed: closed, dropped: dropped, perProject: list, moved: list.length ? list[0] : null, projectsTouched: list.length };
}

function lastActivity(projectId) {
  var last = 0;
  DATA.todos.forEach(function (t) {
    if (t.project !== projectId) return;
    [t.created, t.closed, t.dropped, t.updated].forEach(function (ts) {
      if (ts && ts > last) last = ts;
    });
  });
  return last || null;
}
function followCount(projectId) {
  return DATA.followups.filter(function (f) { return f.project === projectId; }).length;
}
var STATUS_ORDER = { active: 0, waiting: 1, paused: 2, done: 3 };

function smartTasks() {
  return openLeft().map(function (t) {
    var age = days(t.updated || t.created);
    var score = age * 2;
    var chips = [];
    if (t.owner === 'user') { score += 14; chips.push(['chip-me', 'مستنية ردك']); }
    if (t.owner === 'world') { score += 6; chips.push(['chip', 'مستنية حاجة من برا']); }
    if (t.owner === 'agent') { chips.push(['chip', 'إنسِتنت شغال عليها']); }
    if (age >= 7) { score += 10; chips.push(['chip-warn', 'ساكتة ' + Math.round(age) + ' يوم']); }
    else if (age >= 3) { chips.push(['chip', 'ساكتة ' + Math.round(age) + ' يوم']); }
    var p = projectById(t.project);
    if (p) chips.unshift(['chip-proj', p.ar]);
    return { t: t, score: score, chips: chips, age: age };
  }).sort(function (a, b) { return b.score - a.score; });
}

function forgetList() {
  var out = [];
  openLeft().forEach(function (t) {
    var age = days(t.updated || t.created);
    if (age >= 5) out.push({ kind: 'task', text: t.title, at: t.updated || t.created, age: age, project: t.project, id: t.id });
  });
  DATA.followups.forEach(function (f) {
    var at = new Date(f.since).getTime();
    var age = days(at);
    if (age >= 3) out.push({ kind: 'follow', text: f.text, at: at, age: age, project: f.project });
  });
  return out.sort(function (a, b) { return b.age - a.age; });
}

/* ---------------------------------------------------------------- render */
function renderAll() {
  $('updated').textContent = 'آخر تحديث: ' + fmtDateTime(DATA.generatedAt);
  renderOverview();
  renderTasks();
  renderProjects();
  renderFollow();
  renderWeek();
}

function statTile(value, label, small, tone) {
  var n = el('div', 'stat');
  if (tone) n.setAttribute('data-tone', tone);
  n.innerHTML = '<b>' + esc(value) + '</b><span>' + esc(label) + '</span>' + (small ? '<small>' + esc(small) + '</small>' : '');
  return n;
}

function taskRow(item) {
  var t = item.t;
  var row = el('div', 'task' + (isDone(t) ? ' is-done' : ''));
  var main = el('div', 'task-main');
  main.appendChild(el('div', 'task-title', esc(t.title)));
  var chips = el('div', 'chips');
  item.chips.forEach(function (c) {
    chips.appendChild(el('span', 'chip ' + c[0], esc(c[1])));
  });
  main.appendChild(chips);
  row.appendChild(main);
  var btn = el('button', 'done-btn', isDone(t) ? '✓' : '');
  btn.type = 'button';
  btn.setAttribute('aria-label', 'اقفل المهمة');
  btn.addEventListener('click', function () { closeTask(t.id); });
  row.appendChild(btn);
  return row;
}

function renderOverview() {
  var v = $('v-overview');
  v.innerHTML = '';
  var active = DATA.projects.filter(function (p) { return p.status === 'active'; });
  var left = openLeft();
  var mine = left.filter(function (t) { return t.owner === 'user'; });
  var w = weekStats();
  var fu = DATA.followups.length;
  var oldestFu = DATA.followups.reduce(function (m, f) {
    var a = days(new Date(f.since).getTime());
    return a > m ? a : m;
  }, 0);

  var stats = el('div', 'stats');
  stats.appendChild(statTile(active.length, 'مشاريع شغالة', 'من أصل ' + DATA.projects.length + ' مشروع', 'green'));
  stats.appendChild(statTile(left.length, 'مهام مفتوحة', mine.length + ' منها مستنياك · شاملة شغل قديم', 'cyan'));
  stats.appendChild(statTile(fu, 'متابعات مستنية ردك', 'أقدمها ' + Math.round(oldestFu) + ' يوم', 'amber'));
  stats.appendChild(statTile(w.added + w.closed + w.dropped, 'حركة في ٧ أيام',
    'اتضافت ' + w.added + ' · اتقفلت ' + w.closed + ' · اتلغت ' + w.dropped, 'violet'));
  v.appendChild(stats);

  var h = el('div', 'h2', 'أولوية النهاردة<span>محسوبة من عمر المهمة وصاحبها</span>');
  v.appendChild(h);
  var tasks = el('div', 'tasks cols');
  smartTasks().slice(0, 3).forEach(function (it) { tasks.appendChild(taskRow(it)); });
  v.appendChild(tasks);

  var h2 = el('div', 'h2', 'المشاريع اللي فيها شغل مفتوح<span>' + active.length + ' شغال</span>');
  v.appendChild(h2);
  var strip = el('div', 'list cols');
  DATA.projects.filter(function (p) { return p.status === 'active' || p.status === 'waiting'; })
    .slice(0, 6)
    .forEach(function (p) {
      var count = left.filter(function (t) { return t.project === p.id; }).length;
      var row = el('div', 'item');
      row.innerHTML = '<p><b>' + esc(p.ar) + '</b></p><div class="meta">' +
        '<span class="chip ' + (p.status === 'waiting' ? 'chip-warn' : 'chip-proj') + '">' +
        (p.status === 'waiting' ? 'مستني حد' : 'شغال') + '</span>' +
        '<span class="chip">' + count + ' مهمة مفتوحة</span>' +
        '</div>';
      strip.appendChild(row);
    });
  v.appendChild(strip);
}

var taskTab = 'smart';
function renderTasks() {
  var v = $('v-tasks');
  v.innerHTML = '';
  var seg = el('div', 'seg');
  [['smart', 'المهام الذكية'], ['forget', 'حاجات ممكن أنساها']].forEach(function (pair) {
    var b = el('button', taskTab === pair[0] ? 'is-on' : '', pair[1]);
    b.type = 'button';
    b.addEventListener('click', function () { taskTab = pair[0]; renderTasks(); });
    seg.appendChild(b);
  });
  v.appendChild(seg);

  if (taskTab === 'smart') {
    var list = el('div', 'tasks cols');
    smartTasks().forEach(function (it) { list.appendChild(taskRow(it)); });
    v.appendChild(list);
    v.appendChild(el('p', 'gate-note', 'الإغلاق هنا بيتحفظ على الجهاز ده بس، وبيطلع حلقة الاحتفال. عشان المهمة تتقفل في النظام، قول لإنسِتنت «اقفل المهمة دي».'));
  } else {
    var items = forgetList();
    var h = el('div', 'h2', 'مهام ومتابعات ساكتة<span>' + items.length + '</span>');
    v.appendChild(h);
    var box = el('div', 'list cols');
    if (!items.length) box.appendChild(el('div', 'item', '<p>مفيش حاجة ساكتة. كل حاجة اتحركت في آخر أيام.</p>'));
    items.forEach(function (it) {
      var p = projectById(it.project);
      var row = el('div', 'item');
      row.innerHTML = '<p>' + esc(it.text) + '</p><div class="meta">' +
        (p ? '<span class="chip chip-proj">' + esc(p.ar) + '</span>' : '') +
        '<span class="chip chip-warn">ساكتة ' + Math.round(it.age) + ' يوم</span>' +
        '<span class="chip">' + (it.kind === 'task' ? 'مهمة' : 'متابعة') + '</span>' +
        '</div>';
      box.appendChild(row);
    });
    v.appendChild(box);
  }
}

var projTab = 'cards';
function renderProjects() {
  var v = $('v-projects');
  v.innerHTML = '';
  var seg = el('div', 'seg');
  [['cards', 'كروت'], ['kanban', 'كانبان']].forEach(function (pair) {
    var b = el('button', projTab === pair[0] ? 'is-on' : '', pair[1]);
    b.type = 'button';
    b.addEventListener('click', function () { projTab = pair[0]; renderProjects(); });
    seg.appendChild(b);
  });
  v.appendChild(seg);

  var left = openLeft();

  if (projTab === 'cards') {
    var grid = el('div', 'projects');
    DATA.projects.slice().sort(function (a, b) {
      var d = STATUS_ORDER[a.status] - STATUS_ORDER[b.status];
      if (d) return d;
      return left.filter(function (t) { return t.project === b.id; }).length -
             left.filter(function (t) { return t.project === a.id; }).length;
    }).forEach(function (p) {
      var count = left.filter(function (t) { return t.project === p.id; }).length;
      var last = lastActivity(p.id);
      var fus = followCount(p.id);
      var meta = '<span>' + count + ' مهمة مفتوحة</span>' +
        (fus ? '<span>' + fus + ' متابعة مستنية</span>' : '') +
        (last ? '<span>آخر حركة ' + ago(last) + '</span>' : '');
      var card = el('div', 'pcard');
      card.setAttribute('data-tone', p.tone || 'cyan');
      var statusAr = { active: 'شغال', waiting: 'مستني حد', paused: 'واقف', done: 'خلص' }[p.status] || p.status;
      card.innerHTML =
        '<div class="pcard-top"><div><h3 class="pname">' + esc(p.ar) + '</h3><p class="pen">' + esc(p.en) + '</p></div>' +
        '<span class="pstatus" data-s="' + esc(p.status) + '">' + statusAr + '</span></div>' +
        (p.next ? '<p class="pnext"><b>التالي:</b> ' + esc(p.next) + '</p>' : '') +
        '<div class="pmeta">' + meta + '</div>';
      grid.appendChild(card);
    });
    v.appendChild(grid);
  } else {
    var cols = [['active', 'شغال'], ['waiting', 'مستني حد'], ['paused', 'واقف'], ['done', 'خلص']];
    var kb = el('div', 'kanban');
    cols.forEach(function (c) {
      var items = DATA.projects.filter(function (p) { return p.status === c[0]; });
      var col = el('div', 'col');
      col.appendChild(el('div', 'col-h', '<span>' + c[1] + '</span><i>' + items.length + '</i>'));
      items.forEach(function (p) {
        var count = left.filter(function (t) { return t.project === p.id; }).length;
        col.appendChild(el('div', 'kcard', '<h4>' + esc(p.ar) + '</h4><p>' +
          (p.next ? esc(p.next) : (count ? count + ' مهمة مفتوحة' : 'مفيش شغل مفتوح')) + '</p>'));
      });
      kb.appendChild(col);
    });
    v.appendChild(kb);
  }
}

var followTab = 'follow';
function renderFollow() {
  var v = $('v-follow');
  v.innerHTML = '';
  var seg = el('div', 'seg');
  [['follow', 'متابعات'], ['ideas', 'أفكار']].forEach(function (pair) {
    var b = el('button', followTab === pair[0] ? 'is-on' : '', pair[1]);
    b.type = 'button';
    b.addEventListener('click', function () { followTab = pair[0]; renderFollow(); });
    seg.appendChild(b);
  });
  v.appendChild(seg);

  var box = el('div', 'list cols');
  if (followTab === 'follow') {
    v.appendChild(el('div', 'h2', 'مستنية حاجة منك<span>' + DATA.followups.length + '</span>'));
    DATA.followups.slice().sort(function (a, b) {
      return new Date(a.since) - new Date(b.since);
    }).forEach(function (f) {
      var p = projectById(f.project);
      var row = el('div', 'item');
      row.innerHTML = '<p>' + esc(f.text) + '</p><div class="meta">' +
        (p ? '<span class="chip chip-proj">' + esc(p.ar) + '</span>' : '') +
        '<span class="chip chip-warn">' + ago(new Date(f.since).getTime()) + '</span></div>';
      box.appendChild(row);
    });
  } else {
    v.appendChild(el('div', 'h2', 'أفكار مسجّلة<span>' + DATA.ideas.length + '</span>'));
    DATA.ideas.forEach(function (i) {
      var p = projectById(i.project);
      var row = el('div', 'item');
      row.innerHTML = '<p>' + esc(i.text) + '</p><div class="meta">' +
        (p ? '<span class="chip chip-proj">' + esc(p.ar) + '</span>' : '') +
        '<span class="chip">' + fmtDate(new Date(i.since).getTime()) + '</span></div>';
      box.appendChild(row);
    });
  }
  v.appendChild(box);
}

var weekTab = 'week';
function renderWeek() {
  var v = $('v-week');
  v.innerHTML = '';
  var seg = el('div', 'seg');
  [['week', 'آخر ٧ أيام'], ['log', 'سجل النشاط']].forEach(function (pair) {
    var b = el('button', weekTab === pair[0] ? 'is-on' : '', pair[1]);
    b.type = 'button';
    b.addEventListener('click', function () { weekTab = pair[0]; renderWeek(); });
    seg.appendChild(b);
  });
  v.appendChild(seg);

  var w = weekStats();
  if (weekTab === 'week') {
    var stats = el('div', 'stats');
    stats.appendChild(statTile(w.added, 'مهام اتضافت', 'آخر ٧ أيام', 'cyan'));
    stats.appendChild(statTile(w.closed, 'مهام اتقفلت', 'آخر ٧ أيام', 'green'));
    stats.appendChild(statTile(w.dropped, 'اتلغت أو اتشالت', 'آخر ٧ أيام', 'amber'));
    stats.appendChild(statTile(w.projectsTouched, 'مشاريع اتحركت', 'فيها أي حركة', 'violet'));
    v.appendChild(stats);

    v.appendChild(el('div', 'h2', 'الحركة لكل مشروع<span>مهام اتضافت أو اتقفلت أو اتلغت في ٧ أيام</span>'));
    var bars = el('div', 'wkbars');
    var max = w.perProject.length ? w.perProject[0].n : 1;
    w.perProject.slice(0, 8).forEach(function (p) {
      var row = el('div', 'wkbar');
      row.innerHTML = '<div class="lbl"><span>' + esc(p.project.ar) + '</span><span>' + p.n + '</span></div>' +
        '<div class="track"><div class="fill" style="width:' + Math.max(6, Math.round(p.n / max * 100)) + '%"></div></div>';
      bars.appendChild(row);
    });
    v.appendChild(bars);

    if (w.moved) {
      v.appendChild(el('div', 'moved', '<b>' + esc(w.moved.project.ar) + '</b><span>المشروع اللي اتحرك أكتر: ' +
        w.moved.n + ' حركة في ٧ أيام</span>'));
    }

    var btn = el('button', 'cardbtn', 'كارت الأسبوع 1080×1350');
    btn.type = 'button';
    btn.addEventListener('click', openWeekCard);
    v.appendChild(btn);
    v.appendChild(el('p', 'gate-note', 'الكارت بيتولد من نفس الأرقام اللي فوق، من غير أي أسماء مهام.'));
  } else {
    v.appendChild(el('div', 'h2', 'آخر الأحداث<span>' + DATA.activity.length + ' في ١٤ يوم</span>'));
    var log = el('div', 'log');
    var kindAr = { created: 'اتضافت', closed: 'اتقفلت', dropped: 'اتلغت', update: 'اتحركت' };
    DATA.activity.forEach(function (a) {
      var p = projectById(a.project);
      var row = el('div', 'logitem');
      row.innerHTML = '<span class="logdot" data-k="' + esc(a.kind) + '"></span><div class="t"><p>' +
        esc(a.text) + '</p><span>' + (kindAr[a.kind] || a.kind) +
        (p ? ' · ' + esc(p.ar) : '') + ' · ' + fmtDateTime(a.at) + '</span></div>';
      log.appendChild(row);
    });
    v.appendChild(log);
  }
}

/* ---------------------------------------------------------------- closing a task */
function closeTask(id) {
  if (CLOSED.indexOf(id) >= 0) {
    CLOSED = CLOSED.filter(function (x) { return x !== id; });
    saveClosed();
    renderAll();
    return;
  }
  CLOSED.push(id);
  saveClosed();
  celebrate();
  renderAll();
  toast('اتقفلت على الجهاز ده ✓ — عشان تتقفل في النظام، قول لإنسِتنت «اقفل المهمة».');
}

var toastTimer = null;
function toast(msg) {
  var t = $('toast');
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(function () { t.hidden = true; }, 6000);
}

function celebrate() {
  var c = $('celebrate');
  c.hidden = false;
  setTimeout(function () { c.hidden = true; }, 1150);
}

/* ---------------------------------------------------------------- week card 1080x1350 */
function openWeekCard() {
  var modal = el('div', 'modal');
  var inner = el('div', 'modal-inner');
  var canvas = document.createElement('canvas');
  canvas.width = 1080; canvas.height = 1350;
  inner.appendChild(canvas);
  var actions = el('div', 'modal-actions');
  var dl = el('button', 'btn-primary', 'نزّل الصورة');
  dl.type = 'button';
  dl.addEventListener('click', function () {
    var a = document.createElement('a');
    a.download = 'mohamedadel-week-' + new Date().toISOString().slice(0, 10) + '.png';
    a.href = canvas.toDataURL('image/png');
    a.click();
  });
  var cl = el('button', 'ghost-btn', 'اقفل');
  cl.type = 'button';
  cl.style.padding = '13px';
  cl.addEventListener('click', function () { modal.remove(); });
  actions.appendChild(dl); actions.appendChild(cl);
  inner.appendChild(actions);
  modal.appendChild(inner);
  document.body.appendChild(modal);
  drawWeekCard(canvas);
}

function drawWeekCard(canvas) {
  var ctx = canvas.getContext('2d');
  var W = canvas.width, H = canvas.height;
  var w = weekStats();
  var openAll = openTodos().length;

  // ground
  var g = ctx.createLinearGradient(0, 0, W, H);
  g.addColorStop(0, '#0A1020');
  g.addColorStop(0.55, '#0B1226');
  g.addColorStop(1, '#12091F');
  ctx.fillStyle = g;
  ctx.fillRect(0, 0, W, H);

  // glow
  var rg = ctx.createRadialGradient(W * 0.85, 0, 0, W * 0.85, 0, W * 0.9);
  rg.addColorStop(0, 'rgba(34,211,238,0.16)');
  rg.addColorStop(1, 'rgba(34,211,238,0)');
  ctx.fillStyle = rg;
  ctx.fillRect(0, 0, W, H);
  var rg2 = ctx.createRadialGradient(0, H, 0, 0, H, W * 0.8);
  rg2.addColorStop(0, 'rgba(168,85,247,0.18)');
  rg2.addColorStop(1, 'rgba(168,85,247,0)');
  ctx.fillStyle = rg2;
  ctx.fillRect(0, 0, W, H);

  var F = '"Noto Sans Arabic", system-ui, "Segoe UI", Tahoma, Arial, sans-serif';
  ctx.direction = 'rtl';
  ctx.textAlign = 'right';
  ctx.textBaseline = 'alphabetic';

  // header
  ctx.fillStyle = '#22D3EE';
  ctx.font = '700 46px ' + F;
  ctx.fillText('MohamedAdel', W - 88, 118);
  ctx.fillStyle = 'rgba(233,239,250,0.55)';
  ctx.font = '400 30px ' + F;
  ctx.fillText('حصيلة الأسبوع', W - 88, 168);

  var from = fmtDate(Date.now() - 7 * DAY), to = fmtDate(Date.now());
  ctx.textAlign = 'left';
  ctx.fillText(from + ' — ' + to, 88, 118);

  // top accent line
  var lg = ctx.createLinearGradient(W - 88, 0, 88, 0);
  lg.addColorStop(0, '#22D3EE'); lg.addColorStop(1, '#A855F7');
  ctx.fillStyle = lg;
  ctx.fillRect(88, 205, W - 176, 5);

  // the three numbers, label under each
  var blocks = [
    { n: w.added, label: 'مهام اتضافت', note: null },
    { n: w.closed, label: 'مهام اتقفلت', note: null },
    { n: openAll, label: 'لسه مفتوحة', note: 'شامل شغل قديم' }
  ];
  var colW = (W - 176) / 3;
  ctx.textAlign = 'center';
  blocks.forEach(function (b, i) {
    var cx = W - 88 - colW * i - colW / 2;
    ctx.fillStyle = i === 2 ? '#FBBF24' : '#E9EFFA';
    ctx.font = '800 132px ' + F;
    ctx.fillText(String(b.n), cx, 400);
    ctx.fillStyle = 'rgba(233,239,250,0.82)';
    ctx.font = '600 34px ' + F;
    ctx.fillText(b.label, cx, 462);
    if (b.note) {
      ctx.fillStyle = 'rgba(251,191,36,0.85)';
      ctx.font = '400 24px ' + F;
      ctx.fillText(b.note, cx, 500);
    }
  });

  // top projects
  ctx.textAlign = 'right';
  ctx.fillStyle = 'rgba(233,239,250,0.55)';
  ctx.font = '600 30px ' + F;
  ctx.fillText('أعلى المشاريع حركة', W - 88, 600);

  var top = w.perProject.slice(0, 4);
  var max = top.length ? top[0].n : 1;
  var y = 648;
  top.forEach(function (p) {
    ctx.textAlign = 'right';
    ctx.fillStyle = '#E9EFFA';
    ctx.font = '600 36px ' + F;
    ctx.fillText(p.project.ar, W - 88, y + 34);
    ctx.textAlign = 'left';
    ctx.fillStyle = '#22D3EE';
    ctx.font = '700 40px ' + F;
    ctx.fillText(String(p.n), 88, y + 34);
    // track
    ctx.fillStyle = 'rgba(255,255,255,0.08)';
    ctx.fillRect(88, y + 52, W - 176, 12);
    var bg = ctx.createLinearGradient(W - 88, 0, 88, 0);
    bg.addColorStop(0, '#22D3EE'); bg.addColorStop(1, '#A855F7');
    ctx.fillStyle = bg;
    var bw = Math.max(40, Math.round(p.n / max * (W - 176)));
    ctx.fillRect(W - 88 - bw, y + 52, bw, 12);
    y += 116;
  });

  // moved most
  if (w.moved) {
    var boxY = 1170;
    ctx.fillStyle = 'rgba(52,211,153,0.10)';
    ctx.fillRect(88, boxY - 62, W - 176, 104);
    ctx.fillStyle = 'rgba(52,211,153,0.9)';
    ctx.fillRect(W - 96, boxY - 62, 8, 104);
    ctx.textAlign = 'right';
    ctx.fillStyle = '#6EE7B7';
    ctx.font = '700 32px ' + F;
    ctx.fillText('المشروع اللي اتحرك أكتر', W - 120, boxY - 20);
    ctx.fillStyle = '#E9EFFA';
    ctx.font = '700 40px ' + F;
    ctx.fillText(w.moved.project.ar + ' · ' + w.moved.n + ' حركة', W - 120, boxY + 26);
  }

  // footer
  ctx.textAlign = 'center';
  ctx.fillStyle = 'rgba(233,239,250,0.35)';
  ctx.font = '400 24px ' + F;
  ctx.fillText('كل رقم محسوب من البيانات نفسها · ' + fmtDateTime(DATA.generatedAt), W / 2, H - 58);
}

/* ---------------------------------------------------------------- nav */
function showView(name) {
  ['overview', 'tasks', 'projects', 'follow', 'week'].forEach(function (v) {
    var node = $('v-' + v);
    if (!node) return;
    var on = v === name;
    node.hidden = !on;
    if (on) {
      node.setAttribute('data-anim', '1');
      setTimeout(function () { node.removeAttribute('data-anim'); }, 700);
    }
  });
  Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (b) {
    b.classList.toggle('is-on', b.getAttribute('data-view') === name);
  });
  if (location.hash !== '#' + name) history.replaceState(null, '', '#' + name);
}

function init() {
  $('gate-form').addEventListener('submit', onGateSubmit);
  Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (b) {
    b.addEventListener('click', function () { showView(b.getAttribute('data-view')); });
  });
  $('lock').addEventListener('click', function () {
    DATA = null; PW = null;
    $('app').hidden = true;
    $('gate').hidden = false;
    $('pw').value = '';
    $('pw').focus();
  });

  var start = (location.hash || '#overview').slice(1);
  if (['overview', 'tasks', 'projects', 'follow', 'week'].indexOf(start) < 0) start = 'overview';
  window.__startView = start;
  setTimeout(function () { $('pw').focus(); }, 60);
}

document.addEventListener('DOMContentLoaded', init);

/* showView is used after unlock too: keep the hash the user arrived on */
var _unlock = unlock;
unlock = function () {
  _unlock();
  showView(window.__startView || 'overview');
};
