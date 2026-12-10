"""Plain HTML + vanilla JS pages. No page here reads the database: every page calls /api/*."""

CSS = r'''
:root{--ink:#1b2433;--paper:#f3f5f7;--card:#fff;--line:#d5dbe3;--mute:#667085;--seal:#b3261e;
--ok:#1f7a4d;--wax:#a8650d;--accent:#243b6b;--band:#1b2433}
@media (prefers-color-scheme: dark){:root{--ink:#e6eaf0;--paper:#12161d;--card:#1a202a;--line:#2d3644;
--mute:#98a2b3;--seal:#ff8a80;--ok:#5fd39a;--wax:#f2b05e;--accent:#9db7f5;--band:#0b0e13}}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;
display:grid;grid-template-columns:230px 1fr;min-height:100vh}
aside{background:var(--band);color:#e6eaf0;padding:20px 14px;display:flex;flex-direction:column;gap:6px;position:sticky;top:0;height:100vh}
.brand{font:700 19px Georgia,"Times New Roman",serif;padding:0 8px 4px}
.brand small{display:block;font:12px system-ui;color:#98a2b3;font-weight:400}
aside nav{display:flex;flex-direction:column;gap:2px;margin-top:14px}
aside nav a{color:#c7cfdb;text-decoration:none;padding:8px 10px;border-radius:6px}
aside nav a:hover{background:#ffffff14}
aside nav a.on{background:#ffffff22;color:#fff;font-weight:600}
#who{margin-top:auto;font-size:13px;color:#98a2b3;padding:8px}
#who b{color:#fff}
main{padding:26px 34px;max-width:1180px;width:100%}
h1{font:700 27px Georgia,"Times New Roman",serif;margin:0 0 18px}
h2{font:600 17px system-ui;margin:26px 0 10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px 18px;margin-bottom:16px}
.row{display:flex;gap:16px;flex-wrap:wrap}.row>*{flex:1 1 220px}
table{border-collapse:collapse;width:100%;background:var(--card);border:1px solid var(--line);font-size:14px}
th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{font-weight:600;color:var(--mute);font-size:13px;background:color-mix(in srgb,var(--card) 92%,var(--ink))}
.tw{overflow-x:auto}
.pill{display:inline-block;padding:1px 9px;border-radius:99px;font-size:12.5px;font-weight:600;border:1px solid currentColor}
.p-ok,.p-online,.p-active,.p-closed{color:var(--ok)}
.p-fail,.p-denied,.p-suspended,.p-open{color:var(--seal)}
.p-offline,.p-investigating{color:var(--wax)}
.stat{font:700 30px Georgia,serif;line-height:1.1}.lbl{color:var(--mute);font-size:13px}
.countdown{background:var(--band);color:#fff;border-radius:8px;padding:20px 24px;margin-bottom:16px}
.countdown .t{font:700 44px/1.1 ui-monospace,"SF Mono",Menlo,Consolas,monospace;font-variant-numeric:tabular-nums;letter-spacing:1px}
.countdown .s{color:#b8c2d3}
.bar{height:8px;background:#ffffff30;border-radius:4px;margin-top:10px;overflow:hidden}.bar i{display:block;height:100%;background:#7fe0ac}
label{display:block;font-size:13px;color:var(--mute);margin:10px 0 3px}
input,select,textarea,button{font:inherit;color:var(--ink)}
input,select,textarea{width:100%;padding:8px 10px;border:1px solid var(--line);border-radius:6px;background:var(--card)}
textarea{min-height:90px}
button{padding:8px 14px;border-radius:6px;border:1px solid var(--accent);background:var(--accent);color:#fff;cursor:pointer;font-weight:600}
@media (prefers-color-scheme: dark){button{color:#10151d}}
button.ghost{background:transparent;color:var(--accent)}button.danger{background:var(--seal);border-color:var(--seal)}
button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,a:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
button:disabled{opacity:.5;cursor:not-allowed}
.inline{display:flex;gap:8px;align-items:end;flex-wrap:wrap}.inline>div{flex:1 1 160px}
#msg{margin:0 0 14px;padding:10px 14px;border-radius:6px;display:none;border:1px solid}
#msg.err{display:block;color:var(--seal);border-color:var(--seal)}#msg.ok{display:block;color:var(--ok);border-color:var(--ok)}
pre{background:var(--band);color:#e6eaf0;padding:12px;border-radius:6px;overflow:auto;white-space:pre-wrap}
code,.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px}
.muted{color:var(--mute)}.feed td{font-size:13px}
@media (max-width:800px){body{grid-template-columns:1fr}aside{position:static;height:auto}main{padding:18px}}
'''

COMMON_JS = r'''
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt = ts => ts ? new Date(ts * 1000).toLocaleString() : '\u2014';
const pill = s => `<span class="pill p-${esc(s)}">${esc(s)}</span>`;
function say(text, ok){ const m = document.getElementById('msg'); if(!m) return;
  m.className = text ? (ok ? 'ok' : 'err') : ''; m.textContent = text || ''; }
async function api(path, opts = {}) {
  const o = {method: opts.method || 'GET', credentials: 'same-origin',
             headers: {'X-Requested-With': 'securepaper'}};
  if (opts.body !== undefined) { o.body = JSON.stringify(opts.body); o.headers['Content-Type'] = 'application/json'; }
  const r = await fetch(path, o);
  let data = null; try { data = await r.json(); } catch (e) {}
  if (r.status === 401 && !path.startsWith('/api/auth/')) { location.href = '/login'; return new Promise(() => {}); }
  if (!r.ok) {
    let d = data && data.detail; if (d && typeof d !== 'string') d = JSON.stringify(d);
    const err = new Error(d || r.statusText); err.status = r.status; throw err;
  }
  return data;
}
const NAV = [
  ['/', 'Overview', ['central_admin','trustee','investigator']],
  ['/centres', 'Centres', ['central_admin','trustee','investigator','centre_admin']],
  ['/papers', 'Papers & setters', ['central_admin','trustee','setter']],
  ['/release', 'Release control', ['central_admin','trustee','centre_admin']],
  ['/audit', 'Audit log', ['central_admin','trustee','investigator']],
  ['/investigations', 'Leak investigations', ['central_admin','investigator']],
  ['/backups', 'Backups', ['central_admin']],
];
let ME = null;
async function boot(main) {
  try { ME = await api('/api/auth/me'); } catch (e) { location.href = '/login'; return; }
  document.getElementById('nav').innerHTML = NAV.filter(n => n[2].includes(ME.role))
    .map(n => `<a href="${n[0]}" class="${location.pathname === n[0] ? 'on' : ''}">${n[1]}</a>`).join('');
  document.getElementById('who').innerHTML = `Signed in as <b>${esc(ME.username)}</b><br>${esc(ME.role)}` +
    `${ME.centre_code ? ' \u00b7 ' + esc(ME.centre_code) : ''}<br><button class="ghost" id="lo" style="margin-top:8px;color:#fff;border-color:#98a2b3">Sign out</button>`;
  document.getElementById('lo').onclick = async () => { try { await api('/api/auth/logout', {method: 'POST'}); } catch (e) {} location.href = '/login'; };
  const page = NAV.find(n => n[0] === location.pathname);
  if (page && !page[2].includes(ME.role)) {
    document.getElementById('content').innerHTML = `<div class="card">Your role (<b>${esc(ME.role)}</b>) has no access to this page.</div>`;
    return;
  }
  try { await main(); } catch (e) { say(e.message, false); }
}
const secsText = s => { s = Math.max(0, Math.floor(s)); const d = Math.floor(s/86400), h = Math.floor(s%86400/3600),
  m = Math.floor(s%3600/60), x = s%60; const p = n => String(n).padStart(2,'0');
  return (d ? d + 'd ' : '') + p(h) + ':' + p(m) + ':' + p(x); };
'''

OVERVIEW_BODY = '''
<div id="cd" class="countdown"><div class="s">Next release</div><div class="t">--:--:--</div></div>
<div class="row" id="cards"></div>
<h2>Centre status</h2>
<div class="tw"><table><thead><tr><th>Code</th><th>Centre</th><th>City</th><th>Status</th><th>Last heartbeat</th><th>Next paper released</th></tr></thead>
<tbody id="ct"></tbody></table></div>
<h2>Audit feed</h2>
<div class="tw"><table class="feed"><thead><tr><th>Time</th><th>Event</th><th>Actor</th><th>Role</th><th>Outcome</th></tr></thead>
<tbody id="feed"></tbody></table></div>
'''
OVERVIEW_JS = r'''
let nr = null;
function tick(){
  const el = document.getElementById('cd');
  if(!nr){ el.innerHTML = '<div class="s">Next release</div><div class="t">No pending release</div>'; return; }
  const left = nr.release_at - Date.now()/1000;
  const pct = Math.min(100, nr.approvals / nr.threshold * 100);
  el.innerHTML = `<div class="s">${esc(nr.title)} \u2014 releases ${fmt(nr.release_at)}</div>` +
    `<div class="t">${left > 0 ? secsText(left) : 'RELEASE WINDOW OPEN'}</div>` +
    `<div class="s">Trustee approvals: ${nr.approvals} of ${nr.threshold}${nr.approvals >= nr.threshold ? ' \u2014 threshold met' : ''}</div>` +
    `<div class="bar"><i style="width:${pct}%"></i></div>`;
}
async function load(){
  const o = await api('/api/overview');
  nr = o.next_release; tick();
  document.getElementById('cards').innerHTML =
    `<div class="card"><div class="stat">${o.counts.online}</div><div class="lbl">centres online</div></div>` +
    `<div class="card"><div class="stat">${o.counts.offline}</div><div class="lbl">centres offline</div></div>` +
    `<div class="card"><div class="stat">${o.counts.suspended}</div><div class="lbl">centres suspended</div></div>` +
    `<div class="card"><div class="stat">${o.open_investigations}</div><div class="lbl">open leak investigations</div></div>`;
  document.getElementById('ct').innerHTML = o.centres.map(c => `<tr><td class="mono">${esc(c.code)}</td><td>${esc(c.name)}</td>
    <td>${esc(c.city)}</td><td>${pill(c.state)}</td><td>${fmt(c.last_heartbeat)}</td>
    <td>${c.released === null ? '\u2014' : (c.released ? pill('active').replace('active','released') : '<span class="muted">pending</span>')}</td></tr>`).join('');
  try {
    const a = await api('/api/audit?limit=15');
    document.getElementById('feed').innerHTML = a.map(r => `<tr><td>${fmt(r.ts)}</td><td class="mono">${esc(r.event)}</td>
      <td>${esc(r.actor)}</td><td>${esc(r.role)}</td><td>${pill(r.outcome)}</td></tr>`).join('');
  } catch(e) {}
}
boot(async () => { await load(); setInterval(tick, 1000); setInterval(() => load().catch(()=>{}), 10000); });
'''

CENTRES_BODY = '''
<div class="tw"><table><thead><tr><th>Code</th><th>Name</th><th>City</th><th>Status</th><th>Last heartbeat</th><th id="actH"></th></tr></thead>
<tbody id="ct"></tbody></table></div>
<div id="newBox" style="display:none"><h2>Register a centre</h2><div class="card">
<div class="inline"><div><label>Code</label><input id="code" placeholder="CHN-01"></div>
<div><label>Name</label><input id="name" placeholder="Chennai South Centre"></div>
<div><label>City</label><input id="city"></div><button id="add">Register centre</button></div>
<pre id="keyOut" style="display:none"></pre></div></div>
'''
CENTRES_JS = r'''
async function load(){
  const rows = await api('/api/centres'); const admin = ME.role === 'central_admin';
  if (admin) document.getElementById('actH').textContent = 'Action';
  document.getElementById('ct').innerHTML = rows.map(c => `<tr><td class="mono">${esc(c.code)}</td><td>${esc(c.name)}</td>
    <td>${esc(c.city)}</td><td>${pill(c.state)}</td><td>${fmt(c.last_heartbeat)}</td>
    <td>${admin ? `<button class="${c.status === 'active' ? 'danger' : 'ghost'}" data-id="${c.id}" data-to="${c.status === 'active' ? 'suspended' : 'active'}">${c.status === 'active' ? 'Suspend' : 'Reactivate'}</button>` : ''}</td></tr>`).join('');
  document.querySelectorAll('button[data-id]').forEach(b => b.onclick = async () => {
    try { await api(`/api/centres/${b.dataset.id}/status`, {method:'POST', body:{status:b.dataset.to}}); say('Centre status updated', true); load(); }
    catch(e){ say(e.message, false); } });
}
boot(async () => {
  await load();
  if (ME.role === 'central_admin') {
    document.getElementById('newBox').style.display = '';
    document.getElementById('add').onclick = async () => {
      try {
        const r = await api('/api/centres', {method:'POST', body:{code:code.value.trim(), name:name.value.trim(), city:city.value.trim()}});
        const k = document.getElementById('keyOut'); k.style.display = ''; k.textContent = `Centre ${r.code} registered.\nCentre key (shown once): ${r.centre_key}`;
        say('Centre registered', true); load();
      } catch(e){ say(e.message, false); } };
  }
});
'''

PAPERS_BODY = '''
<div id="setterBox" style="display:none"><div class="card"><h2 style="margin-top:0">New paper</h2>
<label>Title</label><input id="ptitle"><label>Subject</label><input id="psubj">
<label>Questions</label><textarea id="pcontent"></textarea><p><button id="padd">Save paper</button></p></div></div>
<div class="tw"><table><thead><tr><th>ID</th><th>Title</th><th>Subject</th><th>Setter</th><th>Release time</th><th id="apH"></th><th id="schH"></th></tr></thead>
<tbody id="pt"></tbody></table></div>
<div id="adminBox" style="display:none">
<h2>Setters</h2><div class="tw"><table><thead><tr><th>Username</th><th>Role</th><th>Active</th></tr></thead><tbody id="ut"></tbody></table></div>
<h2>Create a user</h2><div class="card"><div class="inline">
<div><label>Username</label><input id="uname"></div>
<div><label>Role</label><select id="urole"><option>setter</option><option>trustee</option><option>centre_admin</option><option>invigilator</option><option>investigator</option><option>central_admin</option></select></div>
<div><label>Centre (centre admin / invigilator)</label><select id="ucentre"></select></div>
<button id="uadd">Create user</button></div><pre id="uOut" style="display:none"></pre></div></div>
'''
PAPERS_JS = r'''
async function load(){
  const rows = await api('/api/papers'); const admin = ME.role === 'central_admin';
  if (ME.role !== 'setter') document.getElementById('apH').textContent = 'Valid approvals';
  if (admin) document.getElementById('schH').textContent = 'Set release time';
  const body = document.getElementById('pt');
  body.innerHTML = rows.length ? rows.map(p => `<tr><td>${p.id}</td><td>${esc(p.title)}</td><td>${esc(p.subject)}</td><td>${esc(p.setter)}</td>
    <td>${fmt(p.release_at)}</td>${ME.role !== 'setter' ? `<td>${p.approvals}</td>` : '<td></td>'}
    <td>${admin ? `<input type="datetime-local" id="dt${p.id}" style="width:auto"> <button class="ghost" data-sch="${p.id}">Set</button>` : ''}</td></tr>`).join('')
    : '<tr><td colspan="7" class="muted">No papers yet.</td></tr>';
  body.querySelectorAll('button[data-sch]').forEach(b => b.onclick = async () => {
    const v = document.getElementById('dt' + b.dataset.sch).value;
    if (!v) return say('Pick a date and time first', false);
    try { await api(`/api/papers/${b.dataset.sch}/schedule`, {method:'POST', body:{release_at: new Date(v).getTime()/1000}});
      say('Release time set. Any earlier trustee approvals for this paper are now void.', true); load(); } catch(e){ say(e.message, false); } });
}
async function loadAdmin(){
  const us = await api('/api/users');
  document.getElementById('ut').innerHTML = us.filter(u => u.role === 'setter').map(u => `<tr><td>${esc(u.username)}</td><td>${esc(u.role)}</td><td>${u.active ? 'yes' : 'no'}</td></tr>`).join('');
  const cs = await api('/api/centres');
  ucentre.innerHTML = '<option value="">\u2014</option>' + cs.map(c => `<option value="${c.id}">${esc(c.code)}</option>`).join('');
}
boot(async () => {
  await load();
  if (ME.role === 'setter') {
    setterBox.style.display = '';
    padd.onclick = async () => { try {
      await api('/api/papers', {method:'POST', body:{title:ptitle.value, subject:psubj.value, content:pcontent.value}});
      ptitle.value = psubj.value = pcontent.value = ''; say('Paper saved. Only you can read its content.', true); load(); } catch(e){ say(e.message, false); } };
  }
  if (ME.role === 'central_admin') {
    adminBox.style.display = ''; await loadAdmin();
    uadd.onclick = async () => { try {
      const r = await api('/api/users', {method:'POST', body:{username:uname.value.trim(), role:urole.value, centre_id: ucentre.value ? +ucentre.value : null}});
      const o = document.getElementById('uOut'); o.style.display = '';
      o.textContent = `User: ${r.username} (${r.role})\nPassword: ${r.password}\nTOTP secret: ${r.totp_secret}\nTOTP URI: ${r.totp_uri}\n\n${r.note}`;
      say('User created', true); loadAdmin(); } catch(e){ say(e.message, false); } };
  }
});
'''

RELEASE_BODY = '''
<div class="card"><label>Paper</label><select id="paper"></select></div>
<div class="card" id="stat"></div>
<div id="approveBox" class="card" style="display:none"><h2 style="margin-top:0">Approve this release</h2>
<p class="muted">Your approval is signed with your trustee key. Re-enter your password to confirm.</p>
<div class="inline"><div><label>Password</label><input type="password" id="apw" autocomplete="current-password"></div><button id="approve">Sign approval</button></div></div>
<div id="execBox" class="card" style="display:none"><h2 style="margin-top:0">Release to a centre</h2>
<p class="muted">Requires the centre key, a reached release time, and 3 valid trustee approvals. Every attempt is audited.</p>
<div class="inline"><div><label>Centre</label><select id="centre"></select></div>
<div><label>Centre key</label><input type="password" id="ckey" autocomplete="off"></div><button id="exec" class="danger">Release paper</button></div>
<pre id="out" style="display:none"></pre></div>
<div id="relBox" style="display:none"><h2>Releases made</h2><div class="tw"><table><thead><tr><th>Time</th><th>Paper</th><th>Centre</th><th>By</th><th>Fingerprint</th></tr></thead><tbody id="rt"></tbody></table></div></div>
'''
RELEASE_JS = r'''
let st = null;
async function loadStatus(){
  if (!paper.value) { stat.innerHTML = '<span class="muted">No papers have a release time yet. Ask a central admin to schedule one.</span>'; return; }
  st = await api(`/api/release/${paper.value}/status`);
  const ap = st.approvals.map(a => `<li>${esc(a.trustee)} <span class="muted">${fmt(a.at)}</span></li>`).join('') || '<li class="muted">none yet</li>';
  stat.innerHTML = `<div class="row"><div><div class="lbl">Release time</div><b>${fmt(st.paper.release_at)}</b><br><span id="rem" class="mono"></span></div>
    <div><div class="lbl">Valid approvals</div><div class="stat">${st.valid_approvals} / ${st.threshold}</div></div>
    <div><div class="lbl">Signed by</div><ul style="margin:4px 0;padding-left:18px">${ap}</ul></div>
    <div><div class="lbl">Centres</div>${st.centres.map(c => `<div class="mono">${esc(c.code)} ${c.released ? pill('active').replace('active','released') : pill(c.status)}</div>`).join('')}</div></div>`;
  centre.innerHTML = st.centres.map(c => `<option value="${c.id}">${esc(c.code)} \u2014 ${esc(c.name)}</option>`).join('');
  const a = document.getElementById('approve'); a.disabled = st.i_approved; a.textContent = st.i_approved ? 'You have signed' : 'Sign approval';
  rem();
}
function rem(){ const e = document.getElementById('rem'); if (!e || !st) return;
  const left = st.paper.release_at - Date.now()/1000; e.textContent = left > 0 ? 'in ' + secsText(left) : 'time reached'; }
async function loadReleases(){
  const rows = await api('/api/releases');
  rt.innerHTML = rows.map(r => `<tr><td>${fmt(r.released_at)}</td><td>${esc(r.paper)}</td><td>${esc(r.centre)}</td><td>${esc(r.released_by)}</td><td class="mono">${esc(r.fingerprint)}</td></tr>`).join('')
    || '<tr><td colspan="5" class="muted">No releases yet.</td></tr>';
}
boot(async () => {
  const papers = await api('/api/release/papers');
  paper.innerHTML = papers.map(p => `<option value="${p.id}">${esc(p.title)} \u2014 ${fmt(p.release_at)}</option>`).join('');
  paper.onchange = loadStatus; await loadStatus(); setInterval(rem, 1000);
  if (ME.role === 'trustee') approveBox.style.display = '';
  if (ME.role === 'central_admin' || ME.role === 'centre_admin') execBox.style.display = '';
  if (ME.role !== 'centre_admin') { relBox.style.display = ''; await loadReleases(); }
  approve.onclick = async () => { try {
    const r = await api(`/api/release/${paper.value}/approve`, {method:'POST', body:{password: apw.value}});
    apw.value = ''; say(`Approval signed (${r.valid_approvals} of ${r.threshold})`, true); loadStatus(); } catch(e){ say(e.message, false); } };
  exec.onclick = async () => { try {
    const r = await api(`/api/release/${paper.value}/execute`, {method:'POST', body:{centre_id:+centre.value, centre_key: ckey.value}});
    ckey.value = ''; out.style.display = ''; out.textContent = `${r.paper} \u2192 ${r.centre}\n\n${r.content}`;
    say('Paper released', true); loadStatus(); if (ME.role !== 'centre_admin') loadReleases();
  } catch(e){ say(e.message, false); loadStatus(); } };
});
'''

AUDIT_BODY = '''
<div class="card inline"><div><label>Filter by event</label><input id="flt" placeholder="login, release, access_denied \u2026"></div>
<button id="go">Apply filter</button><button class="ghost" id="ver">Verify hash chain</button></div>
<div class="tw"><table class="feed"><thead><tr><th>ID</th><th>Time</th><th>Event</th><th>Actor</th><th>Role</th><th>IP</th><th>Outcome</th><th>Detail</th></tr></thead>
<tbody id="at"></tbody></table></div>
'''
AUDIT_JS = r'''
async function load(){
  const rows = await api('/api/audit?limit=300&event=' + encodeURIComponent(flt.value.trim()));
  at.innerHTML = rows.map(r => `<tr><td>${r.id}</td><td>${fmt(r.ts)}</td><td class="mono">${esc(r.event)}</td><td>${esc(r.actor)}</td>
    <td>${esc(r.role)}</td><td class="mono">${esc(r.ip)}</td><td>${pill(r.outcome)}</td><td class="mono">${esc(r.detail)}</td></tr>`).join('');
}
boot(async () => {
  await load(); go.onclick = () => load().catch(e => say(e.message, false));
  if (ME.role === 'trustee') ver.style.display = 'none';
  ver.onclick = async () => { try { const r = await api('/api/audit/verify');
    say(r.ok ? `Chain intact: ${r.entries} entries verified.` : `TAMPERING DETECTED at entry ${r.broken_at}.`, r.ok); } catch(e){ say(e.message, false); } };
  setInterval(() => load().catch(()=>{}), 15000);
});
'''

INV_BODY = '''
<div class="card"><h2 style="margin-top:0">Trace a leaked copy</h2>
<p class="muted">Every released copy carries a reference. Paste it to find which centre it was released to.</p>
<div class="inline"><div><label>Fingerprint</label><input id="fp" placeholder="e.g. 3fa9c1d27b\u2026"></div><button id="trace">Trace</button></div>
<pre id="tout" style="display:none"></pre></div>
<h2>Investigations</h2>
<div class="tw"><table><thead><tr><th>ID</th><th>Title</th><th>Status</th><th>Opened by</th><th>Notes</th><th>Update</th></tr></thead><tbody id="it"></tbody></table></div>
<h2>Open an investigation</h2><div class="card">
<label>Title</label><input id="ititle"><label>Description</label><textarea id="idesc"></textarea>
<p><button id="iadd">Open investigation</button></p></div>
'''
INV_JS = r'''
async function load(){
  const rows = await api('/api/investigations');
  it.innerHTML = rows.map(i => `<tr><td>${i.id}</td><td>${esc(i.title)}<div class="muted">${esc(i.description)}</div></td><td>${pill(i.status)}</td>
    <td>${esc(i.opened_by)}</td><td class="mono">${esc(i.notes)}</td>
    <td><select id="s${i.id}" style="width:auto"><option>open</option><option>investigating</option><option>closed</option></select>
    <input id="n${i.id}" placeholder="note" style="width:140px"> <button class="ghost" data-i="${i.id}">Save</button></td></tr>`).join('')
    || '<tr><td colspan="6" class="muted">No investigations.</td></tr>';
  rows.forEach(i => { const s = document.getElementById('s' + i.id); if (s) s.value = i.status; });
  it.querySelectorAll('button[data-i]').forEach(b => b.onclick = async () => { try {
    await api(`/api/investigations/${b.dataset.i}/status`, {method:'POST', body:{status: document.getElementById('s'+b.dataset.i).value, note: document.getElementById('n'+b.dataset.i).value}});
    say('Investigation updated', true); load(); } catch(e){ say(e.message, false); } });
}
boot(async () => {
  await load();
  trace.onclick = async () => { try { const r = await api('/api/investigations/trace?fingerprint=' + encodeURIComponent(fp.value));
    tout.style.display = ''; tout.textContent = `Paper: ${r.paper}\nReleased to: ${r.centre} (${r.centre_name})\nReleased by: ${r.released_by}\nAt: ${fmt(r.released_at)}\nFingerprint: ${r.fingerprint}`; say('', true); }
    catch(e){ tout.style.display = 'none'; say(e.message, false); } };
  iadd.onclick = async () => { try { await api('/api/investigations', {method:'POST', body:{title: ititle.value, description: idesc.value}});
    ititle.value = idesc.value = ''; say('Investigation opened', true); load(); } catch(e){ say(e.message, false); } };
});
'''

BACKUP_BODY = '''
<div class="card inline"><button id="mk">Create backup now</button><span class="muted">Consistent snapshot of the database with a SHA-256 checksum. Verify re-checks checksum and database integrity.</span></div>
<div class="tw"><table><thead><tr><th>ID</th><th>File</th><th>Size</th><th>SHA-256</th><th>Created</th><th>Last verified</th><th></th></tr></thead><tbody id="bt"></tbody></table></div>
'''
BACKUP_JS = r'''
async function load(){
  const rows = await api('/api/backups');
  bt.innerHTML = rows.map(b => `<tr><td>${b.id}</td><td class="mono">${esc(b.filename)}</td><td>${(b.size/1024).toFixed(0)} KB</td>
    <td class="mono">${esc(b.sha256.slice(0,16))}\u2026</td><td>${fmt(b.created_at)}<br><span class="muted">${esc(b.created_by)}</span></td>
    <td>${b.last_verified ? fmt(b.last_verified) + ' ' + pill(b.verified_ok ? 'ok' : 'fail') : '<span class="muted">never</span>'}</td>
    <td><button class="ghost" data-b="${b.id}">Verify</button></td></tr>`).join('') || '<tr><td colspan="7" class="muted">No backups yet.</td></tr>';
  bt.querySelectorAll('button[data-b]').forEach(x => x.onclick = async () => { try {
    const r = await api(`/api/backups/${x.dataset.b}/verify`, {method:'POST'}); say(r.ok ? 'Backup verified: checksum and integrity are good.' : 'Backup FAILED verification: ' + r.result, r.ok); load();
  } catch(e){ say(e.message, false); } });
}
boot(async () => { await load(); mk.onclick = async () => { try { await api('/api/backups', {method:'POST'}); say('Backup created', true); load(); } catch(e){ say(e.message, false); } }; });
'''

PAGES = {
    "/": ("Overview", OVERVIEW_BODY, OVERVIEW_JS),
    "/centres": ("Centres", CENTRES_BODY, CENTRES_JS),
    "/papers": ("Papers & setters", PAPERS_BODY, PAPERS_JS),
    "/release": ("Release control", RELEASE_BODY, RELEASE_JS),
    "/audit": ("Audit log", AUDIT_BODY, AUDIT_JS),
    "/investigations": ("Leak investigations", INV_BODY, INV_JS),
    "/backups": ("Backups", BACKUP_BODY, BACKUP_JS),
}

SHELL = '''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>@@TITLE@@ - SecurePaper</title>
<style>@@CSS@@</style></head><body>
<aside><div class="brand">SecurePaper<small>Exam paper custody console</small></div><nav id="nav"></nav><div id="who"></div></aside>
<main><h1>@@TITLE@@</h1><div id="msg" role="status"></div><div id="content">@@BODY@@</div></main>
<script>@@COMMON@@</script><script>@@JS@@</script></body></html>'''


def render_page(path: str) -> str:
    title, body, js = PAGES[path]
    return (SHELL.replace("@@TITLE@@", title.replace("&", "&amp;")).replace("@@CSS@@", CSS)
            .replace("@@BODY@@", body).replace("@@COMMON@@", COMMON_JS).replace("@@JS@@", js))


LOGIN_HTML = '''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in - SecurePaper</title>
<style>@@CSS@@ body{display:flex;align-items:center;justify-content:center}
.box{width:min(400px,92vw)} .box h1{margin-bottom:4px}</style></head><body>
<div class="box"><h1>SecurePaper</h1><p class="muted">Sign in with your password, then your authenticator code.</p>
<div id="msg" role="alert"></div>
<form id="f1" class="card" autocomplete="off"><label for="u">Username</label><input id="u" required autofocus>
<label for="p">Password</label><input id="p" type="password" required autocomplete="current-password">
<p><button type="submit">Continue</button></p></form>
<form id="f2" class="card" style="display:none"><label for="c">6-digit code from your authenticator app</label>
<input id="c" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autocomplete="one-time-code">
<p><button type="submit">Verify and sign in</button> <button type="button" class="ghost" id="back">Start over</button></p></form></div>
<script>@@COMMON@@
let mfaToken = null;
document.getElementById('f1').onsubmit = async e => { e.preventDefault(); say('');
  try { const r = await api('/api/auth/login', {method:'POST', body:{username:u.value.trim(), password:p.value}});
    mfaToken = r.mfa_token; p.value = ''; f1.style.display = 'none'; f2.style.display = ''; c.focus();
  } catch(err){ say(err.message, false); } };
document.getElementById('f2').onsubmit = async e => { e.preventDefault(); say('');
  try { await api('/api/auth/mfa', {method:'POST', body:{mfa_token: mfaToken, code: c.value.trim()}}); location.href = '/'; }
  catch(err){ say(err.message, false); c.value = ''; } };
document.getElementById('back').onclick = () => { mfaToken = null; f2.style.display = 'none'; f1.style.display = ''; c.value = ''; say(''); };
</script></body></html>'''


def render_login() -> str:
    return LOGIN_HTML.replace("@@CSS@@", CSS).replace("@@COMMON@@", COMMON_JS)

