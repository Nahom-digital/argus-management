/* Management panel front-end, Server / Services / Terminal / Logs.
 * Ported from Main.py's dashboard so the look & behaviour match exactly, then
 * trimmed to this panel's four sections and wired to Management's endpoints. */

/* ---------------- helpers ---------------- */
function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}
function escAttr(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/"/g,'&quot;').replace(/'/g,'&#39;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}
/* A value interpolated into an inline on*="..." handler is read by two parsers:
 * the HTML attribute parser decodes entities first, then the JS parser runs the
 * result. escAttr is wrong for that: it turns a quote into &#39;, the HTML parser
 * turns it back into ', and the JS parser treats it as the end of a string. That
 * is how a request path in the access log could run script when clicked.
 * jsStr escapes for the JS parser and leaves no raw double quote for the HTML
 * parser, so both steps see only the characters of the original value. */
function jsStr(s){
  return String(s==null?'':s)
    .replace(/&/g,'\\x26')
    .replace(/\\/g,'\\\\')
    .replace(/'/g,"\\'")
    .replace(/"/g,'&quot;')
    .replace(/</g,'\\x3c')
    .replace(/>/g,'\\x3e')
    .replace(/\r/g,'\\r')
    .replace(/\n/g,'\\n');
}
function $(id){return document.getElementById(id);}
/* CSS honours prefers-reduced-motion on its own; a scroll asked for in script
 * does not, so anything that scrolls has to ask. */
function reduceMotion(){
  return window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

function appToast(msg, type, ms){
  let wrap = $('app-toast-wrap');
  if(!wrap){ wrap=document.createElement('div'); wrap.id='app-toast-wrap'; wrap.className='app-toast-wrap'; document.body.appendChild(wrap); }
  const t=document.createElement('div');
  t.className='app-toast '+(type==='ok'?'ok':type==='err'?'err':'info');
  t.textContent=msg;
  t.onclick=()=>{ t.classList.remove('show'); setTimeout(()=>t.remove(),220); };
  wrap.appendChild(t); requestAnimationFrame(()=>t.classList.add('show'));
  setTimeout(()=>{ t.classList.remove('show'); setTimeout(()=>t.remove(),220); }, ms||(type==='err'?5200:3600));
}
/* One in-app dialog for every confirmation, alert and prompt. The browser's
 * native confirm() blocks the whole page, cannot be styled, and looks nothing
 * like the panel. This keeps the same promise-based call sites but gives them
 * the panel's own frame, keyboard handling and focus return. */
let _appDialogResolve=null, _appDialogLastFocus=null;
function _appDialogKey(e){
  const overlay=$('app-dialog');
  if(!overlay||!overlay.classList.contains('open')) return;
  if(e.key==='Escape'){ e.preventDefault(); e.stopPropagation(); _appDialogClose(false); return; }
  if(e.key==='Enter' && !e.isComposing && document.activeElement!==$('app-dialog-input')){
    e.preventDefault(); _appDialogClose(true); return;
  }
  if(e.key==='Tab'){
    const focusables=Array.from(overlay.querySelectorAll('button:not([disabled]), input:not([disabled])'))
      .filter(el=>!el.hidden&&el.getClientRects().length);
    if(!focusables.length) return;
    const first=focusables[0], last=focusables[focusables.length-1];
    if(e.shiftKey&&document.activeElement===first){ e.preventDefault(); last.focus(); }
    else if(!e.shiftKey&&document.activeElement===last){ e.preventDefault(); first.focus(); }
  }
}
function _appDialogClose(value){
  const overlay=$('app-dialog');
  if(!overlay||!overlay.classList.contains('open')) return;
  overlay.classList.remove('open');
  overlay.setAttribute('aria-hidden','true');
  document.body.classList.remove('app-dialog-open');
  document.removeEventListener('keydown',_appDialogKey,true);
  const resolve=_appDialogResolve; _appDialogResolve=null;
  if(resolve) resolve(value);
  if(_appDialogLastFocus&&_appDialogLastFocus.focus){
    try{ _appDialogLastFocus.focus(); }catch(e){}
  }
  _appDialogLastFocus=null;
}
function _appDialogOpen(opts){
  opts=opts||{};
  return new Promise(resolve=>{
    if(_appDialogResolve) _appDialogClose(false);
    _appDialogResolve=resolve; _appDialogLastFocus=document.activeElement;
    let overlay=$('app-dialog');
    if(!overlay){
      overlay=document.createElement('div');
      overlay.id='app-dialog';
      overlay.className='app-modal-overlay app-dialog-overlay';
      overlay.setAttribute('aria-hidden','true');
      overlay.innerHTML=`<div class="app-modal app-dialog" role="alertdialog" aria-modal="true" aria-labelledby="app-dialog-title" aria-describedby="app-dialog-msg">
        <div class="app-dialog-mark" aria-hidden="true"><svg class="ic"><use href="#ic-triangle-alert"/></svg></div>
        <div class="app-dialog-copy">
          <div class="app-modal-title" id="app-dialog-title"></div>
          <div class="app-modal-msg" id="app-dialog-msg"></div>
          <div class="app-dialog-input-wrap" id="app-dialog-input-wrap" hidden>
            <input class="field-input app-dialog-input" id="app-dialog-input" type="text" autocomplete="off" spellcheck="false">
          </div>
        </div>
        <div class="app-modal-btns">
          <button class="app-modal-btn app-dialog-cancel" id="app-dialog-cancel" type="button">Cancel</button>
          <button class="app-modal-btn primary app-dialog-ok" id="app-dialog-ok" type="button">Confirm</button>
        </div>
      </div>`;
      document.body.appendChild(overlay);
      overlay.addEventListener('click',e=>{ if(e.target===overlay) _appDialogClose(false); });
      $('app-dialog-cancel').addEventListener('click',()=>_appDialogClose(false));
      $('app-dialog-ok').addEventListener('click',()=>_appDialogClose(true));
      $('app-dialog-input').addEventListener('keydown',e=>{
        if(e.key==='Enter'){ e.preventDefault(); _appDialogClose(true); }
      });
    }
    $('app-dialog-title').textContent=opts.title||'Confirm';
    $('app-dialog-msg').textContent=opts.msg||'';
    const wrap=$('app-dialog-input-wrap'), input=$('app-dialog-input');
    wrap.hidden=!opts.input;
    input.value=opts.input?(opts.value||''):'';
    const cancel=$('app-dialog-cancel');
    cancel.hidden=!!opts.alert;
    cancel.textContent=opts.cancelText||'Cancel';
    const ok=$('app-dialog-ok');
    ok.textContent=opts.okText||(opts.alert?'OK':'Confirm');
    ok.classList.toggle('danger',!!opts.danger);
    ok.classList.toggle('primary',!opts.danger);
    overlay.classList.toggle('is-danger',!!opts.danger);
    overlay.classList.add('open');
    overlay.setAttribute('aria-hidden','false');
    document.body.classList.add('app-dialog-open');
    document.addEventListener('keydown',_appDialogKey,true);
    setTimeout(()=>{ if(opts.input){ input.focus(); input.select(); } else ok.focus(); },0);
  });
}
function appConfirm(msg, opts){
  opts=opts||{};
  return _appDialogOpen({title:opts.title||'Confirm',msg,okText:opts.okText||'Confirm',
    cancelText:opts.cancelText||'Cancel',danger:!!opts.danger});
}
function uiConfirm(title, msg, opts){
  opts=opts||{};
  return _appDialogOpen({title,msg,okText:opts.okText||'Confirm',
    cancelText:opts.cancelText||'Cancel',danger:opts.danger!==false});
}
function uiAlert(title, msg){
  return _appDialogOpen({title,msg,okText:'OK',alert:true}).then(()=>undefined);
}
function uiPrompt(title, msg, value){
  return _appDialogOpen({title,msg,okText:'Save',input:true,value:value||''})
    .then(ok=>ok?String(($('app-dialog-input')||{}).value||''):null);
}
function copyVal(val,label){
  const text=String(val==null?'':val).trim(); if(!text) return;
  label=label||'Value';
  const done=()=>appToast(label+' copied','ok'), fail=()=>appToast('Copy failed','err');
  if(navigator.clipboard&&navigator.clipboard.writeText&&window.isSecureContext){
    navigator.clipboard.writeText(text).then(done,()=>_execCopy(text,done,fail));
  } else _execCopy(text,done,fail);
}
function _execCopy(text,done,fail){
  try{ const ta=document.createElement('textarea'); ta.value=text; ta.style.position='fixed'; ta.style.top='-9999px';
    document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove(); done(); }catch(e){ fail(); }
}
/* Public path prefix this panel is published under (nginx strips it before
   proxying, so every URL the browser is given has to carry it back).
   Injected by Management.py; empty string when served at the domain root. */
const BASE = (window.MGMT_BASE||'');
async function api(path, opts){ const r=await fetch(BASE+path, opts); if(r.status===401){ location.href=BASE+'/login'; return null; } return r; }
async function getJSON(p){ const r=await api(p); return r? r.json():null; }
function fmtUptime(sec){ sec=Math.max(0,sec|0); const d=Math.floor(sec/86400),h=Math.floor(sec%86400/3600),m=Math.floor(sec%3600/60);
  if(d) return `${d}d ${h}h ${m}m`; if(h) return `${h}h ${m}m`; return `${m}m`; }

/* ---------------- theme ----------------
   Two independent choices, both kept in this browser only: data-style picks
   the palette, data-theme picks light or dark. The head bootstrap has already
   applied both from localStorage before the first paint, so these functions
   only have to validate, store, and repaint the picker. */
const THEME_STYLES=['brown','mono','neo'];
function currentStyle(){
  const s=document.documentElement.getAttribute('data-style');
  return THEME_STYLES.indexOf(s)>=0?s:'brown';
}
function currentTheme(){
  return document.documentElement.getAttribute('data-theme')==='dark'?'dark':'light';
}
function applyStyle(style){
  const s=THEME_STYLES.indexOf(style)>=0?style:'brown';
  document.documentElement.setAttribute('data-style',s);
  // A blocked or full storage must not stop the theme applying.
  try{ localStorage.setItem('mgmt-style',s); }catch(e){}
  syncThemePicker();
}
function applyTheme(dark){
  document.documentElement.setAttribute('data-theme', dark?'dark':'light');
  const u=$('theme-ic'); if(u) u.setAttribute('href', dark?'#ic-sun':'#ic-moon');
  try{ localStorage.setItem('theme', dark?'dark':'light'); }catch(e){}
  syncThemePicker();
}
/* The topbar button and the Themes section do the same thing: toggleTheme just
   derives the other mode and hands it to applyTheme. */
function toggleTheme(){ applyTheme(currentTheme()!=='dark'); }
function setThemeMode(mode){ applyTheme(mode==='dark'); }
/* The picker in Config is pure markup with aria-pressed, so it is also usable
   from the keyboard. This repaint is the only thing that has to run when
   something else changes the mode, such as the topbar button. */
function syncThemePicker(){
  const style=currentStyle(), mode=currentTheme();
  document.querySelectorAll('[data-themepick]').forEach(function(el){
    const on=el.dataset.themepick===style;
    el.setAttribute('aria-pressed', on?'true':'false');
    el.classList.toggle('active', on);
  });
  document.querySelectorAll('[data-modepick]').forEach(function(el){
    const on=el.dataset.modepick===mode;
    el.setAttribute('aria-pressed', on?'true':'false');
    el.classList.toggle('active', on);
  });
}

/* ---------------- nav ---------------- */
let CURRENT='server';
function switchSection(name){
  CURRENT=name;
  if(name!=='server') fanClose();
  document.querySelectorAll('[data-pane]').forEach(p=>p.classList.toggle('visible', p.dataset.pane===name));
  document.querySelectorAll('[data-nav]').forEach(b=>b.classList.toggle('active', b.dataset.nav===name));
  document.querySelectorAll('.mtab').forEach(b=>b.classList.toggle('active', b.dataset.nav===name));
  if(name==='server'){ startServerPolling(); } else stopServerPolling();
  // Leaving the terminal tab closes the in-window expanded view, so the
  // terminal never floats over another section.
  if(name!=='terminal' && termView.expanded) termSetExpanded(false);
  // fromHistory=true: arriving at the tab resets to the card grid without
  // spending a history entry, which is not the same as pressing Back.
  if(name==='config') configBack(true);
  if(name==='terminal') setTimeout(initTerminal,30);
  if(name==='logs') loadSecurityLogs();
  if(name==='mail') loadMail();
  if(name==='account') loadAccount();
}

/* ================= CONFIG ================= */
const CONFIG_LOADERS={
  account: loadMyAccount,
  users: loadUserManagement,
  server: loadServerConfig,
  service: loadServices,
  database: loadDbTables,
  proxy: loadProxyHosts,
  tunnel: loadTunnel,
  firewall: loadFirewall,
  telegram: loadTelegram,
  themes: syncThemePicker,
};
/* The drill-down already replaced the card grid rather than sitting under it.
   What made it look like it opened "at the bottom" was the scroll position:
   the pane stayed where it was, so a card near the bottom of a scrolled list
   swapped in a page you were already scrolled past. Both directions now start
   at the top, and the browser's own Back button works too. */
let _configOpenKey=null;

function _configScrollTop(){
  const pane=document.querySelector('[data-pane="config"] .pane-scroll');
  if(pane) pane.scrollTop=0;
}

function configOpen(key, fromHistory){
  const menu=$('config-menu'); if(menu) menu.hidden=true;
  document.querySelectorAll('.config-sub').forEach(el=>{ el.hidden=(el.dataset.cfgsub!==key); });
  _configOpenKey=key;
  _configScrollTop();
  if(!fromHistory){
    try{ history.pushState({config:key},'',location.href); }catch(e){}
  }
  const fn=CONFIG_LOADERS[key]; if(fn) fn();
}

function configBack(fromHistory){
  const menu=$('config-menu'); if(menu) menu.hidden=false;
  document.querySelectorAll('.config-sub').forEach(el=>{ el.hidden=true; });
  const wasOpen=_configOpenKey;
  _configOpenKey=null;
  _configScrollTop();
  // Keep the history stack honest: pressing the in-page Back button should
  // consume the entry it pushed, not leave it for the browser button later.
  if(!fromHistory && wasOpen){
    try{ history.back(); }catch(e){}
  }
}

window.addEventListener('popstate', e=>{
  if(CURRENT!=='config') return;
  const key=(e.state||{}).config;
  if(key) configOpen(key,true); else configBack(true);
});

/* ================= ACCOUNT =================
   Three things live here: who you are, your password, and, for the admin only,
   the recovery codes. A staff member has no recovery codes at all, so the card
   is not on their page to begin with and this code never assumes it is. */
let ME={};

async function loadAccount(){
  loadIdentity();
  ['acct-cur','acct-new','acct-new2','acct-regen-pw'].forEach(function(id){ const i=$(id); if(i) i.value=''; });
  const out=$('acct-codes-out'); if(out){ out.hidden=true; out.innerHTML=''; }
  const el=$('acct-codes-state'); if(!el) return;
  el.textContent='Checking…';
  try{
    const r=await api('/api/account/recovery-status'); if(!r) return;
    const d=await r.json();
    if(!r.ok){ el.textContent=d.error||'Could not read recovery codes.'; return; }
    if(!d.total){
      el.innerHTML='<b style="color:var(--danger)">No recovery codes yet.</b> '+
        'Generate a set so a forgotten password is not a lockout.';
    } else if(!d.unused){
      el.innerHTML='<b style="color:var(--danger)">All '+d.total+' codes used.</b> Generate a new set.';
    } else {
      const low=d.unused<=1;
      el.innerHTML='<b style="color:'+(low?'var(--danger)':'var(--success)')+'">'+d.unused+' of '+d.total+
        '</b> code'+(d.unused===1?'':'s')+' unused'+
        (d.generated_at?' <span style="color:var(--gray-500);">(issued '+esc(d.generated_at.slice(0,10))+')</span>':'');
    }
  }catch(e){ el.textContent='Could not reach the server.'; }
}

function avatarUrl(who){
  return BASE+'/api/account/avatar/'+encodeURIComponent(who.username||'')
         +'?v='+encodeURIComponent((who.avatar_hash||'').slice(0,16));
}

/* A picture always goes in an <img>, never inlined into the page. An SVG in an
   <img> cannot run script or reach the network; the same file written into the
   document could do both. */
function paintFace(img, txt, who){
  if(!img||!txt) return;
  if(who.has_avatar){ img.src=avatarUrl(who); img.hidden=false; txt.hidden=true; }
  else { img.hidden=true; img.removeAttribute('src'); txt.hidden=false;
         txt.textContent=who.initials||'?'; }
}

async function loadIdentity(){
  if(!$('acct-id-name')) return;
  try{
    const r=await api('/api/account/identity'); if(!r) return;
    const d=await r.json(); if(!r.ok) return;
    ME=d; renderIdentity();
  }catch(e){ /* the rest of the page still works without it */ }
}

function renderIdentity(){
  $('acct-id-name').textContent=ME.full_name||ME.username||'';
  $('acct-id-user').textContent='@'+(ME.username||'');
  $('acct-id-role').textContent=ME.role_label||'';
  const input=$('acct-fullname');
  if(input&&document.activeElement!==input) input.value=ME.full_name||'';
  paintFace($('acct-face-img'), $('acct-face-txt'), ME);
  cfShow('acct-pic-clear', !!ME.has_avatar);
  const hint=$('acct-name-hint');
  if(hint) hint.textContent=ME.mail_domain
    ? 'Shown in the top bar, and on every message you send from '+ME.mail_domain+'.'
    : 'Shown in the top bar, and on every message you send.';
  const bimi=$('acct-bimi');
  if(bimi){
    bimi.hidden=!ME.has_avatar;
    bimi.textContent=ME.bimi
      ? 'As a mail logo: '+ME.bimi
      : 'This picture can also be published as your mail logo. The record to add is under Mail settings.';
  }
  syncTopbar();
}

/* The top bar is rendered by the server, so after a change it is updated in
   place rather than left showing the name you just replaced. */
function syncTopbar(){
  const name=$('topbar-name'); if(name) name.textContent=ME.full_name||ME.username||'';
  const face=$('topbar-face'); if(!face) return;
  let img=face.querySelector('img'), txt=face.querySelector('span');
  if(!img){ img=document.createElement('img'); img.width=30; img.height=30; img.alt=''; face.appendChild(img); }
  if(!txt){ txt=document.createElement('span'); face.appendChild(txt); }
  paintFace(img, txt, ME);
}

async function saveFullName(){
  const fb=$('acct-name-feedback'), input=$('acct-fullname');
  fb.className='save-feedback info'; fb.textContent='Saving…';
  try{
    const r=await api('/api/account/name',{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({full_name:input.value})});
    if(!r) return;
    const d=await r.json();
    if(!r.ok){ fb.className='save-feedback err'; fb.textContent=d.error||'Could not save that name.'; return; }
    fb.className='save-feedback ok'; fb.textContent='Saved.';
    ME.full_name=d.full_name; ME.initials=(d.full_name||'').trim().split(/\s+/)
      .map(function(p){return p[0]||'';}).join('').slice(0,2).toUpperCase()||ME.initials;
    renderIdentity(); appToast('Name updated','ok');
  }catch(e){ fb.className='save-feedback err'; fb.textContent='Request failed.'; }
}

async function uploadAvatar(input){
  const file=input.files&&input.files[0]; if(!file) return;
  const fb=$('acct-pic-feedback'), maxKb=ME.max_upload_kb||512;
  input.value='';
  if(file.size>maxKb*1024){
    fb.className='save-feedback err';
    fb.textContent='That file is '+Math.round(file.size/1024)+' KB. Use one under '+maxKb+' KB.';
    return;
  }
  fb.className='save-feedback info'; fb.textContent='Checking and storing…';
  try{
    const r=await api('/api/account/avatar',{method:'POST',
      headers:{'Content-Type':file.type||'application/octet-stream'}, body:file});
    if(!r) return;
    const d=await r.json();
    if(!r.ok){ fb.className='save-feedback err'; fb.textContent=d.error||'Could not store that picture.'; return; }
    fb.className='save-feedback ok'; fb.textContent='Picture updated.';
    await loadIdentity(); appToast('Picture updated','ok');
  }catch(e){ fb.className='save-feedback err'; fb.textContent='Upload failed.'; }
}

async function removeAvatar(){
  if(!(await uiConfirm('Remove your picture?','Your initials are shown instead.'))) return;
  const fb=$('acct-pic-feedback');
  try{
    const r=await api('/api/account/avatar',{method:'DELETE'}); if(!r) return;
    if(!r.ok){ fb.className='save-feedback err'; fb.textContent='Could not remove it.'; return; }
    fb.className='save-feedback ok'; fb.textContent='Removed.';
    await loadIdentity();
  }catch(e){ fb.className='save-feedback err'; fb.textContent='Request failed.'; }
}

async function changePassword(){
  const fb=$('acct-feedback'), btn=$('acct-save');
  const cur=$('acct-cur').value, pw=$('acct-new').value, pw2=$('acct-new2').value;
  fb.textContent=''; fb.className='save-feedback';
  if(!cur){ fb.textContent='Enter your current password.'; fb.classList.add('err'); $('acct-cur').focus(); return; }
  if(pw!==pw2){ fb.textContent='The two new passwords do not match.'; fb.classList.add('err'); $('acct-new2').focus(); return; }
  btn.disabled=true; fb.textContent='Saving…'; fb.classList.add('info');
  try{
    const r=await api('/api/account/password',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({current_password:cur,new_password:pw})});
    if(!r){ return; }
    const d=await r.json();
    fb.className='save-feedback';
    if(!r.ok){ fb.textContent=d.error||'Could not change the password.'; fb.classList.add('err'); }
    else{
      fb.textContent='Password changed. Other sessions have been signed out.';
      fb.classList.add('ok');
      ['acct-cur','acct-new','acct-new2'].forEach(function(id){ $(id).value=''; });
      appToast('Password changed','ok');
    }
  }catch(e){ fb.className='save-feedback err'; fb.textContent='Request failed: '+e; }
  btn.disabled=false;
}

async function regenerateRecoveryCodes(){
  const fb=$('acct-regen-feedback'), btn=$('acct-regen'), out=$('acct-codes-out');
  const cur=$('acct-regen-pw').value;
  fb.textContent=''; fb.className='save-feedback';
  if(!cur){ fb.textContent='Enter your current password.'; fb.classList.add('err'); $('acct-regen-pw').focus(); return; }
  if(!(await uiConfirm('Generate new recovery codes?',
       'Every existing code stops working immediately. The new codes are shown once and written to the .recovery file.'))) return;
  btn.disabled=true; fb.textContent='Generating…'; fb.classList.add('info'); out.hidden=true;
  try{
    const r=await api('/api/account/recovery-codes',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({current_password:cur})});
    if(!r){ return; }
    const d=await r.json();
    fb.className='save-feedback';
    if(!r.ok){ fb.textContent=d.error||'Could not generate new codes.'; fb.classList.add('err'); }
    else{
      $('acct-regen-pw').value='';
      fb.textContent=d.file_error?('Codes created, but .recovery could not be written: '+d.file_error)
                                 :('Codes created and written to '+(d.path||'.recovery')+'.');
      fb.classList.add(d.file_error?'err':'ok');
      renderRecoveryCodes(d.codes);
      loadAccount();
      appToast('New recovery codes issued','ok');
    }
  }catch(e){ fb.className='save-feedback err'; fb.textContent='Request failed: '+e; }
  btn.disabled=false;
}

/* Shown exactly once, the server keeps only hashes, so this is the last
   chance to copy them out of the browser. */
function renderRecoveryCodes(codes){
  const out=$('acct-codes-out'); if(!out||!codes||!codes.length) return;
  const items=codes.map(function(c,i){
    return '<li><span class="n">'+(i+1)+'.</span><span class="c">'+esc(c)+'</span></li>';
  }).join('');
  out.innerHTML=
    '<div class="codes-box">'+
      '<div class="codes-title">Your new recovery codes</div>'+
      '<div class="codes-note">Shown once. Each resets the password one time from the login page. '+
        'Store them somewhere safe and offline.</div>'+
      '<ol class="codes-list">'+items+'</ol>'+
      '<button class="db-action-btn" id="acct-copy-codes"><svg class="ic"><use href="#ic-copy"/></svg>Copy all</button>'+
    '</div>';
  out.hidden=false;
  const btn=$('acct-copy-codes');
  if(btn) btn.addEventListener('click', function(){ copyVal(codes.join('\n'),'Recovery codes'); });
  out.scrollIntoView({behavior:'smooth',block:'nearest'});
}

/* ================= SERVER ================= */
const HIST_LEN=40;
let cpuHist=[],ramHist=[],netInHist=[],netOutHist=[];
let serverPollTimer=null, serverStaticLoaded=false;
let remotePollTimer=null, remoteStaticLoaded=false;
let serverListTimer=null;
let _srvList=[], _srvActive='local', _srvListLoaded=false, _srvRailBusy=false;
let _srvRailInfo={is_admin:false,local:{name:'This server'}};
let remoteCpuHist=[],remoteRamHist=[],remoteNetInHist=[],remoteNetOutHist=[];
let remoteStatsBusyFor=null, remoteStaticBusyFor=null;

/* ---- live telemetry ------------------------------------------------------
   One websocket per channel carries everything the dashboard needs: a static
   frame when it connects, then a stats frame every second. The HTTP pollers
   stay as the fallback for an old panel or a proxy that will not pass a
   socket, and both paths render through the same apply* function so they
   cannot drift. The browser never sends anything, so a superseded socket has
   one job: stay quiet until it is closed. */
const STATS_BACKOFF=[1000,2000,4000,8000,15000];
const STATS_WATCHDOG_MS=6000;
const STATS_PROBE_MS=30000;
const STATS_FALLBACK_AFTER=6;
function statsStream(){
  return {ws:null,attempt:0,retry:null,watchdog:null,last:0,denied:false,
          open:null,startHTTP:null,onRefused:null};
}
let _localStream=statsStream(), _remoteStream=statsStream();

function statsUrl(path){
  // BASE is the panel prefix. The server strips it before routing, so the
  // socket path has to carry it like every HTTP path in this file.
  return (location.protocol==='https:'?'wss':'ws')+'://'+location.host+BASE+path;
}
function statsParse(ev){
  if(!ev||typeof ev.data!=='string') return null;
  try{ const msg=JSON.parse(ev.data); return msg&&msg.data?msg:null; }
  catch(e){ return null; }
}
function statsCloseSocket(st){
  if(st.retry){ clearTimeout(st.retry); st.retry=null; }
  if(st.watchdog){ clearTimeout(st.watchdog); st.watchdog=null; }
  const ws=st.ws;
  st.ws=null;   // before close(), so a deliberate close is not read as a loss
  if(ws){ try{ ws.close(); }catch(e){} }
}
function statsStop(st){
  statsCloseSocket(st);
  st.attempt=0;
}
function statsArmWatchdog(st,ws){
  if(st.watchdog) clearTimeout(st.watchdog);
  st.last=Date.now();
  /* A proxy that keeps the handshake open but forwards nothing looks exactly
     like a healthy socket. Six silent seconds is not a live dashboard. */
  st.watchdog=setTimeout(function(){
    st.watchdog=null;
    if(st.ws!==ws) return;
    st.ws=null;
    try{ ws.close(); }catch(e){}
    statsLost(st,{code:0});
  },STATS_WATCHDOG_MS);
}
function statsRetry(st,delay){
  if(st.retry) clearTimeout(st.retry);
  st.retry=setTimeout(function(){
    st.retry=null;
    if(st.open) st.open();
  },delay);
}
function statsLost(st,ev){
  if(st.retry){ clearTimeout(st.retry); st.retry=null; }
  if(st.watchdog){ clearTimeout(st.watchdog); st.watchdog=null; }
  if(ev&&ev.code===1008){
    /* Refused, or the session is gone. A retry cannot fix either, so stop
       here and let the HTTP path answer once: a 401 there still redirects. */
    st.attempt=0;
    if(st.onRefused) st.onRefused();
    return;
  }
  st.attempt++;
  if(st.attempt>=STATS_FALLBACK_AFTER){
    /* The socket is not coming back soon. Keep the panel usable over HTTP and
       probe the socket on a slow clock so a fixed proxy is picked up again. */
    if(st.startHTTP) st.startHTTP();
    statsRetry(st,STATS_PROBE_MS);
    return;
  }
  statsRetry(st,STATS_BACKOFF[Math.min(st.attempt-1,STATS_BACKOFF.length-1)]);
}
function statsSocketClosed(st,ws,ev){
  if(st.ws!==ws) return;   // a replaced socket must not start a second stream
  st.ws=null;
  statsLost(st,ev||{});
}
function statsHandleFrame(st,ws,ev,onFrame){
  if(st.ws!==ws) return;
  const msg=statsParse(ev); if(!msg) return;
  st.attempt=0;
  statsArmWatchdog(st,ws);
  onFrame(msg);
}
function statsWake(st,open){
  if(st.ws&&st.ws.readyState===WebSocket.CONNECTING) return;
  /* A socket kept open through a hidden tab can be half dead. A frame inside
     the watchdog window is proof it is alive; anything older is replaced now
     rather than waiting for the watchdog to notice. */
  if(st.ws&&st.ws.readyState===WebSocket.OPEN&&st.last&&Date.now()-st.last<STATS_WATCHDOG_MS) return;
  if(st.retry){ clearTimeout(st.retry); st.retry=null; }
  open();
}
document.addEventListener('visibilitychange',function(){
  if(document.hidden||CURRENT!=='server') return;
  if(_srvActive==='local') statsWake(_localStream,connectLocalStats);
  else statsWake(_remoteStream,function(){ connectRemoteStats(_srvActive); });
});

function startLocalHTTPFallback(){
  if(serverPollTimer) return;
  pollServerStats();
  if(!serverStaticLoaded) loadServerStatic();
  serverPollTimer=setInterval(pollServerStats,1500);
}
function stopLocalHTTPFallback(){
  if(serverPollTimer){ clearInterval(serverPollTimer); serverPollTimer=null; }
}
function startRemoteHTTPFallback(){
  if(remotePollTimer||_srvActive==='local') return;
  if(!remoteStaticLoaded) loadRemoteStatic();
  pollRemoteStats();
  remotePollTimer=setInterval(pollRemoteStats,1500);
}
function stopRemoteHTTPFallback(){
  if(remotePollTimer){ clearInterval(remotePollTimer); remotePollTimer=null; }
}
function localStatsRefused(){
  stopLocalHTTPFallback();
  if(CURRENT!=='server'||_srvActive!=='local') return;
  pollServerStats();
}
function remoteStatsRefused(id){
  _remoteStream.denied=true;
  stopRemoteHTTPFallback();
  if(_srvActive!==id) return;
  pollRemoteStats();
}

function connectLocalStats(){
  const st=_localStream;
  statsCloseSocket(st);
  if(CURRENT!=='server'||_srvActive!=='local') return;
  st.open=connectLocalStats;
  st.startHTTP=startLocalHTTPFallback;
  st.onRefused=localStatsRefused;
  let ws;
  try{ ws=new WebSocket(statsUrl('/ws/system/stats')); }
  catch(e){ statsLost(st,{}); return; }
  st.ws=ws;
  ws.onmessage=function(ev){
    statsHandleFrame(st,ws,ev,function(msg){
      /* The socket works, so the fallback has nothing left to do. */
      stopLocalHTTPFallback();
      if(msg.type==='static') applyServerStatic(msg.data);
      else if(msg.type==='stats') applyLocalStats(msg.data);
    });
  };
  ws.onopen=function(){ if(st.ws===ws) statsArmWatchdog(st,ws); };
  ws.onerror=function(){};
  ws.onclose=function(ev){ statsSocketClosed(st,ws,ev); };
  statsArmWatchdog(st,ws);
}
function connectRemoteStats(id){
  const st=_remoteStream;
  statsCloseSocket(st);
  if(!id||id==='local'||_srvActive!==id||st.denied) return;
  st.open=function(){ connectRemoteStats(_srvActive); };
  st.startHTTP=startRemoteHTTPFallback;
  st.onRefused=function(){ remoteStatsRefused(id); };
  let ws;
  try{ ws=new WebSocket(statsUrl('/ws/merge-stats?server='+encodeURIComponent(id))); }
  catch(e){ statsLost(st,{}); return; }
  st.ws=ws;
  ws.onmessage=function(ev){
    statsHandleFrame(st,ws,ev,function(msg){
      if(_srvActive!==id) return;
      stopRemoteHTTPFallback();
      if(msg.type==='static') applyRemoteStatic(id,msg.data);
      else if(msg.type==='stats') applyRemoteStats(msg.data);
    });
  };
  ws.onopen=function(){ if(st.ws===ws) statsArmWatchdog(st,ws); };
  ws.onerror=function(){};
  ws.onclose=function(ev){ statsSocketClosed(st,ws,ev); };
  statsArmWatchdog(st,ws);
}

function startServerPolling(){
  if(!_srvListLoaded) loadServerList();
  if(serverListTimer) clearInterval(serverListTimer);
  serverListTimer=setInterval(loadServerList,15000);
  if(_srvActive!=='local'){ statsStop(_localStream); startRemotePolling(); return; }
  stopRemotePolling();
  /* One socket feeds both the fixed facts and the moving numbers, so there is
     no separate static clock to leave running behind this view. */
  connectLocalStats();
}
function stopServerPolling(){
  if(serverPollTimer){ clearInterval(serverPollTimer); serverPollTimer=null; }
  if(serverListTimer){ clearInterval(serverListTimer); serverListTimer=null; }
  statsStop(_localStream);
  stopRemotePolling();
}
function stopRemotePolling(){
  if(remotePollTimer){ clearInterval(remotePollTimer); remotePollTimer=null; }
  statsStop(_remoteStream);
}
function remoteServer(id){
  return (_srvList||[]).find(s=>s.id===id)||null;
}
function remoteScope(id, scope){
  const s=remoteServer(id); return !!(s&&s.scopes&&s.scopes[scope]);
}
function remoteHasMetric(id){
  return ['overview','cpu','memory','network','disk'].some(function(key){
    return remoteScope(id,key);
  });
}
function renderRemoteMeta(){
  const s=remoteServer(_srvActive), el=$('remote-meta'); if(!s||!el) return;
  const version=s.remote_version?` · <span class="remote-version">v${esc(s.remote_version)}</span>`:'';
  el.innerHTML=`${esc(mergeTargetText(s))} · ${mergeStatusChip(s.status)}${version}`;
}

async function loadServerList(){
  const rail=$('srv-rail-list'); if(!rail) return;
  try{
    const d=await getJSON('/api/merge/servers'); if(!d) return;
    _srvList=d.servers||[];
    _srvListLoaded=true;
    if(_srvActive!=='local'&&!remoteServer(_srvActive)){
      _srvActive='local';
      const local=$('local-server-view'), remote=$('remote-server-view');
      if(local) local.hidden=false;
      if(remote) remote.hidden=true;
      startServerPolling();
    }
    renderServerRail(d);
    if(_srvActive!=='local'){
      if(!_remoteStream.ws&&!_remoteStream.retry&&!remotePollTimer&&!_remoteStream.denied){
        // showRemoteDown stops the stream so a dead host is not hammered, and
        // a 1008 stop waits for the person to pick the server again. The
        // server-list tick is the slow retry that notices a host came back.
        remoteStaticLoaded=false;
        startRemotePolling();
      }else{
        selectServer(_srvActive,true);
      }
    }
  }catch(e){
    if(rail) rail.innerHTML='<div class="empty-state">Could not read the server list.</div>';
  }
}
function renderServerRail(d){
  const rail=$('srv-rail-list'); if(!rail) return;
  if(d) _srvRailInfo=d;
  const isAdmin=!!_srvRailInfo.is_admin;
  const localName=(_srvRailInfo.local&&_srvRailInfo.local.name)||'This server';
  const railWrap=$('srv-rail');
  const sub=$('srv-rail-sub');
  /* A lone "This server" chip is a header for a list with one item. Hide the
     whole rail until there is another panel to switch to; Config still has the
     add form for admins. */
  if(railWrap) railWrap.hidden=!_srvList.length;
  if(!_srvList.length){ rail.innerHTML=''; return; }
  if(sub) sub.textContent=isAdmin
    ? 'This panel, plus every server that allowed it. Arrows set the order.'
    : 'This panel, plus every server an admin listed for you.';
  const chips=[`<div class="srv-chip-wrap${_srvActive==='local'?' active':''}">
      <button class="srv-chip" onclick="selectServer('local')">
        <span class="srv-chip-dot local"></span>
        <span class="srv-chip-copy"><span class="srv-chip-name">${esc(localName)}</span>
          <span class="srv-chip-sub">This server</span></span>
      </button></div>`];
  _srvList.forEach((s,i)=>{
    const down=String(s.status||'').toLowerCase()==='down';
    const actions=isAdmin
      ? `<span class="srv-chip-actions">
          <button class="srv-chip-btn" title="Move up" onclick="event.stopPropagation();moveServerRail('${jsStr(s.id)}',-1)"${i===0?' disabled':''}>&uarr;</button>
          <button class="srv-chip-btn" title="Move down" onclick="event.stopPropagation();moveServerRail('${jsStr(s.id)}',1)"${i===_srvList.length-1?' disabled':''}>&darr;</button>
          <button class="srv-chip-btn terminal" title="Open a terminal on ${escAttr(s.name||s.host)}" onclick="event.stopPropagation();openRemoteTerminal('${jsStr(s.id)}')"><svg class="ic"><use href="#ic-monitor"/></svg></button>
        </span>`:'';
    chips.push(`<div class="srv-chip-wrap${_srvActive===s.id?' active':''}${down?' down':''}">
      <button class="srv-chip" onclick="selectServer('${jsStr(s.id)}')">
        <span class="srv-chip-dot ${down?'down':'on'}"></span>
        <span class="srv-chip-copy"><span class="srv-chip-name">${esc(s.name||s.host)}</span>
          <span class="srv-chip-sub">${down?'Down':esc(s.remote_hostname||s.host)+(s.version_mismatch?' · version differs':'')}</span></span>
      </button>${actions}</div>`);
  });
  rail.innerHTML=chips.join('');
}
function syncRemoteChrome(){
  if(_srvActive==='local') return;
  const s=remoteServer(_srvActive); if(!s) return;
  const name=$('remote-name'); if(name) name.textContent=s.name||s.host||'Linked server';
  const term=$('remote-terminal-btn');
  if(term) term.hidden=!((window.MGMT_PERMS||{}).role==='admin');
  renderRemoteMeta();
  const versionWarn=$('remote-version-warn');
  if(versionWarn){
    const warning=mergeVersionWarningText(s);
    versionWarn.hidden=!warning;
    versionWarn.textContent=warning;
  }
  document.querySelectorAll('#remote-metric-grid [data-remotescope]').forEach(card=>{
    card.hidden=!remoteScope(_srvActive,card.dataset.remotescope);
    card.classList.toggle('metric-clickable',remoteScope(_srvActive,card.dataset.remotescope));
  });
}
function selectServer(id,silent){
  if(id!=='local'&&!remoteServer(id)) return;
  if(_srvActive===id&&silent){ syncRemoteChrome(); return; }
  _srvActive=id;
  // A deliberate switch is the one thing that clears a refused stream, so a
  // 1008 stop cannot be reopened by the server-list tick behind the person.
  _remoteStream.denied=false;
  renderServerRail();
  stopServerPolling();
  const local=$('local-server-view'), remote=$('remote-server-view');
  if(local) local.hidden=id!=='local';
  if(remote) remote.hidden=id==='local';
  if(id==='local'){
    serverStaticLoaded=false;
    startServerPolling();
    return;
  }
  remoteCpuHist=[];remoteRamHist=[];remoteNetInHist=[];remoteNetOutHist=[];remoteStaticLoaded=false;
  const s=remoteServer(id);
  if(!s) return;
  const devGrid=$('r-device-grid');
  if(devGrid) devGrid.innerHTML='<div class="empty-state">Loading device info&hellip;</div>';
  syncRemoteChrome();
  const down=$('remote-down'), live=$('remote-live');
  if(String(s.status||'').toLowerCase()==='down'){
    if(down){ down.hidden=false; down.innerHTML=`<div class="empty-state"><b>${esc(s.name||s.host)} is down.</b><br>${esc(s.last_error||'That server is not answering right now.')}</div>`; }
    if(live) live.hidden=true;
  }else{
    if(down) down.hidden=true;
    if(live) live.hidden=false;
  }
  startServerPolling();
}
function startRemotePolling(){
  if(_srvActive==='local'||_remoteStream.denied) return;
  const id=_srvActive;
  stopRemotePolling();
  connectRemoteStats(id);
}
function refreshRemoteServer(){
  if(_srvActive==='local'){ startServerPolling(); return; }
  _remoteStream.denied=false;
  connectRemoteStats(_srvActive);
}
async function moveServerRail(id,delta){
  if(_srvRailBusy) return;
  const ids=_srvList.map(s=>s.id), at=ids.indexOf(id), to=at+delta;
  if(at<0||to<0||to>=ids.length) return;
  ids.splice(to,0,ids.splice(at,1)[0]);
  _srvRailBusy=true;
  try{
    const r=await api('/api/merge/servers/reorder',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ids})});
    if(r&&r.ok) await loadServerList();
    else appToast('Could not reorder servers','err');
  }catch(e){ appToast('Could not reorder servers','err'); }
  _srvRailBusy=false;
}
function applyRemoteStatic(id,d){
  if(!d||_srvActive!==id) return;
  const grid=$('r-device-grid');
  if(!grid){ remoteStaticLoaded=true; return; }
  // A frame can land while a copy button is focused. Never steal focus.
  const active=document.activeElement;
  if(active&&grid.contains(active)&&active.tagName==='BUTTON'){ remoteStaticLoaded=true; return; }
  grid.innerHTML=renderDeviceInfo(d,{fanControl:remoteHasMetric(id)});
  remoteStaticLoaded=true;
  showRemoteUp();
}
async function loadRemoteStatic(){
  if(_srvActive==='local'||remoteStaticBusyFor===_srvActive) return;
  const id=_srvActive, grid=$('r-device-grid'); if(!grid) return;
  remoteStaticBusyFor=id;
  try{
    const r=await api('/api/merge/server/'+encodeURIComponent(id)+'/static');
    if(!r) return;
    const d=await r.json();
    if(_srvActive!==id) return;
    if(!r.ok){ showRemoteDown(d.error||'That server is unreachable.', d.server_status); return; }
    applyRemoteStatic(id,d);
  }catch(e){}
  finally{ if(remoteStaticBusyFor===id) remoteStaticBusyFor=null; }
}
function showRemoteDown(message, status){
  const down=$('remote-down'), live=$('remote-live');
  let title='That server is not answering.';
  if(status==='pending') title='Waiting for approval.';
  else if(status==='denied') title='This panel is not allowed on that server.';
  else if(status==='connected') title='That request was refused.';
  if(down){ down.hidden=false; down.innerHTML=`<div class="empty-state"><b>${esc(title)}</b><br>${esc(message||'')}</div>`; }
  if(live) live.hidden=true;
  stopRemotePolling();
  remoteStaticLoaded=false;
  const s=remoteServer(_srvActive);
  if(s&&status&&String(s.status||'').toLowerCase()!==String(status).toLowerCase()){ s.status=status; s.last_error=message||s.last_error; renderServerRail(); renderRemoteMeta(); }
  syncRemoteChrome();
}
function showRemoteUp(){
  const down=$('remote-down'), live=$('remote-live');
  if(down) down.hidden=true;
  if(live) live.hidden=false;
  const s=remoteServer(_srvActive);
  if(s&&String(s.status||'').toLowerCase()!=='connected'){
    s.status='connected'; s.last_error=''; renderServerRail(); renderRemoteMeta();
  }
  syncRemoteChrome();
}
async function pollRemoteStats(){
  if(_srvActive==='local'||remoteStatsBusyFor===_srvActive) return;
  const id=_srvActive;
  remoteStatsBusyFor=id;
  try{
    const r=await api('/api/merge/server/'+encodeURIComponent(id)+'/stats');
    if(!r) return;
    const d=await r.json();
    if(_srvActive!==id) return;
    if(!r.ok){ showRemoteDown(d.error||'That server is unreachable.', d.server_status); return; }
    applyRemoteStats(d);
  }catch(e){}
  finally{ if(remoteStatsBusyFor===id) remoteStatsBusyFor=null; }
}
function applyRemoteStats(d){
  if(!d) return;
  showRemoteUp();
  /* A linked payload is filtered by the account scopes, so any block below
     can be absent. Every read stays behind its own guard. */
  if(d.cpu_percent!=null){
    pushHist(remoteCpuHist,d.cpu_percent);
    if($('r-cpu-now')) $('r-cpu-now').textContent=d.cpu_percent.toFixed(0)+'%';
    if($('r-cpu-foot')) $('r-cpu-foot').textContent=`${d.processes||0} procs · uptime ${fmtUptime(d.uptime_seconds||0)}`;
    renderCoreBars(d.cpu_per_core,'r-core-bars');
    drawLineChart('r-chart-cpu',[remoteCpuHist],100,['--black']);
  }
  if(d.ram&&d.ram.percent!=null){
    pushHist(remoteRamHist,d.ram.percent);
    if($('r-ram-now')) $('r-ram-now').textContent=d.ram.percent.toFixed(0)+'%';
    if($('r-ram-foot')) $('r-ram-foot').textContent=`${d.ram.used_h||''} / ${d.ram.total_h||''}`+(d.swap&&d.swap.total?` · swap ${d.swap.used_h}`:'');
    drawLineChart('r-chart-ram',[remoteRamHist],100,['--black']);
  }
  if(d.net){
    pushHist(remoteNetInHist,d.net.rate_in||0); pushHist(remoteNetOutHist,d.net.rate_out||0);
    if($('r-net-now')){
      $('r-net-now').innerHTML=`<span>&darr;${esc(compactRate(d.net.rate_in_h))}</span><span>&uarr;${esc(compactRate(d.net.rate_out_h))}</span>`;
    }
    if($('r-net-foot')) $('r-net-foot').textContent=`total ↓${d.net.total_in_h||''} ↑${d.net.total_out_h||''}`;
    const max=Math.max(1,...remoteNetInHist,...remoteNetOutHist);
    drawLineChart('r-chart-net',[remoteNetInHist,remoteNetOutHist],max,['--success','--warn']);
  }
  if(d.disk&&d.disk.percent!=null){
    if($('r-disk-now')) $('r-disk-now').textContent=d.disk.percent.toFixed(0)+'%';
    if($('r-disk-foot')) $('r-disk-foot').textContent=`${d.disk.used_h||''} / ${d.disk.total_h||''}`;
    const fill=$('r-disk-fill');
    if(fill){ fill.style.transform='scaleX('+Math.max(0,Math.min(1,d.disk.percent/100)).toFixed(4)+')'; fill.style.background=barColor(d.disk.percent); }
  }
  if(d.load&&d.load['1']!=null){
    if($('r-load-now')) $('r-load-now').textContent=d.load['1'].toFixed(2);
    if($('r-load-foot')) $('r-load-foot').textContent=`${d.load['1']||0} / ${d.load['5']||0} / ${d.load['15']||0}`;
  }
}

function fanText(d){
  if(d.fans&&d.fans.length){
    return d.fans.map(function(f){
      return f.percent!=null?f.rpm+' RPM ('+f.percent+'% of max, '+f.label+')':f.rpm+' RPM ('+f.label+')';
    }).join(' · ');
  }
  if(d.fan_not_reported) return 'n/a (sensor hardware fault)';
  return 'no sensor';
}
function devStateClass(n){
  const v=Number(n);
  if(n==null||n===''||!isFinite(v)) return '';
  if(v>=80) return 'dev-state-hot';
  if(v>=60) return 'dev-state-warm';
  return 'dev-state-cool';
}
function devBatteryClass(b){
  if(!b) return '';
  const state=String(b.state||'').toLowerCase();
  if(state==='charging'||state==='full'||state==='charged') return 'dev-state-cool';
  const p=Number(b.percent);
  if(!isFinite(p)) return '';
  if(p<=15) return 'dev-state-hot';
  if(p<=35) return 'dev-state-warm';
  return 'dev-state-cool';
}
function devBootParts(value){
  const m=String(value||'').match(/^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}(?::\d{2})?)$/);
  if(m) return {date:m[1],time:m[2]};
  return {date:value||'n/a',time:''};
}
function devFan(d){
  if(d.fans&&d.fans.length){
    const f=d.fans[0];
    const notes=[];
    const rpm=Number(f.rpm);
    if(d.fans.length>1) notes.push(d.fans.length+' fans');
    if(f.percent!=null) notes.push(f.percent+'% of max');
    if(f.label) notes.push(f.label);
    return {value:(isFinite(rpm)?rpm.toLocaleString():f.rpm)+' RPM',note:notes.join(' · '),title:fanText(d)};
  }
  if(d.fan_not_reported) return {value:'Not reported',note:'sensor fault',title:'The fan sensor is present but reports no speed.'};
  return {value:'No sensor',note:'',title:'This machine reports no fan sensor.'};
}
function devFact(label,value,opt){
  opt=opt||{};
  const cls='dev-fact'+(opt.wide?' wide':'')+(opt.extraClass?' '+opt.extraClass:'');
  const val='dev-fact-value'+(opt.mono?' mono':'')+(opt.valueClass?' '+opt.valueClass:'');
  const title=opt.title?` title="${escAttr(opt.title)}"`:'';
  const note=opt.noteHtml!=null?`<div class="dev-fact-note">${opt.noteHtml}</div>`:(opt.note?`<div class="dev-fact-note">${esc(opt.note)}</div>`:'');
  const icon=opt.icon?`<svg class="ic" aria-hidden="true"><use href="#${escAttr(opt.icon)}"/></svg>`:'';
  const inner=`<div class="dev-fact-label">${icon}${esc(label)}</div><div class="${val}"${title}>${esc(value==null||value===''?'n/a':value)}</div>${note}`;
  if(opt.tag==='button'){
    const id=opt.id?` id="${escAttr(opt.id)}"`:'';
    const attrs=opt.attrs?' '+opt.attrs:'';
    return `<button type="button" class="${cls} dev-fact-btn"${id}${title}${attrs}>${inner}</button>`;
  }
  return `<div class="${cls}">${inner}</div>`;
}
function devIp(kind,value,note,icon,label,fallback){
  const has=!!value;
  const tag=has?'button':'div';
  const attrs=has?` type="button" data-copy="${escAttr(value)}" data-label="${escAttr(label)}" onclick="copyVal(this.dataset.copy,this.dataset.label)" title="Copy ${escAttr(label)}"`:'';
  const copy=has?'<svg class="ic dev-ip-copy" aria-hidden="true"><use href="#ic-copy"/></svg>':'';
  return `<${tag} class="dev-ip${has?'':' muted'}"${attrs}><span class="dev-ip-kind"><svg class="ic"><use href="#${icon}"/></svg>${esc(kind)}</span><span class="dev-ip-value" title="${escAttr(value||fallback||'')}">${esc(has?value:(fallback||'Not available'))}</span><span class="dev-ip-note">${esc(note||'')}</span>${copy}</${tag}>`;
}
/* Group the static facts by the questions people actually ask: what is this
   box, what is inside it, how does it reach the network, and what is it
   running. The old flat grid gave every answer the same visual weight. */
function renderDeviceInfo(d,opts){
  d=d||{}; opts=opts||{};
  const temp=d.cpu_temp_c!=null?Number(d.cpu_temp_c):null;
  const hasTemp=temp!=null&&isFinite(temp);
  const tempText=hasTemp?temp.toFixed(0)+'°C':'No sensor';
  const tempClass=hasTemp?devStateClass(temp):'muted';
  const tempNote=hasTemp&&d.cpu_temp_label?d.cpu_temp_label:'';
  const fan=devFan(d);
  const boot=devBootParts(d.boot_time);
  const cores=Number(d.cpu_cores_physical)||0;
  const threads=Number(d.cpu_cores_logical)||0;
  const clock=d.cpu_max_mhz?`${(d.cpu_max_mhz/1000).toFixed(2)} GHz`:'';
  const coreText=(cores||threads)?`${cores} physical / ${threads} logical`:'n/a';
  let battText='None present',battNote='',battClass='muted';
  if(d.battery){
    const p=Number(d.battery.percent);
    battText=isFinite(p)?p+'%':'n/a';
    battNote=d.battery.state||'';
    battClass=devBatteryClass(d.battery);
  }
  const pid=d.process_pid!=null?'pid '+d.process_pid:'pid n/a';
  const tempPill=hasTemp?`<span class="dev-pill ${tempClass}" title="CPU temperature${d.cpu_temp_label?' from '+escAttr(d.cpu_temp_label):''}"><svg class="ic"><use href="#ic-activity"/></svg>${esc(tempText)}</span>`:'';
  const hero=`
    <div class="dev-hero">
      <div class="dev-id">
        <span class="dev-mark"><svg class="ic"><use href="#ic-server"/></svg></span>
        <div class="dev-id-copy">
          <div class="dev-name" title="${escAttr(d.hostname||'')}">${esc(d.hostname||'Unknown host')}</div>
          <div class="dev-os" title="${escAttr(d.os_full||'')}">${esc(d.distro||d.os||'Unknown OS')}<span class="dev-sep">·</span>${esc(d.arch||'unknown')}</div>
        </div>
      </div>
      <div class="dev-pills">
        <span class="dev-pill" title="Booted ${escAttr(d.boot_time||'unknown')}"><svg class="ic"><use href="#ic-clock"/></svg>Uptime ${esc(fmtUptime(d.uptime_seconds))}</span>
        ${tempPill}
        <span class="dev-pill" title="Panel process user"><svg class="ic"><use href="#ic-user-round"/></svg>${esc(d.process_user||'unknown')}</span>
      </div>
    </div>`;
  const hardware=`
    <section class="dev-group hardware">
      <div class="dev-group-head"><svg class="ic"><use href="#ic-cpu"/></svg>Hardware</div>
      ${devFact('Processor',d.cpu_model||'Unknown CPU',{extraClass:'cpu',title:d.cpu_model||''})}
      <div class="dev-facts">
        ${devFact('Memory',d.ram_total_h||'n/a',{mono:true})}
        ${devFact('Disk',d.disk_total_h||'n/a',{mono:true})}
        ${devFact('Temperature',tempText,{mono:true,valueClass:tempClass,note:tempNote,title:hasTemp?'CPU temperature':'No temperature sensor reported'})}
        ${devFact('Fan',fan.value,{mono:true,note:fan.note,icon:'ic-gauge',title:fan.title+(opts.fanControl===false?'':' Click to open fan control.'),valueClass:fan.value==='No sensor'||fan.value==='Not reported'?'muted':'',tag:opts.fanControl===false?undefined:'button',id:opts.fanControl===false?undefined:'dev-fan-tile',attrs:opts.fanControl===false?undefined:'aria-haspopup="dialog" aria-expanded="false" onclick="fanOpen()" aria-label="Open fan control"'})}
        ${devFact('Cores',coreText,{mono:true,extraClass:'cores'})}
        ${devFact('Max clock',clock||'n/a',{mono:true,extraClass:'clock'})}
        ${devFact('Battery',battText,{wide:true,mono:true,valueClass:battClass,note:battNote,title:d.battery?'Battery charge and state':'No battery reported by this machine'})}
      </div>
    </section>`;
  const hasIp=!!(d.private_ip||d.public_ip);
  const network=`
    <section class="dev-group network">
      <div class="dev-group-head"><svg class="ic"><use href="#ic-wifi"/></svg>Network</div>
      ${devIp('Private',d.private_ip,d.private_ip_iface||'','ic-wifi','Private IP','Not connected')}
      ${devIp('Public',d.public_ip,d.public_ip?'external address':'lookup in progress','ic-globe','Public IP','Checking…')}
      <div class="dev-hint"><svg class="ic"><use href="${hasIp?'#ic-copy':'#ic-globe'}"/></svg>${hasIp?'Click an address to copy it.':'No addresses reported yet.'}</div>
    </section>`;
  const system=`
    <section class="dev-group system">
      <div class="dev-group-head"><svg class="ic"><use href="#ic-monitor"/></svg>System</div>
      <div class="dev-facts">
        ${devFact('Python',d.python||'n/a',{mono:true})}
        ${devFact('Booted',boot.date,{mono:true,note:boot.time})}
        ${devFact('Uptime',fmtUptime(d.uptime_seconds),{mono:true})}
        ${devFact('Process',pid,{mono:true,noteHtml:'running as <span class="dev-tag">'+esc(d.process_user||'unknown')+'</span>'})}
      </div>
      <div class="dev-details">
        ${devFact('OS detail',d.os_full||'n/a',{mono:true,title:d.os_full||''})}
        ${devFact('Kernel',d.kernel||'n/a',{mono:true,title:d.kernel||''})}
      </div>
    </section>`;
  return hero+`<div class="dev-groups">${hardware}${network}${system}</div>`;
}
/* ================= FAN CONTROL ================= */
let _fanState=null, _fanPrev=null, _fanSig='', _fanTimer=null, _fanServer=null;
let _fanDragging=false, _fanPreparing=false, _fanLastFocus=null;
let _fanPending={}, _fanDebounce={}, _fanRestarting={}, _fanSlideRelease=null, _fanAlertKey='', _fanSpokenKey='';

function _fanCardEl(id){
  const list=$('fan-list'); if(!list) return null;
  const safe=(window.CSS&&CSS.escape)?CSS.escape(String(id)):String(id).replace(/["\\]/g,'\\$&');
  return list.querySelector('.fan-card[data-fan-id="'+safe+'"]');
}
function _fanError(id,msg){
  const el=Array.from(document.querySelectorAll('[data-fan-err]')).find(e=>e.getAttribute('data-fan-err')===String(id));
  if(!el) return;
  el.textContent=msg||'';
  el.hidden=!msg;
}
function _fanRpmValue(f){
  if(f.rpm==null) return f.fault?'Not reported':'n/a';
  const n=Number(f.rpm);
  return isFinite(n)?n.toLocaleString():String(f.rpm);
}
function _fanRpmHTML(f){
  return esc(_fanRpmValue(f))+(f.rpm==null?'':'<span class="fan-unit">RPM</span>');
}
function _fanPill(f){
  if(f.fault) return {text:'Sensor fault',cls:'dev-state-hot'};
  if(f.stalled&&(f.mode==='manual'||f.mode==='full')) return {text:'Stalled',cls:'dev-state-hot'};
  if(f.mode==='auto') return {text:'Auto',cls:'dev-state-cool'};
  if(f.mode==='manual') return {text:'Manual',cls:'dev-state-warm'};
  if(f.mode==='full') return {text:'Full speed',cls:''};
  return {text:'Unknown',cls:''};
}
function _fanDutyText(f){
  if(f.mode==='auto') return 'Automatic';
  if(f.mode==='full') return 'Full speed';
  if(f.mode==='manual'&&f.duty!=null) return Math.round(Number(f.duty))+'% manual';
  return 'Speed unknown';
}
function _fanSliderDuty(f){
  const n=Number(f.duty);
  return isFinite(n)?Math.max(20,Math.min(100,Math.round(n))):50;
}
function _fanPercent(f){
  let n=f.percent!=null?Number(f.percent):(f.mode==='manual'?Number(f.duty):0);
  if(!isFinite(n)) n=0;
  return Math.max(0,Math.min(100,n));
}
function _fanStallText(f){
  if(f.fault) return f.error||'The fan sensor reports no speed.';
  return 'This fan is not spinning. Restart it to try again.';
}
function _fanSliderNote(f){
  if(f.mode==='unknown') return 'This driver does not report the current mode.';
  if(f.mode==='manual') return 'Lowest setting is 20% so the fan keeps running.';
  return 'The driver sets the speed. Switch to Manual to take over.';
}
function _fanBannerHTML(d){
  const driver=d.driver||{};
  if(driver.control_enabled===false){
    const fix=d.can_prepare
      ?'<button type="button" class="db-action-btn" onclick="fanPrepare(this)">Enable fan control</button>'
      :'<div class="fan-note">An administrator can enable it in the kernel driver.</div>';
    const who=driver.name==='thinkpad_acpi'?'ThinkPad fan control':'Fan control';
    return `<div class="fan-banner is-warn"><svg class="ic"><use href="#ic-triangle-alert"/></svg><div class="fan-banner-copy"><div class="fan-banner-title">${who} is off in the kernel driver.</div><div>${esc(driver.reason||'The driver can read the fans but not set them.')}</div>${fix}</div></div>`;
  }
  if(!d.can_control){
    return '<div class="fan-banner is-info"><svg class="ic"><use href="#ic-info"/></svg><div class="fan-banner-copy"><div class="fan-banner-title">View only</div><div>You need the fan control permission to change fan speeds.</div></div></div>';
  }
  return '';
}
function _fanCanUse(f,d){
  if(!d.can_control||!f.controllable) return false;
  return !((f.chip||'').toLowerCase()==='thinkpad'&&d.driver&&d.driver.control_enabled===false);
}
function _fanCard(f,i,d){
  const can=_fanCanUse(f,d);
  const pill=_fanPill(f);
  const duty=_fanSliderDuty(f);
  const pct=_fanPercent(f);
  const chip=(f.chip&&f.chip!==f.label)?`<span class="dev-tag">${esc(f.chip)}</span>`:'';
  const stalled=!!(f.rpm===0||f.fault);
  const sliderVal=f.mode==='manual'?(duty+'%'):(f.mode==='auto'?'Auto':(f.mode==='full'?'Full':(duty+'%')));
  const sliderNote=_fanSliderNote(f);
  const busy=!!_fanRestarting[f.id];
  const controls=can?`
    <div class="fan-modes" role="group" aria-label="Speed mode for ${escAttr(f.label||'fan')}">
      <button type="button" class="fan-seg" data-mode="auto" aria-pressed="${f.mode==='auto'?'true':'false'}" onclick="fanMode(this)">Auto</button>
      <button type="button" class="fan-seg" data-mode="manual" aria-pressed="${f.mode==='manual'?'true':'false'}" onclick="fanMode(this)">Manual</button>
    </div>
    <div class="fan-slider-row">
      <label class="fan-slider-label" for="fan-range-${i}">Manual duty</label>
      <output class="fan-slider-val" id="fan-range-val-${i}" for="fan-range-${i}">${sliderVal}</output>
      <input class="fan-range" id="fan-range-${i}" type="range" min="20" max="100" step="1" value="${duty}" data-fan-id="${escAttr(f.id)}" aria-label="Manual speed for ${escAttr(f.label||'fan')}" ${f.mode==='manual'?'':'disabled'} oninput="fanSlider(this)" onchange="fanSliderDone(this)" onpointerdown="fanSlider(this)" onpointerup="fanSliderDone(this)">
      <p class="fan-slider-note">${sliderNote}</p>
    </div>
    <div class="fan-actions">
      <button type="button" class="db-action-btn fan-restart${(f.stalled&&f.mode!=='auto')?' is-loud':''}" ${busy?'disabled':''} onclick="fanRestart('${jsStr(f.id)}')"><svg class="ic"><use href="#${busy?'ic-refresh-cw':'ic-rotate-cw'}"/></svg>${busy?'Restarting…':'Restart fan'}</button>
      <span class="fan-err" data-fan-err="${escAttr(f.id)}" hidden></span>
    </div>`:'';
  const readOnly=(!can&&f.controllable===false&&d.driver&&d.driver.control_enabled!==false)
    ?'<div class="fan-note">Read only. This sensor has no separate speed control.</div>':'';
  return `<article class="fan-card" data-fan-id="${escAttr(f.id)}">
    <div class="fan-card-head">
      <div class="fan-name">${esc(f.label||'Fan')}${chip}</div>
      <span class="dev-pill fan-mode-pill ${pill.cls}">${esc(pill.text)}</span>
    </div>
    <div class="fan-readout">
      <div class="fan-rpm${f.rpm==null?' muted':''}">${_fanRpmHTML(f)}</div>
      <div class="fan-side"><div class="fan-duty">${esc(_fanDutyText(f))}</div><div class="fan-note">${esc(f.percent!=null?f.percent+'% of max':'')}</div></div>
    </div>
    <div class="fan-bar"><span class="fan-bar-fill${f.stalled?' is-hot':(f.mode==='auto'?' is-auto':'')}" style="transform:scaleX(${(pct/100).toFixed(4)})"></span></div>
    <div class="fan-stall"${stalled?'':' hidden'}><svg class="ic"><use href="#ic-triangle-alert"/></svg><span>${esc(stalled?_fanStallText(f):'')}</span></div>
    ${controls}${readOnly}
  </article>`;
}
function _fanAnnounce(d){
  const fans=d.fans||[];
  const key=fans.map(f=>f.id+':'+(f.fault?'fault':(f.stalled?'stalled':'ok'))).join('|');
  _fanAlertKey=key;
  if(key===_fanSpokenKey) return;
  _fanSpokenKey=key;
  const el=$('fan-sr'); if(!el) return;
  const issues=fans.filter(f=>f.fault||f.stalled);
  el.textContent=issues.length?issues.map(f=>(f.label||'fan')+': '+_fanStallText(f)).join('. '):'All fans are answering.';
}
function _fanServerName(){
  if(!_fanServer) return '';
  const s=remoteServer(_fanServer);
  return s?(s.name||s.host||'Linked server'):'Linked server';
}
function fanBase(){
  return _fanServer
    ? '/api/merge/server/'+encodeURIComponent(_fanServer)+'/fans'
    : '/api/system/fans';
}
function fanBits(d){
  const fans=(d&&d.fans)||[];
  const bits=[];
  const label=_fanServerName(); if(label) bits.push(label);
  bits.push(fans.length+(fans.length===1?' fan':' fans'));
  if(d&&d.temp_c!=null) bits.push('CPU '+Math.round(Number(d.temp_c))+'°C');
  if(d&&d.driver&&d.driver.name) bits.push(d.driver.name);
  return bits;
}
function fanUnavailable(message){
  _fanState=null;
  const list=$('fan-list');
  if(list) list.innerHTML='<div class="empty-state">'+esc(message||'Could not read the fans.')+'</div>';
  const sub=$('fan-sub'); if(sub) sub.textContent='Fan control unavailable';
}
function _fanRender(d){
  const list=$('fan-list'); if(!list) return;
  const fans=d.fans||[];
  const bits=fanBits(d);
  const sub=$('fan-sub'); if(sub) sub.textContent=bits.join(' · ');
  const banner=$('fan-banner');
  if(banner){ const html=_fanBannerHTML(d); banner.innerHTML=html; banner.hidden=!html; }
  list.innerHTML=fans.length?fans.map((f,i)=>_fanCard(f,i,d)).join(''):'<div class="empty-state">This machine reports no fans.</div>';
  const foot=$('fan-foot-note'); if(foot) foot.textContent=fans.length?'Switching to Auto hands the fan back to the driver.':'Fan sensors are not published by this machine.';
  _fanPrev=d;
  _fanAnnounce(d);
}
function _fanPatch(d){
  const prev=_fanPrev||{};
  const wasDriver=(prev.driver&&prev.driver.control_enabled)!==false;
  const isDriver=(d.driver&&d.driver.control_enabled)!==false;
  if(d.can_control!==prev.can_control||wasDriver!==isDriver){ _fanRender(d); return; }
  const fans=d.fans||[];
  const bits=fanBits(d);
  const sub=$('fan-sub'); if(sub) sub.textContent=bits.join(' · ');
  fans.forEach((f,i)=>{
    const card=_fanCardEl(f.id);
    if(!card){ _fanRender(d); return; }
    const rpm=card.querySelector('.fan-rpm');
    if(rpm){ rpm.innerHTML=_fanRpmHTML(f); rpm.classList.toggle('muted',f.rpm==null); }
    const duty=card.querySelector('.fan-duty'); if(duty) duty.textContent=_fanDutyText(f);
    const note=card.querySelector('.fan-side .fan-note'); if(note) note.textContent=f.percent!=null?f.percent+'% of max':'';
    const pill=card.querySelector('.fan-mode-pill');
    if(pill){ const p=_fanPill(f); pill.textContent=p.text; pill.className='dev-pill fan-mode-pill '+p.cls; }
    const fill=card.querySelector('.fan-bar-fill');
    if(fill){ fill.style.transform='scaleX('+(_fanPercent(f)/100).toFixed(4)+')'; fill.classList.toggle('is-hot',!!f.stalled); fill.classList.toggle('is-auto',f.mode==='auto'&&!f.stalled); }
    const stall=card.querySelector('.fan-stall');
    if(stall){ const show=!!(f.rpm===0||f.fault); stall.hidden=!show; const span=stall.querySelector('span'); if(span) span.textContent=show?_fanStallText(f):''; }
    card.querySelectorAll('.fan-seg').forEach(b=>b.setAttribute('aria-pressed',b.dataset.mode===f.mode?'true':'false'));
    const range=card.querySelector('.fan-range');
    if(range){
      range.disabled=f.mode!=='manual';
      if(!_fanDragging) range.value=_fanSliderDuty(f);
      const out=card.querySelector('.fan-slider-val');
      if(out) out.textContent=f.mode==='manual'?(_fanSliderDuty(f)+'%'):(f.mode==='auto'?'Auto':(f.mode==='full'?'Full':(_fanSliderDuty(f)+'%')));
    }
    const sNote=card.querySelector('.fan-slider-note');
    if(sNote) sNote.textContent=_fanSliderNote(f);
    const restart=card.querySelector('.fan-restart');
    if(restart&&!_fanRestarting[f.id]){
      restart.disabled=false;
      restart.innerHTML='<svg class="ic"><use href="#ic-rotate-cw"/></svg>Restart fan';
      restart.classList.toggle('is-loud',!!(f.stalled&&f.mode!=='auto'));
    }
  });
  _fanPrev=d;
  _fanAnnounce(d);
}
async function _fanFetch(){
  const overlay=$('fan-overlay');
  if(!overlay||!overlay.classList.contains('open')||document.hidden) return;
  if(_fanDragging||_fanPreparing||Object.keys(_fanPending).length) return;
  try{
    const r=await api(fanBase()); if(!r) return;
    const d=await r.json();
    if(!r.ok){ fanUnavailable((d&&(d.error||d.detail))||'Could not read the fans.'); return; }
    if(!d||!Array.isArray(d.fans)) return;
    const sig=d.fans.map(f=>f.id+':'+(f.controllable?'1':'0')).join('|');
    _fanState=d;
    if(!_fanPrev||sig!==_fanSig){ _fanSig=sig; _fanRender(d); }
    else _fanPatch(d);
    const up=$('fan-updated'); if(up) up.textContent='Updated '+new Date().toLocaleTimeString([], {hour:'2-digit',minute:'2-digit',second:'2-digit'});
  }catch(e){}
}
function fanSyncTile(){
  const tile=$('dev-fan-tile'); if(!tile) return;
  const overlay=$('fan-overlay');
  tile.setAttribute('aria-expanded',overlay&&overlay.classList.contains('open')?'true':'false');
}
function _fanKeydown(e){
  const overlay=$('fan-overlay');
  if(!overlay||!overlay.classList.contains('open')) return;
  const dialog=$('app-dialog'); if(dialog&&dialog.classList.contains('open')) return;
  if(e.key==='Escape'){ e.preventDefault(); e.stopPropagation(); fanClose(); return; }
  if(e.key!=='Tab') return;
  const modal=$('fan-modal'); if(!modal) return;
  const items=Array.from(modal.querySelectorAll('button:not([disabled]), input:not([disabled]), [href], [tabindex]:not([tabindex="-1"])')).filter(el=>!el.hidden&&el.getClientRects().length);
  if(!items.length) return;
  const first=items[0], last=items[items.length-1];
  if(e.shiftKey&&document.activeElement===first){ e.preventDefault(); last.focus(); }
  else if(!e.shiftKey&&document.activeElement===last){ e.preventDefault(); first.focus(); }
}
function fanOpen(){
  _fanServer=(typeof _srvActive!=='undefined'&&_srvActive!=='local')?_srvActive:null;
  let overlay=$('fan-overlay');
  if(!overlay){
    overlay=document.createElement('div');
    overlay.id='fan-overlay';
    overlay.className='app-modal-overlay fan-overlay';
    overlay.setAttribute('aria-hidden','true');
    overlay.innerHTML=`<div id="fan-modal" class="app-modal fan-modal" role="dialog" aria-modal="true" aria-labelledby="fan-title" aria-describedby="fan-sub" tabindex="-1">
      <div class="fan-head">
        <div class="fan-head-copy">
          <h2 id="fan-title" class="app-modal-title fan-title"><svg class="ic"><use href="#ic-gauge"/></svg>Fan control</h2>
          <p id="fan-sub" class="fan-sub">Reading fans&hellip;</p>
        </div>
        <div class="fan-head-actions">
          <span class="dev-pill fan-live"><span class="status-dot on"></span>Live</span>
          <button type="button" class="db-action-btn fan-close" id="fan-close" aria-label="Close fan control"><svg class="ic"><use href="#ic-x"/></svg>Close</button>
        </div>
      </div>
      <div class="fan-banner" id="fan-banner" hidden></div>
      <div class="fan-list" id="fan-list" aria-label="Fans"><div class="empty-state">Reading fans&hellip;</div></div>
      <div class="fan-foot"><span id="fan-foot-note"></span><span id="fan-updated" class="fan-updated"></span></div>
      <div class="fan-sr" id="fan-sr" aria-live="polite" aria-atomic="true"></div>
    </div>`;
    document.body.appendChild(overlay);
    overlay.addEventListener('click',e=>{ if(e.target===overlay) fanClose(); });
    $('fan-close').addEventListener('click',fanClose);
  }
  _fanLastFocus=document.activeElement;
  overlay.classList.add('open');
  overlay.setAttribute('aria-hidden','false');
  document.body.classList.add('fan-open');
  document.addEventListener('keydown',_fanKeydown,true);
  if(_fanState) _fanRender(_fanState);
  fanSyncTile();
  _fanFetch();
  if(_fanTimer) clearInterval(_fanTimer);
  _fanTimer=setInterval(_fanFetch,1000);
  setTimeout(()=>{ const modal=$('fan-modal'); if(modal) modal.focus(); },0);
}
function fanClose(){
  if(_fanTimer){ clearInterval(_fanTimer); _fanTimer=null; }
  _fanDragging=false;
  _fanServer=null;
  _fanState=null; _fanPrev=null; _fanSig='';
  const overlay=$('fan-overlay');
  if(overlay){ overlay.classList.remove('open'); overlay.setAttribute('aria-hidden','true'); }
  document.body.classList.remove('fan-open');
  document.removeEventListener('keydown',_fanKeydown,true);
  fanSyncTile();
  if(_fanLastFocus&&_fanLastFocus.focus){ try{ _fanLastFocus.focus(); }catch(e){} }
  _fanLastFocus=null;
}
async function fanSetMode(id,mode,duty){
  _fanPending[id]='mode';
  try{
    const body={mode}; if(mode==='manual') body.duty=Number(duty)||50;
    const r=await api(fanBase()+'/'+encodeURIComponent(id)+'/mode',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const d=r?await r.json():null;
    if(!r||!r.ok||(d&&d.ok===false)){
      const msg=(d&&(d.error||d.message))||'Could not change the fan speed.';
      _fanError(id,msg); appToast(msg,'err');
    }else{
      _fanError(id,'');
      appToast(mode==='auto'?'Fan handed back to Auto':('Fan set to '+body.duty+'%'),'ok');
    }
  }catch(e){ _fanError(id,'Could not change the fan speed.'); appToast('Could not change the fan speed.','err'); }
  finally{ delete _fanPending[id]; _fanFetch(); }
}
function fanMode(btn){
  const card=btn.closest('.fan-card'); if(!card) return;
  const id=card.dataset.fanId, mode=btn.dataset.mode;
  const range=card.querySelector('.fan-range');
  let duty=range?Number(range.value):50; if(!isFinite(duty)||duty<20) duty=50;
  card.querySelectorAll('.fan-seg').forEach(b=>b.setAttribute('aria-pressed',b.dataset.mode===mode?'true':'false'));
  if(range) range.disabled=mode!=='manual';
  const out=card.querySelector('.fan-slider-val'); if(out) out.textContent=mode==='manual'?(duty+'%'):'Auto';
  fanSetMode(id,mode,duty);
}
function fanSlider(el){
  _fanDragging=true;
  const card=el.closest('.fan-card');
  const out=card&&card.querySelector('.fan-slider-val'); if(out) out.textContent=el.value+'%';
  clearTimeout(_fanSlideRelease);
  _fanSlideRelease=setTimeout(()=>{ _fanDragging=false; },900);
}
function fanSliderDone(el){
  const card=el.closest('.fan-card'); if(!card) return;
  _fanDragging=false;
  clearTimeout(_fanSlideRelease);
  const id=card.dataset.fanId, val=Number(el.value);
  const out=card.querySelector('.fan-slider-val'); if(out) out.textContent=val+'%';
  clearTimeout(_fanDebounce[id]);
  _fanDebounce[id]=setTimeout(()=>{ fanSetMode(id,'manual',val); },350);
}
async function fanRestart(id){
  if(_fanRestarting[id]) return;
  _fanRestarting[id]=true;
  _fanPending[id]='restart';
  const card=_fanCardEl(id);
  if(card) card.classList.add('is-busy');
  const btn=card&&card.querySelector('.fan-restart');
  if(btn){ btn.disabled=true; btn.innerHTML='<svg class="ic"><use href="#ic-refresh-cw"/></svg>Restarting…'; }
  try{
    const r=await api(fanBase()+'/'+encodeURIComponent(id)+'/restart',{method:'POST'});
    const d=r?await r.json():null;
    if(!r||!r.ok||(d&&d.ok===false)){
      const msg=(d&&(d.error||d.message))||'Could not restart the fan.';
      _fanError(id,msg); appToast(msg,'err');
    }else{
      _fanError(id,''); appToast(d.message||'Fan restarted.',d.spinning?'ok':'err');
    }
  }catch(e){ _fanError(id,'Could not restart the fan.'); appToast('Could not restart the fan.','err'); }
  finally{
    delete _fanRestarting[id]; delete _fanPending[id];
    if(card) card.classList.remove('is-busy');
    _fanFetch();
  }
}
async function fanPrepare(btn){
  if(_fanPreparing) return;
  _fanPreparing=true;
  if(btn){ btn.disabled=true; btn.textContent='Enabling…'; }
  try{
    const r=await api(fanBase()+'/prepare',{method:'POST'});
    const d=r?await r.json():null;
    const msg=(d&&(d.message||d.error))||'Could not enable fan control.';
    if(d&&d.ok) appToast(msg,'ok'); else appToast(msg,'err');
  }catch(e){ appToast('Could not enable fan control.','err'); }
  finally{ _fanPreparing=false; _fanSig=''; _fanFetch(); }
}

function applyServerStatic(d){
  if(!d) return;
  const grid=$('device-grid');
  if(!grid){ serverStaticLoaded=true; return; }
  // A frame can land while a copy button is focused. Never steal focus.
  const active=document.activeElement;
  if(active&&grid.contains(active)&&active.tagName==='BUTTON'){ serverStaticLoaded=true; return; }
  grid.innerHTML=renderDeviceInfo(d);
  fanSyncTile();
  serverStaticLoaded=true;
}
async function loadServerStatic(){
  try{
    const r=await api('/api/system/static'); if(!r||!r.ok) return;
    applyServerStatic(await r.json());
  }catch(e){}
}
async function pollServerStats(){
  try{
    const r=await api('/api/system/stats'); if(!r||!r.ok) return;
    applyLocalStats(await r.json());
  }catch(e){}
}
function applyLocalStats(d){
  if(!d) return;
  if(d.cpu_percent!=null) pushHist(cpuHist,d.cpu_percent);
  if(d.ram&&d.ram.percent!=null) pushHist(ramHist,d.ram.percent);
  if(d.net&&d.net.rate_in!=null) pushHist(netInHist,d.net.rate_in);
  if(d.net&&d.net.rate_out!=null) pushHist(netOutHist,d.net.rate_out);
  if(d.cpu_percent!=null){
    const now=$('m-cpu-now'); if(now) now.textContent=d.cpu_percent.toFixed(0)+'%';
    const foot=$('m-cpu-foot');
    if(foot) foot.textContent=`${d.processes||0} procs · uptime ${fmtUptime(d.uptime_seconds||0)}`;
  }
  if(d.ram&&d.ram.percent!=null){
    const now=$('m-ram-now'); if(now) now.textContent=d.ram.percent.toFixed(0)+'%';
    const foot=$('m-ram-foot');
    if(foot) foot.textContent=`${d.ram.used_h||''} / ${d.ram.total_h||''}`+(d.swap&&d.swap.total?` · swap ${d.swap.used_h}`:'');
  }
  if(d.net){
    const netNow=$('m-net-now');
    if(netNow){
      netNow.classList.add('net-now');
      const netHead=netNow.closest('.metric-head');
      if(netHead) netHead.classList.add('net-head');
      netNow.innerHTML=`<span>&darr;${esc(compactRate(d.net.rate_in_h))}</span><span>&uarr;${esc(compactRate(d.net.rate_out_h))}</span>`;
      netNow.title=`In ${d.net.rate_in_h} · Out ${d.net.rate_out_h}`;
    }
    const netFootEl=$('m-net-foot');
    if(netFootEl){
      const netFoot=`total ↓${d.net.total_in_h||''} ↑${d.net.total_out_h||''}`;
      netFootEl.textContent=netFoot;
      netFootEl.title=netFoot;
    }
  }
  if(d.disk&&d.disk.percent!=null){
    const now=$('m-disk-now'); if(now) now.textContent=d.disk.percent.toFixed(0)+'%';
    const foot=$('m-disk-foot'); if(foot) foot.textContent=`${d.disk.used_h||''} / ${d.disk.total_h||''}`;
    // scaleX rather than width: same picture, no layout pass on every sample.
    const fill=$('disk-fill');
    if(fill){
      fill.style.transform='scaleX('+Math.max(0,Math.min(1,d.disk.percent/100)).toFixed(4)+')';
      fill.style.background=barColor(d.disk.percent);
    }
  }
  if(d.load&&d.load['1']!=null){
    const now=$('m-load-now'); if(now) now.textContent=d.load['1'].toFixed(2);
    const foot=$('m-load-foot');
    if(foot) foot.textContent=`${d.load['1']||0} / ${d.load['5']||0} / ${d.load['15']||0}`;
  }
  renderCoreBars(d.cpu_per_core);
  drawLineChart('chart-cpu',[cpuHist],100,['--black']);
  drawLineChart('chart-ram',[ramHist],100,['--black']);
  const netMax=Math.max(1,...netInHist,...netOutHist);
  // drawLineChart resolves a leading "--" through getComputedStyle, so these
  // follow the theme instead of staying light-mode green and orange.
  drawLineChart('chart-net',[netInHist,netOutHist],netMax,['--success','--warn']);
}
function pushHist(a,v){
  if(a.length===0){ for(let i=0;i<HIST_LEN;i++) a.push(v); return; } // full-width from the first sample, not one dot at the right
  a.push(v); if(a.length>HIST_LEN) a.shift();
}
/* Built once, then only the fill is touched. Rebuilding innerHTML every second
   threw the transition away (fresh nodes never transition) and re-laid out the
   row on every tick. scaleY on a bottom-anchored fill stays on the compositor,
   so a 16-core box animates without a single reflow. */
function renderCoreBars(cores, elementId){
  if(!Array.isArray(cores)) return;
  const el=$(elementId||'core-bars'); if(!el) return;
  if(el.childElementCount!==cores.length){
    el.innerHTML=cores.map(()=>'<div class="core-bar"><span></span></div>').join('');
  }
  for(let i=0;i<cores.length;i++){
    const cell=el.children[i], fill=cell.firstElementChild, p=cores[i];
    cell.title=p.toFixed(0)+'%';
    fill.style.transform='scaleY('+Math.max(0.03,p/100).toFixed(3)+')';
    fill.style.background=barColor(p);
  }
}

/* These are CSS backgrounds, never canvas fills, so they can stay as var()
   references. That means no getComputedStyle at all and the bars re-theme
   themselves the instant the theme attribute changes. */
function barColor(p){
  if(p>=90) return 'var(--danger)';
  if(p>=70) return 'var(--warn)';
  return 'var(--black)';
}
function drawLineChart(id,series,max,colors){
  const canvas=$(id); if(!canvas) return;
  const w=canvas.clientWidth||canvas.parentElement.clientWidth;
  const h=canvas.clientHeight||70;
  const dpr=window.devicePixelRatio||1;
  const pw=Math.round(w*dpr), ph=Math.round(h*dpr);
  /* The CSS height is fixed. Resize the backing store in both directions;
     changing only width changed the canvas's intrinsic aspect ratio, which
     made the chart box grow or shrink between polls. */
  if(canvas.width!==pw) canvas.width=pw;
  if(canvas.height!==ph) canvas.height=ph;
  const ctx=canvas.getContext('2d'); ctx.setTransform(dpr,0,0,dpr,0,0); ctx.clearRect(0,0,w,h);
  const grid=getComputedStyle(document.documentElement).getPropertyValue('--gray-100').trim();
  ctx.strokeStyle=grid; ctx.lineWidth=1;
  for(let i=1;i<=2;i++){ const y=(h/3)*i; ctx.beginPath(); ctx.moveTo(0,y); ctx.lineTo(w,y); ctx.stroke(); }
  series.forEach((data,si)=>{
    if(!data.length) return;
    let col=colors[si]||'#0a0a0a';
    if(col.startsWith('--')) col=getComputedStyle(document.documentElement).getPropertyValue(col).trim()||'#0a0a0a';
    const step=w/(HIST_LEN-1); const x0=w-(data.length-1)*step;
    ctx.beginPath();
    data.forEach((v,i)=>{ const x=x0+i*step; const y=h-3-(Math.min(v,max)/max)*(h-6); i===0?ctx.moveTo(x,y):ctx.lineTo(x,y); });
    ctx.strokeStyle=col; ctx.lineWidth=1.6; ctx.lineJoin='round'; ctx.stroke();
    ctx.lineTo(x0+(data.length-1)*step,h); ctx.lineTo(x0,h); ctx.closePath();
    ctx.globalAlpha=0.07; ctx.fillStyle=col; ctx.fill(); ctx.globalAlpha=1;
  });
}

/* ---- server card drill-down ---- */
/* The file browser starts with no path at all rather than at "/": the server
   knows which directory this account is allowed to see, and a staff member
   scoped to their own home was being shown "outside your permitted area"
   because the browser asked for the root of the filesystem first. */
let _srvDetailKind=null, _srvDetailServer=null, _fbPath='', _fbContext=null, _accessDetailId=null;
let _uploadQueue=[], _uploadActive=false, _uploadCancelled=false, _uploadXhr=null;
let _uploadFolder='', _uploadStopResolve=null, _uploadServer=null;
let _ipDetailTarget=null, _ipProfileData=null, _lineDetailObj=null, _lineDetailTitle='';
let _netDetailTimer=null, _netDetailBusy=false, _netOnlyEstablished=true;
/* The live detail keeps its own row order. New sockets are appended and rate
   text is repainted in place, so a connection you are reading cannot be
   shuffled by an unrelated socket opening or by the first rate sample. */
let _netOrder=[], _netRows=new Map(), _netRowsEl=null, _netEmptyRow=null;
let _netTableView='', _netFilterEmptyRow=null;
let _netSeq=0, _netClosed=new Map(), _netPaused=false, _netPausedAt='';
let _netFilter='', _netFilterTimer=null, _netFilterServer=null;
const NET_CLOSED_HOLD_MS=6000;

function resetNetDetailView(){
  _netOrder=[]; _netRows.clear(); _netClosed.clear();
  _netRowsEl=null; _netEmptyRow=null; _netFilterEmptyRow=null; _netTableView='';
  _netSeq=0; _netPaused=false; _netPausedAt='';
  if(_netFilterTimer){ clearTimeout(_netFilterTimer); _netFilterTimer=null; }
}
const _SRV_TITLES={cpu:'CPU: Top Processes',mem:'Memory: Top Processes',net:'Network: Active Connections',disk:'Disk: File Browser'};
/* Which grant each drill-down needs. The server refuses without it either way;
   this is so the person sees a sentence instead of a failed request. */
const _SRV_DETAIL_GRANT={cpu:'cpumem_detail',mem:'cpumem_detail',net:'net_detail'};

function _remoteDetailScope(kind){
  return {cpu:'cpu',mem:'memory',net:'network',disk:'disk'}[kind]||'';
}
function _mayOpenDetail(kind){
  if(_srvDetailServer) return remoteScope(_srvDetailServer,_remoteDetailScope(kind));
  const needed=_SRV_DETAIL_GRANT[kind];
  if(kind==='disk') return (window.MGMT_PERMS||{}).disk_scope!=='none';
  if(!needed) return true;
  return !!(window.MGMT_PERMS||{})[needed];
}
function _detailCanUpload(kind){
  if(kind!=='disk'||!_mayOpenDetail(kind)) return false;
  const allowed=!!((window.MGMT_PERMS||{}).disk_upload);
  if(_srvDetailServer) return remoteScope(_srvDetailServer,'disk')&&allowed;
  return allowed;
}
function _detailServerName(){
  if(!_srvDetailServer) return '';
  const s=remoteServer(_srvDetailServer);
  return s?(s.name||s.host||'Linked server'):'Linked server';
}
function _detailTitle(kind){
  const base=_SRV_TITLES[kind]||'Detail';
  return _srvDetailServer?base+' · '+_detailServerName():base;
}

const _SRV_DENIED={
  cpu:'Seeing which processes are using the CPU needs the "CPU and memory detail" permission.',
  mem:'Seeing which processes are using memory needs the "CPU and memory detail" permission.',
  net:'Seeing active connections needs the "Network detail" permission.',
  disk:'Browsing files needs disk access.',
};

let _srvDetailReturnFocus=null;
function openServerDetail(kind){
  _srvDetailServer=null;
  _openServerDetail(kind);
}
function openRemoteDetail(kind){
  if(_srvActive==='local') return;
  _srvDetailServer=_srvActive;
  _openServerDetail(kind);
}
function _openServerDetail(kind){
  const overlay=$('srv-detail-overlay');
  if(overlay&&!overlay.classList.contains('open')) _srvDetailReturnFocus=document.activeElement;
  stopNetDetailPoll();
  fbCloseMenu();
  closeFbProps();
  if(kind==='net'){
    const key=_srvDetailServer||'local';
    if(_netFilterServer!==key){ _netFilter=''; _netFilterServer=key; }
  }
  if(kind==='disk'){
    const ctx=_srvDetailServer||'local';
    if(_fbContext!==ctx){ _fbPath=''; _fbContext=ctx; }
  }
  _srvDetailKind=kind;
  $('srv-detail-title').textContent=_detailTitle(kind);
  $('srv-detail-overlay').classList.add('open');
  const uploadBtn=$('srv-upload-btn');
  if(uploadBtn) uploadBtn.hidden=!(kind==='disk' && _detailCanUpload(kind));
  if(!_mayOpenDetail(kind)){
    const label={cpu:'CPU',mem:'memory',net:'network',disk:'disk'}[kind]||'this';
    const denied=_srvDetailServer
      ? `This account does not have ${label} access on ${_detailServerName()}.`
      : (_SRV_DENIED[kind]||'You do not have permission to open this.');
    const hint=_srvDetailServer
      ? 'An admin can grant it from Config, User Management, under their linked servers.'
      : 'An admin can grant it from Config, User Management.';
    $('srv-detail-body').innerHTML=`<div class="detail-denied">
      <svg class="ic ic-lg"><use href="#ic-shield-alert"/></svg>
      <p>${esc(denied)}</p>
      <p class="detail-denied-sub">${esc(hint)}</p>
    </div>`;
    return;
  }
  if(window.SrvDetail) SrvDetail.mount(kind);
  loadServerDetail();
  if(kind==='net' && !(window.SrvDetail&&SrvDetail.handles('net'))) startNetDetailPoll();
}

/* Marks the meters that cannot be opened, so the pointer and hover state stop
   promising something that will be refused. */
function applyMetricPermissions(){
  document.querySelectorAll('#local-server-view .metric-card[onclick]').forEach(card=>{
    const m=/openServerDetail\('([a-z]+)'\)/.exec(card.getAttribute('onclick')||'');
    if(!m) return;
    const allowed=_mayOpenDetail(m[1]);
    card.classList.toggle('metric-clickable',allowed);
    card.classList.toggle('metric-locked',!allowed);
    if(!allowed) card.title=_SRV_DENIED[m[1]]||'Not permitted';
  });
}
function closeServerDetail(){
  stopNetDetailPoll();
  if(window.SrvDetail) SrvDetail.unmount();
  fbCloseMenu();
  closeFbProps();
  $('srv-detail-overlay').classList.remove('open');
  _srvDetailKind=null;
  _srvDetailServer=null;
  _uploadServer=null;
  const uploadBtn=$('srv-upload-btn');
  if(uploadBtn) uploadBtn.hidden=true;
  /* The card or row that opened the window keeps the keyboard. */
  const back=_srvDetailReturnFocus;
  _srvDetailReturnFocus=null;
  if(back&&back!==document.body&&back.isConnected&&back.getClientRects().length&&back.focus){
    try{ back.focus(); }catch(e){}
  }
}
/* Refresh repaints only the body of a registered view, so the live graph and
   its samples stay on screen instead of flashing back to nothing. */
function refreshServerDetail(){
  if(window.SrvDetail&&SrvDetail.handles(_srvDetailKind)){ SrvDetail.refresh(); return; }
  loadServerDetail();
}
function startNetDetailPoll(){
  stopNetDetailPoll();
  _netDetailTimer=setInterval(()=>{
    if(_srvDetailKind!=='net'){ stopNetDetailPoll(); return; }
    renderNetDetail(true);
  },1000);
}
function stopNetDetailPoll(){
  if(_netDetailTimer){ clearInterval(_netDetailTimer); _netDetailTimer=null; }
  resetNetDetailView();
}
function setNetEstablishedOnly(on){
  _netOnlyEstablished=!!on;
  resetNetDetailView();
  renderNetDetail();
}
async function loadServerDetail(){
  if(window.SrvDetail&&SrvDetail.dispatch(_srvDetailKind)) return;
  if(_srvDetailKind==='cpu'||_srvDetailKind==='mem') return renderProcDetail(_srvDetailKind);
  if(_srvDetailKind==='net') return renderNetDetail();
  if(_srvDetailKind==='disk') return browseDir(_fbPath);
  if(_srvDetailKind==='ip') return renderIpProfile();
  if(_srvDetailKind==='line') return renderLineDetail();
  if(_srvDetailKind==='access') return renderAccessDetail();
}
async function renderProcDetail(by){
  const b=$('srv-detail-body'); b.innerHTML='<div class="empty-state">Sampling processes…</div>';
  const srv=_srvDetailServer;
  const url=srv
    ? '/api/merge/server/'+encodeURIComponent(srv)+'/processes?by='+encodeURIComponent(by)
    : '/api/system/processes?by='+by;
  try{
    const r=await api(url); if(!r) return;
    const d=await r.json();
    if(_srvDetailServer!==srv) return;
    if(!r.ok){ b.innerHTML=`<div class="empty-state">${esc(d.error||'That server is unreachable.')}</div>`; return; }
    const rows=(d.processes||[]).map(p=>`<tr><td>${esc(p.pid)}</td><td>${esc(p.name)}</td><td>${esc(p.user)}</td>
      <td>${p.cpu==null?'-':`<b>${p.cpu.toFixed(1)}%</b>`}</td><td>${p.mem==null?'-':p.mem.toFixed(1)+'%'}</td>
      <td style="white-space:normal;color:var(--gray-600);">${esc(p.cmd)}</td></tr>`).join('');
    b.innerHTML=`<div style="font-size:12px;color:var(--gray-600);margin-bottom:8px;">Sorted by ${by==='mem'?'memory':'CPU'}. CPU is share of the whole machine.</div>
      <table><thead><tr><th>PID</th><th>Process</th><th>User</th><th>CPU</th><th>Mem</th><th>Command</th></tr></thead>
      <tbody>${rows||'<tr><td colspan="6">No data.</td></tr>'}</tbody></table>`;
  }catch(e){ b.innerHTML=`<div class="empty-state">Failed: ${esc(String(e))}</div>`; }
}
function fmtRate(n){ return fmtBytes(n)+'/s'; }
function netConnKey(c){
  return c.key || `${c.proto}|${c.laddr}|${c.raddr}|${c.pid}`;
}
/* Give every socket a sequence number that survives a poll. The base key alone
   is not enough: a reconnect can reuse an fd, and a new socket must never
   inherit the row someone is reading. A live row keeps its number; a new
   socket gets a new one and can only be appended at the bottom. */
function netAssignKeys(conns){
  const byBase=new Map();
  for(const c of conns){
    const base=netConnKey(c);
    if(!byBase.has(base)) byBase.set(base,[]);
    byBase.get(base).push(c);
  }
  const out=[];
  for(const [base,list] of byBase){
    const previous=[];
    for(const key of _netOrder){
      const tr=_netRows.get(key);
      if(!tr||tr.dataset.netBase!==base||tr.dataset.closed==='1') continue;
      previous.push(Number(tr.dataset.netSeq)||0);
    }
    list.forEach((c,i)=>{
      const seq=previous[i]!=null?previous[i]:++_netSeq;
      out.push({key:base+'~'+seq,base:base,seq:seq,conn:c});
    });
  }
  return out;
}
/* Keep the order the detail view already had. Closed rows stay in place while
   their tombstone is visible, and only genuinely new sockets are appended. */
function netOrderedConnections(items){
  const byKey=new Map(items.map(item=>[item.key,item]));
  const present=new Set(byKey.keys());
  _netOrder=_netOrder.filter(k=>_netRows.has(k)||present.has(k));
  const known=new Set(_netOrder);
  for(const item of items){
    if(!known.has(item.key)){ _netOrder.push(item.key); known.add(item.key); }
  }
  return _netOrder.map(k=>byKey.get(k)).filter(Boolean);
}
function netRowState(c,closed){
  const isAuth=c.process&&c.process.includes('sshd-auth');
  const isSess=c.process&&c.process.includes('sshd-session');
  let background='',stateCell=esc(c.status),processCell=esc(c.process);
  if(closed){
    stateCell='<span class="net-closed">CLOSED</span>';
  }else if(isAuth){
    background='color-mix(in srgb, var(--danger) 8%, transparent)';
    stateCell='<span style="color:var(--danger);font-weight:700;">ESTAB</span>';
    processCell='<span style="color:var(--danger);font-weight:600;">sshd-auth</span> <span style="font-size:10px;color:var(--danger);background:color-mix(in srgb, var(--danger) 12%, transparent);border-radius:3px;padding:1px 5px;">TCP only, NOT authenticated</span>';
  }else if(isSess){
    background='color-mix(in srgb, var(--success) 8%, transparent)';
    stateCell='<span style="color:var(--success);font-weight:700;">ESTAB</span>';
    processCell=`<span style="color:var(--success);font-weight:600;">${esc(c.process)}</span> <span style="font-size:10px;color:var(--success);background:color-mix(in srgb, var(--success) 12%, transparent);border-radius:3px;padding:1px 5px;">SSH authenticated session</span>`;
  }
  if(!closed) processCell+='<span class="net-newtag">new</span>';
  return {background:background,stateCell:stateCell,processCell:processCell};
}
function paintNetRow(tr,c,rateError,closed){
  const state=netRowState(c,closed);
  tr.style.background=state.background;
  const sig=[c.proto,c.laddr,c.raddr,c.status,c.pid,c.process,closed?'closed':'live'].join('|');
  if(tr.dataset.sig!==sig){
    tr.dataset.sig=sig;
    tr.innerHTML=`<td>${esc(c.proto)}</td><td>${esc(c.laddr)}</td><td><b>${esc(c.raddr)}</b></td>`
      +`<td>${netRateCell(c,'rate_in','bytes_in',rateError,closed)}</td>`
      +`<td>${netRateCell(c,'rate_out','bytes_out',rateError,closed)}</td>`
      +`<td>${state.stateCell}</td><td>${esc(c.pid)}</td><td>${state.processCell}</td>`;
  }else if(!closed){
    /* Static cells are unchanged. Repaint only the two live numbers, so the
       browser keeps the row, its selection and the reading position. */
    tr.children[3].innerHTML=netRateCell(c,'rate_in','bytes_in',rateError);
    tr.children[4].innerHTML=netRateCell(c,'rate_out','bytes_out',rateError);
  }
}
function buildNetDetailView(b,only,staleWarn,warn){
  const intro=only
    ? 'Showing established TCP connections only. In and Out are live per-socket rates, sampled every second. Rows keep their place; new connections are added at the bottom. Closed sockets stay in place for a few seconds, then fade out.'
    : 'Showing all sockets. In and Out are live per-socket rates for established TCP connections, sampled every second; listeners show a hyphen. Rows keep their place; new connections are added at the bottom. Closed sockets stay in place for a few seconds, then fade out.';
  b.innerHTML=`<div class="net-tools">
      <div class="net-tools-left">
        <label class="net-filter"><input type="checkbox" ${only?'checked':''} onchange="setNetEstablishedOnly(this.checked)"> Established only</label>
        <input class="net-search" id="net-search" type="search" autocomplete="off" placeholder="Filter address, port, process" aria-label="Filter connections" value="${escAttr(_netFilter)}" oninput="setNetFilter(this.value)">
      </div>
      <div class="net-tools-right">
        <span class="net-newchip" id="net-newchip" hidden></span>
        <button class="net-pause" id="net-pause" type="button" onclick="toggleNetPause()" aria-pressed="false">Pause live</button>
      </div>
    </div>
    <div id="net-alerts">${staleWarn}${warn}</div>
    <div class="net-intro">${intro}</div>
    <div class="net-legend">Per-socket TCP counters. Loopback traffic can appear on both endpoints. On port 22:
      <span style="color:var(--danger);font-weight:600;">sshd-auth</span> = connected but not authenticated · <span style="color:var(--success);font-weight:600;">sshd-session</span> = authenticated shell.</div>
    <table class="net-table"><thead><tr><th>Proto</th><th>Local</th><th>Remote IP</th><th title="Bytes received by this socket">↓ In</th><th title="Bytes sent by this socket">↑ Out</th><th>State</th><th>PID</th><th>Process</th></tr></thead>
    <tbody></tbody></table>`;
  _netTableView=`${_srvDetailServer||'local'}|${only?'est':'all'}`;
  _netRowsEl=b.querySelector('tbody');
  _netOrder=[]; _netRows.clear(); _netClosed.clear();
  _netEmptyRow=null; _netFilterEmptyRow=null;
  netSyncPauseButton();
  applyNetFilter();
}
function netRateCell(c,field,bytesField,rateError,closed){
  if(c.status!=='ESTABLISHED') return '<span class="net-rate muted">-</span>';
  if(!Object.prototype.hasOwnProperty.call(c,bytesField))
    return '<span class="net-rate muted" title="The running service has not loaded per-socket counters. Restart argus-management.">-</span>';
  if(c[bytesField]==null) return '<span class="net-rate muted" title="No per-socket byte counters">-</span>';
  const v=c[field];
  if(v==null){
    if(closed) return '<span class="net-rate muted">-</span>';
    if(rateError) return `<span class="net-rate muted" title="${escAttr(rateError)}">-</span>`;
    return '<span class="net-rate sampling">sampling…</span>';
  }
  const total=`In ${fmtBytes(c.bytes_in)} total · Out ${fmtBytes(c.bytes_out)} total`;
  return `<span class="${closed?'net-rate muted':'net-rate'}" title="${escAttr(total)}">${esc(fmtRate(v))}</span>`;
}
function netMatchesFilter(c){
  if(!_netFilter) return true;
  const needle=_netFilter.toLowerCase();
  return [c.proto,c.laddr,c.raddr,c.process,c.pid,c.status]
    .some(v=>String(v==null?'':v).toLowerCase().includes(needle));
}
function applyNetFilter(){
  if(!_netRowsEl) return;
  let visible=0;
  for(const tr of _netRows.values()){
    const show=netMatchesFilter(tr._lastConn||{});
    tr.hidden=!show;
    if(show) visible++;
  }
  if(_netRows.size&&!visible&&!_netFilterEmptyRow){
    _netFilterEmptyRow=document.createElement('tr');
    _netFilterEmptyRow.innerHTML='<td colspan="8">No connections match that filter.</td>';
    _netRowsEl.appendChild(_netFilterEmptyRow);
  }else if((!_netRows.size||visible)&&_netFilterEmptyRow){
    _netFilterEmptyRow.remove(); _netFilterEmptyRow=null;
  }
}
function setNetFilter(v){
  _netFilter=String(v||'');
  if(_netFilterTimer) clearTimeout(_netFilterTimer);
  _netFilterTimer=setTimeout(applyNetFilter,120);
}
function netSyncPauseButton(){
  const btn=$('net-pause');
  if(!btn) return;
  btn.setAttribute('aria-pressed',_netPaused?'true':'false');
  btn.textContent=_netPaused?'Resume live':'Pause live';
  let note=$('net-paused-note');
  if(_netPaused){
    if(!note){
      note=document.createElement('span');
      note.id='net-paused-note'; note.className='net-paused-note';
      btn.parentNode.insertBefore(note,btn);
    }
    note.textContent='Paused at '+_netPausedAt;
    note.hidden=false;
  }else if(note){
    note.hidden=true; note.textContent='';
  }
}
function toggleNetPause(){
  _netPaused=!_netPaused;
  _netPausedAt=_netPaused
    ? new Date().toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false})
    : '';
  netSyncPauseButton();
  if(!_netPaused) renderNetDetail(true);
}
function netAnchorCapture(){
  const b=$('srv-detail-body');
  if(!b||!_netRowsEl) return null;
  const top=b.getBoundingClientRect().top;
  for(const key of _netOrder){
    const tr=_netRows.get(key);
    if(!tr||tr.hidden) continue;
    const rect=tr.getBoundingClientRect();
    if(rect.bottom>top){
      return {key:key,nextKey:_netOrder[_netOrder.indexOf(key)+1]||'',off:rect.top-top};
    }
  }
  return null;
}
function netAnchorRestore(anchor){
  if(!anchor) return;
  const b=$('srv-detail-body');
  if(!b) return;
  let tr=_netRows.get(anchor.key);
  if(!tr||tr.hidden) tr=anchor.nextKey?_netRows.get(anchor.nextKey):null;
  if(!tr) return;
  const delta=tr.getBoundingClientRect().top-b.getBoundingClientRect().top-anchor.off;
  if(delta) b.scrollTop+=delta;
}
function netSelectionActive(){
  const sel=window.getSelection&&window.getSelection();
  const b=$('srv-detail-body');
  if(!sel||!sel.toString()||!b) return false;
  return b.contains(sel.anchorNode)||b.contains(sel.focusNode);
}
function netUpdateNewChip(){
  const chip=$('net-newchip');
  if(!chip) return;
  const count=_netRowsEl?_netRowsEl.querySelectorAll('.net-row-new').length:0;
  chip.hidden=!count;
  chip.textContent=count?`+${count} new`:'';
}
async function renderNetDetail(silent){
  if(_srvDetailKind!=='net'||_netDetailBusy) return;
  if(_netPaused&&silent) return;
  _netDetailBusy=true;
  const b=$('srv-detail-body');
  let anchor=null;
  if(!silent){
    resetNetDetailView();
    if(b) b.innerHTML='<div class="empty-state">Reading connections…</div>';
  }
  const only=_netOnlyEstablished;
  const srv=_srvDetailServer;
  const netUrl=srv
    ? '/api/merge/server/'+encodeURIComponent(srv)+'/connections'+(only?'?established=1':'')
    : '/api/system/connections'+(only?'?established=1':'');
  try{
    const nr=await api(netUrl); if(!nr) return;
    const d=await nr.json();
    if(_srvDetailKind!=='net'||srv!==_srvDetailServer||only!==_netOnlyEstablished) return;
    if(!nr.ok){ if(!silent&&b) b.innerHTML=`<div class="empty-state">${esc(d.error||'That server is unreachable.')}</div>`; return; }
    if(d.error){ if(!silent&&b) b.innerHTML=`<div class="empty-state">${esc(d.error)}</div>`; return; }
    if(!b) return;
    const conns=d.connections||[];
    const staleCounters=conns.length>0 && !conns.some(c=>Object.prototype.hasOwnProperty.call(c,'bytes_in'));
    const warn=d.rate_error?`<div class="net-warn">${esc(d.rate_error)}</div>`:'';
    const staleWarn=staleCounters
      ? '<div class="net-warn">The running Argus service is still the pre-update process, so it has no per-socket counters. Restart it from a separate shell, then reopen Network: <code>sudo systemctl restart argus-management</code>.</div>'
      : '';
    const empty=only?'No established connections.':'No connections.';
    const viewKey=`${srv||'local'}|${only?'est':'all'}`;
    const rebuild=!silent || _netTableView!==viewKey || !_netRowsEl || !b.contains(_netRowsEl);
    if(rebuild){
      buildNetDetailView(b,only,staleWarn,warn);
    }else{
      const alerts=b.querySelector('#net-alerts');
      if(alerts) alerts.innerHTML=staleWarn+warn;
      // Capture after the fetch, just before the rows change. Capturing before
      // the request would restore an offset from a second ago if the user
      // scrolled while the poll was in flight.
      anchor=netAnchorCapture();
    }
    const items=netAssignKeys(conns);
    const ordered=netOrderedConnections(items);
    const live=new Set(items.map(item=>item.key));
    const now=Date.now();
    for(const [key,tr] of Array.from(_netRows)){
      if(tr.dataset.closed==='1') continue;
      if(live.has(key)) continue;
      tr.dataset.closed='1';
      tr.classList.add('net-row-closed');
      tr.classList.remove('net-row-new');
      _netClosed.set(key,now+NET_CLOSED_HOLD_MS);
      paintNetRow(tr,tr._lastConn||{},d.rate_error,true);
    }
    if(!netSelectionActive()){
      for(const [key,tr] of Array.from(_netRows)){
        if(tr.dataset.closed!=='1') continue;
        if(now<(_netClosed.get(key)||0)) continue;
        if(tr.dataset.fading!=='1'){
          tr.dataset.fading='1';
          tr.classList.add('net-row-fade');
          _netClosed.set(key,now+400);
          continue;
        }
        tr.remove(); _netRows.delete(key); _netClosed.delete(key);
        _netOrder=_netOrder.filter(k=>k!==key);
      }
    }
    for(const item of ordered){
      let tr=_netRows.get(item.key);
      if(!tr){
        tr=document.createElement('tr');
        tr.dataset.netKey=item.key;
        tr.dataset.netBase=item.base;
        tr.dataset.netSeq=String(item.seq);
        tr.classList.add('net-row-new');
        _netRows.set(item.key,tr);
        _netRowsEl.appendChild(tr);
        setTimeout(()=>{ tr.classList.remove('net-row-new'); netUpdateNewChip(); },4000);
      }
      if(tr.dataset.closed==='1') continue;
      tr._lastConn=item.conn;
      paintNetRow(tr,item.conn,d.rate_error,false);
    }
    if(!ordered.length&&!_netEmptyRow&&!_netRows.size){
      _netEmptyRow=document.createElement('tr');
      _netEmptyRow.innerHTML=`<td colspan="8">${empty}</td>`;
      _netRowsEl.appendChild(_netEmptyRow);
    }
    if(ordered.length&&_netEmptyRow){ _netEmptyRow.remove(); _netEmptyRow=null; }
    applyNetFilter();
    netUpdateNewChip();
    netAnchorRestore(anchor);
  }catch(e){ if(!silent&&_srvDetailKind==='net'&&b) b.innerHTML=`<div class="empty-state">Failed: ${esc(String(e))}</div>`; }
  finally{ _netDetailBusy=false; }
}
/* A long name must not eat the extension. The last dot splits the base from
   the suffix, so the base can ellipsize while the suffix stays fully visible.
   A dotfile has no suffix because its leading dot is part of the name. */
function fileNameParts(name){
  const dot=name.lastIndexOf('.');
  if(dot>0 && dot<name.length-1) return [name.slice(0,dot),name.slice(dot)];
  return [name,''];
}
function fileBrowserName(e){
  const name=String(e.name==null?'':e.name);
  const parts=e.is_dir?[name,'']:fileNameParts(name);
  const label=`<span class="fb-label"><span class="fb-stem">${esc(parts[0])}</span>${parts[1]?`<span class="fb-ext">${esc(parts[1])}</span>`:''}</span>`;
  if(e.is_dir){
    return `<span class="fb-name dir" data-path="${escAttr(e.path)}" onclick="browseDir(this.dataset.path)" title="${escAttr(name)}"><svg class="ic" style="color:var(--accent)"><use href="#ic-folder"/></svg>${label}</span>`;
  }
  return `<span class="fb-name" title="${escAttr(name)}"><svg class="ic" style="color:var(--gray-400)"><use href="#ic-file-text"/></svg>${label}</span>`;
}
function fileFormat(e){
  if(e.is_dir) return 'Folder';
  const name=String(e.name==null?'':e.name);
  return fileNameParts(name)[1] || 'No ext';
}
/* ---- file browser: right-click actions -----------------------------------
   One target at a time. The clipboard lives in the page, the server receives
   only the two paths and checks both again. */
let _fbClip=null, _fbMenu=null, _fbMenuTarget=null, _fbMenuRow=null, _fbMenuReturn=null;
function fbServerKey(){ return _srvDetailServer||'local'; }
function fbCanManage(){
  const allowed=!!(window.MGMT_PERMS&&MGMT_PERMS.disk_manage);
  return _srvDetailServer ? remoteScope(_srvDetailServer,'disk')&&allowed : allowed;
}
function fbCanDelete(e){
  if(!e||!e.deletable) return false;
  const allowed=!!(window.MGMT_PERMS&&MGMT_PERMS.disk_delete);
  return _srvDetailServer ? remoteScope(_srvDetailServer,'disk')&&allowed : allowed;
}
function fbCanDownload(e){
  if(!e||!e.downloadable) return false;
  const allowed=!!(window.MGMT_PERMS&&MGMT_PERMS.disk_download);
  return _srvDetailServer ? remoteScope(_srvDetailServer,'disk')&&allowed : allowed;
}
function fbCanCut(e){
  const allowed=!!(window.MGMT_PERMS&&MGMT_PERMS.disk_manage);
  if(!e||!e.deletable) return false;
  return _srvDetailServer ? remoteScope(_srvDetailServer,'disk')&&allowed : allowed;
}
function fbClipBar(){
  if(!_fbClip||_fbClip.server!==fbServerKey()) return '';
  const cut=_fbClip.mode==='cut';
  return `<div class="fb-clip"><svg class="ic"><use href="#${cut?'ic-scissors':'ic-copy'}"/></svg>`+
    `<span>${cut?'Cut':'Copied'} <b>${esc(_fbClip.name)}</b></span>`+
    `<button class="fb-clip-clear" type="button" onclick="fbClearClip()">Clear</button></div>`;
}
function fbClearClip(){
  _fbClip=null;
  if(_srvDetailKind==='disk') browseDir(_fbPath);
}
function fbSetClip(mode,target){
  _fbClip={mode:mode,path:target.path,name:target.name,is_dir:target.is_dir,server:fbServerKey()};
  appToast(mode==='cut'?'Ready to move':'Copied','ok');
  browseDir(_fbPath);
}
/* ---- file browser: search and selection ---------------------------------
   The folder is already on screen, so search filters the rows and never asks
   the server again. Selection is a set of paths; bulk actions read each row's
   own data flags, so a protected item is skipped the same way a single one is. */
let _fbQuery='', _fbSelOn=false, _fbSelAnchor=null;
const _fbSel=new Set();
function fbRowEntry(row){
  return {
    path:row.dataset.path, name:row.dataset.name,
    is_dir:row.dataset.dir==='1',
    is_link:row.dataset.link==='1',
    deletable:row.dataset.deletable==='1',
    downloadable:row.dataset.downloadable==='1',
    size:Number(row.dataset.size||0)
  };
}
function fbSelEntries(){
  const out=[];
  document.querySelectorAll('#fb-list .fb-row[data-path]').forEach(row=>{
    if(_fbSel.has(row.dataset.path)) out.push(fbRowEntry(row));
  });
  return out;
}
function fbSearchHtml(){
  return `<div class="fb-search">`+
    `<svg class="ic" aria-hidden="true"><use href="#ic-search"/></svg>`+
    `<input type="search" id="fb-search-input" placeholder="Search this folder" `+
    `aria-label="Search this folder" autocomplete="off" `+
    `oninput="fbOnSearch(this.value)" onkeydown="fbSearchKey(event)">`+
    `<span class="fb-search-count" id="fb-search-count" aria-live="polite"></span>`+
    `<button class="fb-search-clear" id="fb-search-clear" type="button" hidden `+
    `aria-label="Clear search" onclick="fbClearSearch()">Clear</button>`+
    `</div>`;
}
function fbOnSearch(value){
  _fbQuery=String(value==null?'':value);
  fbApplyFilter();
}
function fbClearSearch(){
  _fbQuery='';
  const input=$('fb-search-input');
  if(input) input.value='';
  fbApplyFilter();
  if(input){ try{ input.focus(); }catch(e){} }
}
function fbSearchKey(ev){
  if(ev.key!=='Escape'||!_fbQuery) return;
  /* Escape belongs to the search box while it holds a query, not to the
     drawer that would otherwise close under it. */
  ev.preventDefault(); ev.stopPropagation();
  fbClearSearch();
}
function fbApplyFilter(){
  const list=$('fb-list');
  if(!list) return;
  const query=_fbQuery.trim();
  const needle=query.toLowerCase();
  const rows=Array.from(list.querySelectorAll('.fb-row[data-path]'));
  let shown=0;
  rows.forEach(row=>{
    const hit=!needle||String(row.dataset.name||'').toLowerCase().indexOf(needle)>=0;
    row.hidden=!hit;
    if(hit) shown++;
  });
  const count=$('fb-search-count');
  if(count) count.textContent=needle?`${shown} of ${rows.length}`:'';
  const clear=$('fb-search-clear');
  if(clear) clear.hidden=!needle;
  const empty=$('fb-search-empty');
  if(empty){
    empty.hidden=!(needle&&!shown);
    if(!empty.hidden) empty.textContent=`No files match "${query}".`;
  }
}
function fbSelBarHtml(){
  return `<div class="fb-selbar" id="fb-selbar" hidden>`+
    `<span class="fb-selcount" id="fb-selcount" aria-live="polite">0 selected</span>`+
    `<button class="fb-selbtn" type="button" onclick="fbSelAll()">Select all</button>`+
    `<button class="fb-selbtn" type="button" onclick="fbSelClear()">Clear</button>`+
    `<button class="fb-selbtn" type="button" onclick="fbSelExit()">Exit select</button>`+
    `</div>`;
}
function fbSyncSelection(){
  const list=$('fb-list');
  if(list) list.classList.toggle('fb-selecting',_fbSelOn);
  document.querySelectorAll('#fb-list .fb-row[data-path]').forEach(row=>{
    row.classList.toggle('selected',_fbSel.has(row.dataset.path));
  });
  const bar=$('fb-selbar');
  if(!bar) return;
  bar.hidden=!(_fbSelOn||_fbSel.size);
  const count=$('fb-selcount');
  if(count) count.textContent=`${_fbSel.size} selected`;
}
function fbSelReset(){
  _fbSel.clear(); _fbSelOn=false; _fbSelAnchor=null;
}
function fbSelEnter(entry){
  if(!entry) return;
  _fbSelOn=true;
  _fbSel.add(entry.path);
  _fbSelAnchor=entry.path;
  fbSyncSelection();
}
function fbSelToggle(path){
  if(_fbSel.has(path)) _fbSel.delete(path); else _fbSel.add(path);
}
function fbSelRange(from,to){
  const rows=Array.from(document.querySelectorAll('#fb-list .fb-row[data-path]'))
    .filter(row=>!row.hidden);
  const a=rows.findIndex(row=>row.dataset.path===from);
  const b=rows.findIndex(row=>row.dataset.path===to);
  if(a<0||b<0){ _fbSel.add(to); return; }
  for(let i=Math.min(a,b);i<=Math.max(a,b);i++) _fbSel.add(rows[i].dataset.path);
}
function fbSelAll(){
  document.querySelectorAll('#fb-list .fb-row[data-path]').forEach(row=>{
    if(!row.hidden) _fbSel.add(row.dataset.path);
  });
  _fbSelOn=true;
  fbSyncSelection();
}
function fbSelClear(){ _fbSel.clear(); fbSyncSelection(); }
function fbSelExit(){ fbSelReset(); fbSyncSelection(); }
/* Capture phase: it runs before the folder name's own onclick, so a click in
   selection mode toggles instead of navigating. In normal mode this handler
   does nothing unless a modifier says the click is about selection. */
function fbRowClick(ev){
  if(_srvDetailKind!=='disk') return;
  const row=ev.target&&ev.target.closest?ev.target.closest('.fb-row[data-path]'):null;
  if(!row) return;
  const list=$('fb-list');
  if(!list||!list.contains(row)) return;
  const modified=ev.ctrlKey||ev.metaKey||ev.shiftKey;
  if(!_fbSelOn&&!modified) return;
  ev.preventDefault(); ev.stopPropagation();
  _fbSelOn=true;
  if(ev.shiftKey&&_fbSelAnchor&&_fbSelAnchor!==row.dataset.path){
    fbSelRange(_fbSelAnchor,row.dataset.path);
  }else{
    fbSelToggle(row.dataset.path);
  }
  _fbSelAnchor=row.dataset.path;
  fbSyncSelection();
}
function fbSelDownload(){
  const entries=fbSelEntries();
  if(!entries.length) return;
  let started=0, skipped=0;
  entries.forEach(entry=>{
    if(!fbCanDownload(entry)){ skipped++; return; }
    /* A short stagger keeps the browser from treating the burst as one
       blocked popup, without holding the page while files arrive. */
    const delay=started*250;
    started++;
    setTimeout(()=>fbDownload(entry),delay);
  });
  if(!started){ appToast('Nothing selected can be downloaded.','err'); return; }
  let msg=`${started} download${started===1?'':'s'} started`;
  if(skipped) msg+=`, ${skipped} skipped`;
  appToast(msg,'ok');
}
function fbDeleteUrl(){
  const srv=_srvDetailServer;
  return srv
    ? '/api/merge/server/'+encodeURIComponent(srv)+'/delete'
    : '/api/system/delete';
}
async function fbDeleteMany(paths){
  const url=fbDeleteUrl();
  let failed=0, firstError='';
  for(const path of paths){
    try{
      const r=await api(url,{method:'DELETE',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({path:path})});
      if(!r) return {aborted:true,failed:failed,firstError:firstError};
      let d={};
      try{ d=await r.json(); }catch(err){}
      if(!r.ok){
        failed++;
        if(!firstError) firstError=d.detail||d.error||'Delete failed';
        continue;
      }
      if(_fbClip&&_fbClip.path===path) _fbClip=null;
    }catch(e){
      failed++;
      if(!firstError) firstError='Network error';
    }
  }
  return {failed:failed,firstError:firstError};
}
async function fbSelDelete(){
  const entries=fbSelEntries();
  const targets=entries.filter(fbCanDelete);
  if(!targets.length){ appToast('Nothing selected can be deleted.','err'); return; }
  const paths=targets.map(entry=>entry.path);
  const listing=paths.slice(0,6).join('\n')+(paths.length>6?`\nand ${paths.length-6} more`:'');
  const title=targets.length===1?'Delete 1 item?':`Delete ${targets.length} items?`;
  const msg=listing+'\n\nEverything inside a deleted folder is removed too. This cannot be undone.';
  if(!(await uiConfirm(title,msg))) return;
  const srv=_srvDetailServer;
  const result=await fbDeleteMany(paths);
  if(result.aborted||_srvDetailServer!==srv) return;
  fbSelReset();
  /* One refresh at the end, after every path has been tried, so the list
     cannot disagree with the selection and stale rows cannot stay checked. */
  browseDir(_fbPath);
  if(result.failed){
    const note=result.firstError?` ${result.firstError}`:'';
    appToast(`${result.failed} of ${targets.length} could not be deleted.${note}`,'err');
  }else{
    appToast(targets.length===1?'Deleted':`Deleted ${targets.length} items`,'ok');
  }
}
function fbShowSelProps(){
  const entries=fbSelEntries();
  if(!entries.length) return;
  const overlay=fbEnsureProps();
  const body=$('fb-props-body');
  const sub=$('fb-props-sub');
  const wasOpen=overlay.classList.contains('open');
  if(!wasOpen) _fbPropsReturn=document.activeElement;
  _fbPropsTarget=null;
  const folders=entries.filter(entry=>entry.is_dir).length;
  const files=entries.length-folders;
  const total=entries.reduce((sum,entry)=>sum+(entry.is_dir?0:entry.size||0),0);
  if(sub){ sub.textContent=_fbPath||'/'; sub.hidden=!sub.textContent; }
  body.innerHTML=`<div class="fb-props-table">
    <div class="srvd-section-title">Selection</div>
    ${fbPropsRow('Items',`${entries.length} selected`)}
    ${fbPropsRow('Files',files)}
    ${fbPropsRow('Folders',folders)}
    ${fbPropsRow('Total size',files?fmtBytes(total):'-')}
    ${fbPropsRow('Folder',_fbPath||'/',{mono:true})}
  </div>`+
    '<div class="fb-props-note">Actions apply to every selected item in this folder.</div>';
  overlay.classList.add('open');
  overlay.setAttribute('aria-hidden','false');
  setTimeout(()=>{ const btn=$('fb-props-close'); if(btn) btn.focus(); },0);
}
function fbEnsureMenu(){
  if(_fbMenu&&document.body.contains(_fbMenu)) return _fbMenu;
  _fbMenu=document.createElement('div');
  _fbMenu.id='fb-menu'; _fbMenu.className='fb-menu srvd-menu';
  _fbMenu.setAttribute('role','menu'); _fbMenu.hidden=true;
  _fbMenu.addEventListener('click',e=>{
    const btn=e.target.closest('[data-action]');
    if(!btn||btn.disabled) return;
    e.preventDefault(); e.stopPropagation();
    const action=btn.dataset.action;
    const target=_fbMenuTarget;
    fbCloseMenu();
    fbRunAction(action,target);
  });
  _fbMenu.addEventListener('keydown',e=>{
    const items=Array.from(_fbMenu.querySelectorAll('.fb-menu-item:not([disabled])'));
    if(!items.length) return;
    const at=items.indexOf(document.activeElement);
    const idx=at<0?0:at;
    if(e.key==='ArrowDown'){ e.preventDefault(); items[(idx+1)%items.length].focus(); }
    else if(e.key==='ArrowUp'){ e.preventDefault(); items[idx===0?items.length-1:idx-1].focus(); }
    else if(e.key==='Home'){ e.preventDefault(); items[0].focus(); }
    else if(e.key==='End'){ e.preventDefault(); items[items.length-1].focus(); }
    else if(e.key==='Tab'){
      /* Tab leaves the menu instead of walking through a list that is about
         to be hidden. Focus goes back to whatever opened it first. */
      const back=_fbMenuReturn;
      fbCloseMenu();
      if(back&&back!==document.body&&back.isConnected&&back.getClientRects().length&&back.focus){
        try{ back.focus(); }catch(err){}
      }
    }
  });
  document.body.appendChild(_fbMenu);
  return _fbMenu;
}
function fbMenuBtn(action,label,icon,disabled,danger){
  return `<button class="fb-menu-item${danger?' danger':''}" type="button" role="menuitem" `+
    `data-action="${action}"${disabled?' disabled':''}><svg class="ic"><use href="#${icon}"/></svg>`+
    `<span>${esc(label)}</span></button>`;
}
function fbOpenMenu(x,y,target,row){
  if(window.SrvDetail) SrvDetail.closeMenu(false);
  const menu=fbEnsureMenu();
  const isDir=!!(target&&target.is_dir);
  const clipHere=_fbClip&&_fbClip.server===fbServerKey();
  const canManage=target?(fbCanManage()&&!target.is_link):true;
  let html='';
  if(target){
    html+=fbMenuBtn('select','Select','ic-check');
    if(isDir) html+=fbMenuBtn('open','Open','ic-folder');
    if(isDir) html+=fbMenuBtn('mkdir','New folder inside','ic-plus',!canManage);
    html+=fbMenuBtn('copy','Copy','ic-copy',!canManage);
    if(isDir) html+=fbMenuBtn('paste','Paste into this folder','ic-clipboard',!clipHere||!canManage);
    html+=fbMenuBtn('cut','Cut','ic-scissors',!fbCanCut(target));
    html+=fbMenuBtn('download',isDir?'Download folder (.zip)':'Download','ic-download',!fbCanDownload(target));
    html+='<div class="fb-menu-sep"></div>';
    html+=fbMenuBtn('rename','Rename','ic-pencil',!canManage);
    html+=fbMenuBtn('delete','Delete','ic-trash-2',!fbCanDelete(target),true);
    html+='<div class="fb-menu-sep"></div>';
    html+=fbMenuBtn('props','Properties','ic-info');
  }else{
    html+=fbMenuBtn('mkdir','New folder','ic-plus',!fbCanManage());
    html+=fbMenuBtn('paste','Paste here','ic-clipboard',!clipHere||!fbCanManage());
    html+=fbMenuBtn('upload','Upload files','ic-upload',!_detailCanUpload('disk'));
    html+=fbMenuBtn('refresh','Refresh','ic-refresh-cw');
  }
  menu.innerHTML=html;
  _fbMenuTarget=target; _fbMenuRow=row||null;
  _fbMenuReturn=document.activeElement;
  if(row) row.classList.add('fb-row-menu');
  fbPlaceMenu(menu,x,y);
}
function fbPlaceMenu(menu,x,y){
  menu.hidden=false;
  menu.scrollTop=0;
  menu.style.left='0px'; menu.style.top='0px';
  const rect=menu.getBoundingClientRect();
  menu.style.left=Math.max(8,Math.min(x,window.innerWidth-rect.width-8))+'px';
  menu.style.top=Math.max(8,Math.min(y,window.innerHeight-rect.height-8))+'px';
  const first=menu.querySelector('.fb-menu-item:not([disabled])');
  if(first) first.focus();
}
/* A selection gets its own menu. Items that only make sense for one path are
   either omitted (open, rename, paste, new folder) or disabled with a label
   that says why, because the clipboard still holds a single target. */
function fbOpenSelMenu(x,y){
  if(window.SrvDetail) SrvDetail.closeMenu(false);
  const menu=fbEnsureMenu();
  const entries=fbSelEntries();
  const count=entries.length;
  const multi=count>1;
  const single=multi?null:entries[0];
  const anyDownload=entries.some(fbCanDownload);
  const anyDelete=entries.some(fbCanDelete);
  let html=`<div class="fb-menu-head">${count} selected</div>`;
  html+=fbMenuBtn('bulk-download',multi?`Download ${count} items`:'Download','ic-download',!anyDownload);
  html+=fbMenuBtn('copy',multi?'Copy (one item only)':'Copy','ic-copy',
    multi||!single||!fbCanManage()||!!(single&&single.is_link));
  html+=fbMenuBtn('cut',multi?'Cut (one item only)':'Cut','ic-scissors',
    multi||!single||!fbCanCut(single));
  html+='<div class="fb-menu-sep"></div>';
  html+=fbMenuBtn('bulk-delete',multi?`Delete ${count} items`:'Delete','ic-trash-2',!anyDelete,true);
  html+=fbMenuBtn('bulk-props','Properties','ic-info');
  html+='<div class="fb-menu-sep"></div>';
  html+=fbMenuBtn('refresh','Refresh','ic-refresh-cw');
  html+=fbMenuBtn('exit-select','Exit select','ic-x');
  menu.innerHTML=html;
  _fbMenuTarget=single; _fbMenuRow=null;
  _fbMenuReturn=document.activeElement;
  fbPlaceMenu(menu,x,y);
}
function fbCloseMenu(restore){
  const back=_fbMenuReturn;
  _fbMenuReturn=null;
  if(_fbMenu) _fbMenu.hidden=true;
  if(_fbMenuRow) _fbMenuRow.classList.remove('fb-row-menu');
  _fbMenuRow=null; _fbMenuTarget=null;
  if(restore&&back&&back!==document.body&&back.isConnected&&back.getClientRects().length&&back.focus){
    try{ back.focus(); }catch(e){}
  }
}
function fbOnContextMenu(ev){
  if(_srvDetailKind!=='disk') return;
  const overlay=$('srv-detail-overlay');
  if(!overlay||!overlay.classList.contains('open')) return;
  const body=$('srv-detail-body');
  if(!body||!body.contains(ev.target)) return;
  /* A right-click inside the search box belongs to the box, not the folder. */
  if(ev.target.closest('input,textarea')) return;
  ev.preventDefault();
  ev.stopPropagation();
  if(_fbSel.size){ fbOpenSelMenu(ev.clientX,ev.clientY); return; }
  if(ev.target.closest('.fb-row[data-nav]')){ fbCloseMenu(); return; }
  const row=ev.target.closest('.fb-row[data-path]');
  const target=row?fbRowEntry(row):null;
  fbOpenMenu(ev.clientX,ev.clientY,target,row);
}
document.addEventListener('contextmenu',fbOnContextMenu);
document.addEventListener('click',fbRowClick,true);
document.addEventListener('click',e=>{
  if(_fbMenu&&!_fbMenu.hidden&&!e.target.closest('#fb-menu')) fbCloseMenu();
});
/* One Escape handler for every detail layer, outermost last: a menu closes
   before the drawer, the drawer before the window. The app dialog swallows
   its own Escape in the capture phase, so it never reaches this one. */
function detailEscape(e){
  if(e.key!=='Escape'||e.defaultPrevented) return;
  /* A higher layer owns Escape while it is up: the upload queue, the fan
     dialog, or one of the app dialogs. */
  if(document.body.classList.contains('app-dialog-open')) return;
  const upload=$('upload-overlay');
  if(upload&&upload.classList.contains('open')) return;
  if(_fbMenu&&!_fbMenu.hidden){ e.preventDefault(); fbCloseMenu(true); return; }
  if(window.SrvDetail&&SrvDetail.menuOpen()){ e.preventDefault(); SrvDetail.closeMenu(); return; }
  const fbProps=$('fb-props-overlay');
  if(fbProps&&fbProps.classList.contains('open')){ e.preventDefault(); closeFbProps(true); return; }
  if(window.SrvDetail&&SrvDetail.propsOpen()){ e.preventDefault(); SrvDetail.closeProps(); return; }
  const overlay=$('srv-detail-overlay');
  if(overlay&&overlay.classList.contains('open')){ e.preventDefault(); closeServerDetail(); }
}
document.addEventListener('keydown',detailEscape);
document.addEventListener('scroll',()=>{
  if(_fbMenu&&!_fbMenu.hidden) fbCloseMenu();
},true);
function fbRunAction(action,target){
  if(action==='select'&&target) return fbSelEnter(target);
  if(action==='bulk-download') return fbSelDownload();
  if(action==='bulk-delete') return fbSelDelete();
  if(action==='bulk-props') return fbShowSelProps();
  if(action==='exit-select') return fbSelExit();
  if(action==='open'&&target) return browseDir(target.path);
  if(action==='refresh') return browseDir(_fbPath);
  if(action==='upload') return pickUploadFile();
  if(action==='mkdir') return fbMkdir(target);
  if(action==='copy'||action==='cut') return fbSetClip(action,target);
  if(action==='paste') return fbPaste(target&&target.is_dir?target.path:_fbPath);
  if(action==='download') return fbDownload(target);
  if(action==='rename') return fbRename(target);
  if(action==='delete') return fbDelete(target);
  if(action==='props') return fbShowProps(target);
}
async function fbPaste(dest){
  if(!_fbClip) return;
  if(_fbClip.server!==fbServerKey()){ appToast('The clipboard belongs to another server.','err'); return; }
  if(dest===_fbClip.path){ appToast('A folder cannot be pasted into itself.','err'); return; }
  const srv=_srvDetailServer;
  const op=_fbClip.mode==='cut'?'move':'copy';
  const url=srv
    ? '/api/merge/server/'+encodeURIComponent(srv)+'/transfer'
    : '/api/system/transfer';
  try{
    const r=await api(url,{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({path:_fbClip.path,dest:dest,mode:op})});
    if(!r) return;
    const d=await r.json();
    if(!r.ok){ appToast(d.detail||d.error||'Paste failed','err'); return; }
    appToast(op==='move'?'Moved':'Copied','ok');
    if(op==='move') _fbClip=null;
    if(_srvDetailServer===srv) browseDir(_fbPath);
  }catch(e){ appToast('Network error','err'); }
}
async function fbMkdir(target){
  const folder=target&&target.is_dir?target.path:_fbPath;
  const name=await uiPrompt('New folder','Name for the new folder.','New folder');
  if(name==null) return;
  const next=String(name).trim();
  if(!next) return;
  if(next.includes('/')||next.includes('\\')){
    appToast('A name cannot contain a slash.','err'); return;
  }
  const srv=_srvDetailServer;
  const url=srv
    ? '/api/merge/server/'+encodeURIComponent(srv)+'/mkdir'
    : '/api/system/mkdir';
  try{
    const r=await api(url,{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({path:folder,name:next})});
    if(!r) return;
    const d=await r.json();
    if(!r.ok){ appToast(d.detail||d.error||'Could not create the folder.','err'); return; }
    appToast('Folder created','ok');
    if(_srvDetailServer===srv) browseDir(_fbPath);
  }catch(e){ appToast('Network error','err'); }
}
function fbDownload(target){
  if(!target) return;
  const srv=_srvDetailServer;
  const base=srv
    ? '/api/merge/server/'+encodeURIComponent(srv)
    : '/api/system';
  const url=BASE+base+(target.is_dir?'/archive':'/download')+'?path='+encodeURIComponent(target.path);
  const a=document.createElement('a');
  a.href=url; a.download=''; a.rel='noopener';
  document.body.appendChild(a); a.click(); a.remove();
}
async function fbRename(target){
  if(!target) return;
  const name=await uiPrompt('Rename', 'New name for "'+target.name+'".', target.name);
  if(name==null) return;
  const next=String(name).trim();
  if(!next||next===target.name) return;
  if(next.includes('/')||next.includes('\\')){
    appToast('A name cannot contain a slash.','err'); return;
  }
  const srv=_srvDetailServer;
  const url=srv
    ? '/api/merge/server/'+encodeURIComponent(srv)+'/rename'
    : '/api/system/rename';
  try{
    const r=await api(url,{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({path:target.path,name:next})});
    if(!r) return;
    const d=await r.json();
    if(!r.ok){ appToast(d.detail||d.error||'Rename failed','err'); return; }
    if(_fbClip&&_fbClip.path===target.path){
      const cut=target.path.lastIndexOf('/');
      _fbClip.path=(cut>=0?target.path.slice(0,cut+1):'')+next;
      _fbClip.name=next;
    }
    appToast('Renamed','ok');
    if(_srvDetailServer===srv) browseDir(_fbPath);
  }catch(e){ appToast('Network error','err'); }
}
async function fbDelete(target){
  if(!target) return;
  const what=target.is_dir?'folder':'file';
  const msg=target.path+'\n\n'+(target.is_dir?'Everything inside this folder will also be deleted. ':'')+
    'This cannot be undone.';
  if(!(await uiConfirm('Delete '+what+'?',msg))) return;
  const srv=_srvDetailServer;
  const url=fbDeleteUrl();
  try{
    const r=await api(url,{method:'DELETE',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({path:target.path})});
    if(!r) return;
    const d=await r.json();
    if(!r.ok){ appToast(d.detail||d.error||'Delete failed','err'); return; }
    if(_fbClip&&_fbClip.path===target.path) _fbClip=null;
    appToast('Deleted','ok');
    if(_srvDetailServer===srv) browseDir(_fbPath);
  }catch(e){ appToast('Network error','err'); }
}
let _fbPropsTarget=null, _fbPropsReturn=null;
function fbEnsureProps(){
  let overlay=$('fb-props-overlay');
  if(overlay) return overlay;
  overlay=document.createElement('div');
  overlay.id='fb-props-overlay'; overlay.className='app-modal-overlay';
  overlay.setAttribute('aria-hidden','true');
  overlay.innerHTML=`<div class="app-modal fb-props-modal srvd-props-modal" role="dialog" aria-modal="true" aria-labelledby="fb-props-title">
    <div class="app-modal-title" id="fb-props-title">Properties</div>
    <div class="srvd-props-sub" id="fb-props-sub" hidden></div>
    <div class="fb-props-body" id="fb-props-body"></div>
    <div class="app-modal-btns"><button class="app-modal-btn primary" id="fb-props-close" type="button">Close</button></div>
  </div>`;
  overlay.addEventListener('click',e=>{ if(e.target===overlay) closeFbProps(true); });
  overlay.querySelector('#fb-props-close').addEventListener('click',()=>closeFbProps(true));
  overlay.addEventListener('keydown',e=>{
    if(e.key!=='Tab') return;
    const items=Array.from(overlay.querySelectorAll('button:not([disabled])'))
      .filter(node=>node.getClientRects().length);
    if(!items.length) return;
    const first=items[0], last=items[items.length-1];
    if(e.shiftKey&&document.activeElement===first){ e.preventDefault(); last.focus(); }
    else if(!e.shiftKey&&document.activeElement===last){ e.preventDefault(); first.focus(); }
  });
  document.body.appendChild(overlay);
  return overlay;
}
function closeFbProps(restore){
  const overlay=$('fb-props-overlay');
  if(overlay){ overlay.classList.remove('open'); overlay.setAttribute('aria-hidden','true'); }
  const back=_fbPropsReturn;
  _fbPropsReturn=null;
  if(restore&&back&&back!==document.body&&back.isConnected&&back.getClientRects().length&&back.focus){
    try{ back.focus(); }catch(e){}
  }
}
function fbPropsRow(label,value,opts){
  opts=opts||{};
  const text=value==null||value===''?'-':String(value);
  const node=`<b${opts.mono?' class="srvd-mono"':''}>${esc(text)}</b>`;
  if(opts.copy&&text!=='-'){
    return `<div class="fb-props-row"><span>${esc(label)}</span><div class="srvd-props-val">${node}`+
      `<button class="srvd-copy" type="button" data-copy="${escAttr(text)}" data-copy-label="${escAttr(label)}" `+
      `title="Copy ${escAttr(label)}" aria-label="Copy ${escAttr(label)}"><svg class="ic"><use href="#ic-copy"/></svg></button></div></div>`;
  }
  return `<div class="fb-props-row"><span>${esc(label)}</span>${node}</div>`;
}
function fbShowPropsRetry(){ if(_fbPropsTarget) fbShowProps(_fbPropsTarget); }
async function fbShowProps(target){
  if(!target) return;
  const overlay=fbEnsureProps();
  const body=$('fb-props-body');
  const sub=$('fb-props-sub');
  const wasOpen=overlay.classList.contains('open');
  if(!wasOpen) _fbPropsReturn=document.activeElement;
  _fbPropsTarget=target;
  if(sub){ sub.textContent=target.path||''; sub.hidden=!target.path; }
  body.innerHTML='<div class="empty-state srvd-state">Reading properties...</div>';
  overlay.classList.add('open');
  overlay.setAttribute('aria-hidden','false');
  setTimeout(()=>{ const btn=$('fb-props-close'); if(btn) btn.focus(); },0);
  const srv=_srvDetailServer;
  const url=srv
    ? '/api/merge/server/'+encodeURIComponent(srv)+'/properties?path='+encodeURIComponent(target.path)
    : '/api/system/properties?path='+encodeURIComponent(target.path);
  try{
    const r=await api(url);
    if(!r) return;
    const d=await r.json();
    if(_srvDetailServer!==srv||_fbPropsTarget!==target){ closeFbProps(); return; }
    if(!r.ok){
      body.innerHTML=`<div class="srvd-state err"><div class="empty-state">${esc(d.detail||d.error||'Could not read that item.')}</div>`+
        '<button class="srvd-btn" type="button" onclick="fbShowPropsRetry()">Try again</button></div>';
      return;
    }
    const cut=d.path?d.path.lastIndexOf('/'):-1;
    const loc=cut>0?d.path.slice(0,cut):'/';
    const createdLabel=d.created_source==='changed'?'Created / changed':'Created';
    if(d.is_dir){
      const items=`${d.files||0} file${d.files===1?'':'s'}, ${d.dirs||0} folder${d.dirs===1?'':'s'}`;
      body.innerHTML=`<div class="fb-props-table">
        <div class="srvd-section-title">Item</div>
        ${fbPropsRow('Name',d.name)}
        ${fbPropsRow('Path',d.path,{mono:true,copy:true})}
        ${fbPropsRow('Location',loc)}
        ${fbPropsRow('Type',d.type)}
        ${fbPropsRow('Contains',items)}
        ${fbPropsRow('Size',(d.size_h||'-')+' total')}
        <div class="srvd-section-title">Times</div>
        ${fbPropsRow(createdLabel,d.created_h)}
        ${fbPropsRow('Modified',d.modified_h)}
      </div>`+
        (d.protected?'<div class="fb-props-note">Some actions are blocked for this item.</div>':'')+
        (d.truncated?'<div class="fb-props-note">The size stops after a very large number of entries.</div>':'')+
        (d.partial?'<div class="fb-props-note">Some folders could not be read.</div>':'');
    }else{
      body.innerHTML=`<div class="fb-props-table">
        <div class="srvd-section-title">Item</div>
        ${fbPropsRow('Name',d.name)}
        ${fbPropsRow('Path',d.path,{mono:true,copy:true})}
        ${fbPropsRow('Location',loc)}
        ${fbPropsRow('Type',d.type)}
        ${fbPropsRow('Size',d.size_h)}
        ${d.is_link?fbPropsRow('Points to',d.link_target,{mono:true,copy:true}):''}
        <div class="srvd-section-title">Times</div>
        ${fbPropsRow(createdLabel,d.created_h)}
        ${fbPropsRow('Modified',d.modified_h)}
      </div>`+
        (d.protected?'<div class="fb-props-note">This item is protected from download and delete.</div>':'');
    }
  }catch(e){
    body.innerHTML=`<div class="srvd-state err"><div class="empty-state">Failed: ${esc(String(e))}</div>`+
      '<button class="srvd-btn" type="button" onclick="fbShowPropsRetry()">Try again</button></div>';
  }
}
async function browseDir(path){
  const srv=_srvDetailServer;
  /* A different folder, a refresh and a server switch all land here, so this
     is the one place search and selection are dropped. */
  _fbQuery=''; fbSelReset();
  _fbPath=path; const b=(window.SrvDetail&&SrvDetail.content())?SrvDetail.content():$('srv-detail-body'); b.innerHTML='<div class="empty-state">Loading folder…</div>';
  const fileUrl=srv
    ? '/api/merge/server/'+encodeURIComponent(srv)+'/files?path='+encodeURIComponent(path)
    : '/api/system/files?path='+encodeURIComponent(path);
  try{
    const r=await api(fileUrl); if(!r) return;
    const d=await r.json();
    if(_srvDetailServer!==srv) return;
    if(!r.ok){
      b.innerHTML=`<div class="fb-crumbs">${esc(path||'/')}</div><div class="empty-state">${esc(d.error||'That server is unreachable.')}</div>`; return;
    }
    if(d.error&&!(d.entries||[]).length){
      b.innerHTML=`<div class="fb-crumbs">${esc(d.path||path)}</div><div class="empty-state">${esc(d.error)}</div>
        ${d.parent?`<div class="fb-row"><span class="fb-name dir" data-path="${escAttr(d.parent)}" onclick="browseDir(this.dataset.path)">↩ Up</span></div>`:''}`; return;
    }
    _fbPath=d.path;
    const up=d.parent?`<div class="fb-row" data-nav="1"><span class="fb-name dir" data-path="${escAttr(d.parent)}" onclick="browseDir(this.dataset.path)">↩ ..</span></div>`:'';
    const rows=(d.entries||[]).map(e=>{
      const name=fileBrowserName(e);
      const format=fileFormat(e);
      const cut=_fbClip&&_fbClip.server===fbServerKey()&&_fbClip.mode==='cut'&&_fbClip.path===e.path;
      return `<div class="fb-row${cut?' fb-cut':''}" data-path="${escAttr(e.path)}" data-name="${escAttr(e.name)}" `+
        `data-dir="${e.is_dir?'1':'0'}" data-link="${e.is_link?'1':'0'}" data-size="${Number(e.size)||0}" `+
        `data-deletable="${e.deletable?'1':'0'}" data-downloadable="${e.downloadable?'1':'0'}">`+
        `<span class="fb-check" aria-hidden="true"><svg class="ic"><use href="#ic-check"/></svg></span>${name}`+
        `<span class="fb-size">${esc(e.size_h||'-')}</span>`+
        `<span class="fb-format${e.is_dir?' dir':''}">${esc(format)}</span></div>`;
    }).join('');
    b.innerHTML=`<div class="fb-crumbs">${esc(d.path)}</div>`+
      fbSearchHtml()+
      `<div class="fb-hint">Right-click a file or folder for more actions.</div>`+
      fbClipBar()+fbSelBarHtml()+
      `<div class="fb-list" id="fb-list">`+
      up+(rows||'<div class="empty-state">Empty folder.</div>')+
      `<div class="empty-state fb-search-empty" id="fb-search-empty" hidden></div></div>`;
    fbApplyFilter();
    fbSyncSelection();
  }catch(e){ b.innerHTML=`<div class="empty-state">Failed: ${esc(String(e))}</div>`; }
}
function pickUploadFile(){
  const input=$('fb-upload-input');
  if(input) input.click();
}
function fmtBytes(n){
  n=Number(n)||0;
  if(n<1024) return Math.round(n)+' B';
  const units=['KB','MB','GB','TB'];
  let i=-1;
  do{ n/=1024; i++; }while(n>=1024 && i<units.length-1);
  return n.toFixed(1)+' '+units[i];
}
/* The dashboard's network value changes every second. Removing the spaces
   keeps both directions on their own fixed lines instead of letting a longer
   "1.2 MB/s" wrap the header and move the chart. */
function compactRate(s){ return String(s||'0 B/s').replace(/\s+/g,''); }
function uploadStatusText(item){
  if(item.status==='waiting') return 'Waiting';
  if(item.status==='uploading') return item.progress>=100?'Saving…':'Uploading '+(item.progress||0)+'%';
  if(item.status==='uploaded') return 'Uploaded';
  if(item.status==='failed') return 'Failed';
  if(item.status==='stopped') return 'Stopped';
  return '';
}
function updateUploadRow(item){
  const row=$('upload-row-'+item.id);
  if(!row) return;
  row.dataset.status=item.status;
  const pct=Math.max(0,Math.min(100,item.progress||0));
  const bar=$('upload-bar-'+item.id);
  if(bar) bar.style.width=pct+'%';
  const track=$('upload-track-'+item.id);
  if(track) track.setAttribute('aria-valuenow',String(Math.round(pct)));
  const status=$('upload-status-'+item.id);
  if(status) status.textContent=uploadStatusText(item);
  const err=$('upload-error-'+item.id);
  if(err){
    err.textContent=item.status==='failed'&&item.error?item.error:'';
    err.hidden=!err.textContent;
  }
  row.title=item.error||'';
}
function updateUploadSummary(){
  if(!_uploadQueue.length) return;
  const total=_uploadQueue.length;
  const done=_uploadQueue.filter(i=>i.status==='uploaded').length;
  const failed=_uploadQueue.filter(i=>i.status==='failed').length;
  const stopped=_uploadQueue.filter(i=>i.status==='stopped').length;
  const totalBytes=_uploadQueue.reduce((s,i)=>s+(i.size||0),0);
  const moved=_uploadQueue.reduce((s,i)=>s+(i.status==='uploaded'?(i.size||0):(i.loaded||0)),0);
  const pct=totalBytes?Math.min(100,Math.round(moved/totalBytes*100)):Math.round(done/total*100);
  const bar=$('upload-overall-bar');
  if(bar) bar.style.width=pct+'%';
  const meter=$('upload-overall-meter');
  if(meter) meter.setAttribute('aria-valuenow',String(pct));
  let text=`${done} of ${total} uploaded`;
  if(failed) text+=`, ${failed} failed`;
  if(stopped) text+=`, ${stopped} stopped`;
  const summary=$('upload-overall-text');
  if(summary) summary.textContent=text;
  const title=$('upload-title');
  if(title){
    if(_uploadActive) title.textContent=total===1?'Uploading file':`Uploading ${total} files`;
    else if(failed) title.textContent='Uploads finished with errors';
    else if(stopped) title.textContent='Uploads stopped';
    else title.textContent='Uploads finished';
  }
  const sub=$('upload-sub');
  if(sub){
    if(_uploadActive){
      const current=_uploadQueue.find(i=>i.status==='uploading');
      sub.textContent=current?(current.progress>=100?`Saving ${current.name}`:`Uploading ${current.name}`):'Preparing…';
    }else if(failed){
      sub.textContent='Some files did not upload.';
    }else if(stopped){
      sub.textContent='The remaining uploads were stopped.';
    }else{
      sub.textContent='All uploads finished.';
    }
  }
  const overall=$('upload-overall');
  if(overall) overall.dataset.state=_uploadActive?'active':failed?'failed':stopped?'stopped':'done';
  const note=$('upload-foot-note');
  if(note) note.textContent=_uploadActive
    ?'Keep this panel open while files upload. Closing it asks before stopping the queue.'
    :'Files that finished uploading stay on the server.';
}
function renderUploadList(){
  const list=$('upload-list');
  if(!list) return;
  list.innerHTML=_uploadQueue.map((item,i)=>{
    const parts=fileNameParts(item.name);
    return `<div class="upload-row" id="upload-row-${i}" data-status="waiting">
      <div class="upload-file">
        <svg class="ic"><use href="#ic-file-text"/></svg>
        <div class="upload-copy">
          <div class="upload-name" title="${escAttr(item.name)}"><span class="fb-stem">${esc(parts[0])}</span>${parts[1]?`<span class="fb-ext">${esc(parts[1])}</span>`:''}</div>
          <div class="upload-size">${esc(fmtBytes(item.size))}</div>
          <div class="upload-error" id="upload-error-${i}" hidden></div>
        </div>
      </div>
      <div class="upload-track" id="upload-track-${i}" role="progressbar" aria-label="Upload progress for ${escAttr(item.name)}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0"><div class="upload-bar" id="upload-bar-${i}"></div></div>
      <div class="upload-status" id="upload-status-${i}">Waiting</div>
    </div>`;
  }).join('');
}
function startUploads(files, folder){
  if(_uploadActive){ appToast('An upload is already running.','err'); return; }
  const chosen=Array.from(files||[]);
  if(!chosen.length) return;
  const overlay=$('upload-overlay');
  if(!overlay){ appToast('The upload panel is missing. Reload the page.','err'); return; }
  _uploadQueue=chosen.map((file,i)=>({
    id:i, file, name:file.name, size:file.size,
    status:'waiting', progress:0, loaded:0, error:''
  }));
  _uploadFolder=folder||'';
  _uploadServer=_srvDetailServer;
  _uploadCancelled=false;
  _uploadActive=true;
  $('upload-title').textContent=chosen.length===1?'Uploading file':`Uploading ${chosen.length} files`;
  $('upload-sub').textContent='Preparing…';
  $('upload-overall-bar').style.width='0%';
  $('upload-overall-meter').setAttribute('aria-valuenow','0');
  $('upload-overall-text').textContent=`0 of ${chosen.length} uploaded`;
  $('upload-overall').dataset.state='active';
  renderUploadList();
  overlay.classList.add('open');
  overlay.setAttribute('aria-hidden','false');
  updateUploadSummary();
  setTimeout(()=>{ const b=$('upload-close-btn'); if(b) b.focus(); },0);
  runUploadQueue();
}
function uploadOne(item, folder, onProgress){
  return new Promise((resolve,reject)=>{
    const xhr=new XMLHttpRequest();
    _uploadXhr=xhr;
    const srv=_uploadServer;
    const endpoint=srv
      ? BASE+'/api/merge/server/'+encodeURIComponent(srv)+'/upload?path='+encodeURIComponent(folder||'')+
        '&name='+encodeURIComponent(item.name)
      : BASE+'/api/system/upload?path='+encodeURIComponent(folder||'')+
        '&name='+encodeURIComponent(item.name);
    xhr.open('POST', endpoint);
    xhr.upload.onprogress=(e)=>{
      if(!e.lengthComputable) return;
      const total=e.total||item.size||1;
      item.loaded=e.loaded;
      item.progress=Math.min(100,Math.round(e.loaded/total*100));
      onProgress();
    };
    xhr.onload=()=>{
      let data={};
      try{ data=JSON.parse(xhr.responseText||'{}'); }catch(_){ }
      if(xhr.status>=200&&xhr.status<300){ resolve(data); return; }
      if(xhr.status===401) location.href=BASE+'/login';
      reject({status:xhr.status,error:data.error||''});
    };
    xhr.onerror=()=>reject({status:0,error:'Network error. Check your connection.'});
    xhr.onabort=()=>reject({aborted:true});
    xhr.onloadend=()=>{ if(_uploadXhr===xhr) _uploadXhr=null; };
    try{ xhr.send(item.file); }
    catch(e){ if(_uploadXhr===xhr) _uploadXhr=null; reject(e); }
  });
}
async function runUploadQueue(){
  for(const item of _uploadQueue){
    if(_uploadCancelled) break;
    if(item.status!=='waiting') continue;
    item.status='uploading';
    item.progress=0;
    item.loaded=0;
    item.error='';
    updateUploadRow(item);
    updateUploadSummary();
    try{
      await uploadOne(item, _uploadFolder, ()=>{ updateUploadRow(item); updateUploadSummary(); });
      item.status='uploaded';
      item.progress=100;
      item.loaded=item.size;
    }catch(e){
      if(e&&e.aborted){ item.status='stopped'; }
      else{
        let message=(e&&e.error)||'';
        if(!message&&e&&e.status===413) message='That file is larger than the server allows.';
        if(!message&&e&&e.status===409) message='A file with that name already exists.';
        if(!message&&e&&e.status===403) message='You do not have permission to upload here.';
        item.status='failed';
        item.error=message||'Upload failed';
      }
    }
    updateUploadRow(item);
    updateUploadSummary();
  }
  if(_uploadCancelled){
    _uploadQueue.forEach(i=>{
      if(i.status==='waiting'){ i.status='stopped'; updateUploadRow(i); }
    });
  }
  const wasCancelled=_uploadCancelled;
  const uploadedTo=_uploadServer;
  _uploadActive=false;
  _uploadCancelled=false;
  _uploadXhr=null;
  updateUploadSummary();
  if(_srvDetailKind==='disk' && _srvDetailServer===uploadedTo) await browseDir(_uploadFolder||_fbPath);
  _uploadServer=null;
  const done=_uploadQueue.filter(i=>i.status==='uploaded').length;
  const failed=_uploadQueue.filter(i=>i.status==='failed').length;
  if(wasCancelled) appToast('Upload stopped','info');
  else if(done&&!failed) appToast(done===1?'File uploaded':`${done} files uploaded`,'ok');
  else if(done&&failed) appToast(`${done} uploaded, ${failed} failed`,'info');
  else if(failed) appToast('Upload failed','err');
}
function stopUploads(){
  _uploadCancelled=true;
  if(_uploadXhr){ try{ _uploadXhr.abort(); }catch(_){ } }
}
function confirmStopUpload(){
  if(_uploadStopResolve) return Promise.resolve(false);
  const waiting=_uploadQueue.filter(i=>i.status==='waiting'||i.status==='uploading').length;
  const done=_uploadQueue.filter(i=>i.status==='uploaded').length;
  const msg=$('upload-stop-msg');
  if(msg){
    let text=waiting===1?'1 file is still uploading or waiting.':`${waiting} files are still uploading or waiting.`;
    if(done) text+=done===1?' 1 file has already uploaded and will stay on the server.':` ${done} files have already uploaded and will stay on the server.`;
    msg.textContent=text+'\n\nStop the remaining uploads?';
  }
  const overlay=$('upload-stop-overlay');
  if(overlay){ overlay.classList.add('open'); overlay.setAttribute('aria-hidden','false'); }
  return new Promise(resolve=>{
    _uploadStopResolve=resolve;
    setTimeout(()=>{ const b=document.querySelector('#upload-stop-overlay .app-modal-btn'); if(b) b.focus(); },0);
  });
}
function resolveUploadStop(yes){
  const overlay=$('upload-stop-overlay');
  if(overlay){ overlay.classList.remove('open'); overlay.setAttribute('aria-hidden','true'); }
  const resolve=_uploadStopResolve;
  _uploadStopResolve=null;
  if(resolve) resolve(!!yes);
  if(!yes) setTimeout(()=>{ const b=$('upload-close-btn'); if(b) b.focus(); },0);
}
function hideUploadPanel(){
  const overlay=$('upload-overlay');
  if(overlay){ overlay.classList.remove('open'); overlay.setAttribute('aria-hidden','true'); }
  const btn=$('srv-upload-btn');
  if(btn&&!btn.hidden) btn.focus();
}
async function closeUploadPanel(){
  if(_uploadActive){
    const stop=await confirmStopUpload();
    if(!stop) return;
    stopUploads();
  }
  hideUploadPanel();
}
function uploadFile(input){
  const files=Array.from(input.files||[]);
  input.value='';
  if(!files.length) return;
  startUploads(files, _fbPath||'');
}
function openAccessDetail(id){ _srvDetailKind='access'; _accessDetailId=id;
  $('srv-detail-title').textContent='Request / Response'; $('srv-detail-overlay').classList.add('open'); renderAccessDetail(); }
async function renderAccessDetail(){
  const b=$('srv-detail-body'); b.innerHTML='<div class="empty-state">Loading response…</div>';
  let d; try{ d=await (await api('/api/system/access-log-entry?id='+_accessDetailId)).json(); }
  catch(e){ b.innerHTML=`<div class="empty-state">Error: ${esc(String(e))}</div>`; return; }
  if(d.error){ b.innerHTML=`<div class="empty-state">${esc(d.error)}</div>`; return; }
  const meta=[['Time',String(d.ts).slice(0,19)],['Method',d.method],['Path',d.path],['Query',d.query||'n/a'],
    ['Status',d.status_code],['Duration',(d.duration_ms??'n/a')+' ms'],['IP',d.ip],['User',d.authed_user||'n/a'],
    ['Content-Type',d.content_type||'n/a'],['Response size',d.response_size!=null?d.response_size.toLocaleString()+' bytes':'n/a']]
    .map(([k,v])=>`<tr><td style="font-weight:700;white-space:nowrap;vertical-align:top;color:var(--gray-600);padding-right:14px;">${esc(k)}</td><td style="font-family:monospace;font-size:12px;word-break:break-all;">${esc(String(v))}</td></tr>`).join('');
  let bodyText=d.response_body;
  if(bodyText==null) bodyText='(no response body captured)';
  else if((d.content_type||'').includes('json')){ try{ bodyText=JSON.stringify(JSON.parse(d.response_body),null,2); }catch(_){} }
  const sc=d.status_code<300?'var(--success)':d.status_code<400?'var(--info)':d.status_code<500?'var(--warn)':'var(--danger)';
  b.innerHTML=`<div style="margin-bottom:6px;"><span style="font-weight:700;color:${sc};font-size:14px;">${d.method} ${esc(d.path)} → ${d.status_code}</span></div>
    <table style="margin-bottom:16px;">${meta}</table>
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:6px;"><div style="font-weight:700;font-size:13px;">Response body</div>
      <span style="font-size:11px;color:var(--gray-600);">${esc(d.content_type||'')}</span>
      <button class="db-action-btn" style="margin-left:auto;font-size:11px;" onclick="copyVal(document.getElementById('access-body-pre').textContent,'Body')">Copy</button></div>
    <pre id="access-body-pre" style="background:var(--gray-50);border:1px solid var(--gray-200);border-radius:6px;padding:12px;max-height:48vh;overflow:auto;font-size:12px;line-height:1.45;white-space:pre-wrap;word-break:break-word;font-family:var(--mono);color:var(--black);">${esc(bodyText)}</pre>`;
}
function openIpDetail(ip){ if(!ip) return; _srvDetailKind='ip'; _ipDetailTarget=ip;
  $('srv-detail-title').textContent='IP '+ip+', full activity'; $('srv-detail-overlay').classList.add('open'); renderIpProfile(); }
function openLineDetail(title,obj){ _srvDetailKind='line'; _lineDetailObj=obj||{}; _lineDetailTitle=title||'Log entry';
  $('srv-detail-title').textContent=_lineDetailTitle; $('srv-detail-overlay').classList.add('open'); renderLineDetail(); }
function renderLineDetail(){
  const b=$('srv-detail-body'); const o=_lineDetailObj||{}; const ip=o.ip||_ipDetailTarget||'';
  const rows=Object.keys(o).map(k=>{ let v=o[k];
    if(v===null||v===undefined||v==='') v='<span style="color:var(--gray-400)">n/a</span>'; else v=esc(String(v));
    return `<tr><td style="font-weight:700;white-space:nowrap;vertical-align:top;color:var(--gray-600);">${esc(k)}</td><td style="font-family:monospace;font-size:12px;word-break:break-all;">${v}</td></tr>`;}).join('');
  b.innerHTML=`${ip?`<div style="margin-bottom:10px;"><button class="db-action-btn" onclick="openIpDetail('${jsStr(ip)}')"><svg class="ic"><use href="#ic-search"/></svg>See everything from ${esc(ip)}</button></div>`:''}
    <table>${rows||'<tr><td>No fields.</td></tr>'}</table>`;
}
async function renderIpProfile(){
  const b=$('srv-detail-body'); const ip=_ipDetailTarget;
  b.innerHTML='<div class="empty-state">Gathering everything for '+esc(ip)+'…</div>';
  let d; try{ d=await (await api('/api/system/ip-profile?ip='+encodeURIComponent(ip))).json(); }
  catch(e){ b.innerHTML=`<div class="empty-state">Failed: ${esc(String(e))}</div>`; return; }
  if(d.error){ b.innerHTML=`<div class="empty-state">Error: ${esc(d.error)}</div>`; return; }
  _ipProfileData=d; const s=d.summary||{};
  const card=(label,val,color)=>`<div class="metric-card" style="min-width:120px;"><div class="metric-head"><span class="metric-title">${label}</span><span class="metric-now" style="${color?'color:'+color:''}">${val}</span></div></div>`;
  const blocked=s.blocked?`<span style="background:color-mix(in srgb, var(--danger) 12%, transparent);color:var(--danger);padding:2px 9px;border-radius:4px;font-weight:700;">BLOCKED</span>`:`<button class="db-action-btn" onclick="blockIpFromProfile('${jsStr(ip)}')">Block this IP</button>`;
  const users=(s.usernames||[]).filter(Boolean);
  const section=(title,inner)=>`<div style="margin-top:18px;"><div style="font-weight:700;font-size:13px;margin-bottom:6px;">${title}</div>${inner}</div>`;
  const none='<div style="color:var(--gray-400);font-size:12px;">None.</div>';
  const http=d.http||{};
  const httpRows=(http.recent||[]).slice(0,60).map((r,i)=>`<tr style="cursor:pointer;" onclick="openLineDetail('HTTP request',_ipProfileData.http.recent[${i}])"><td style="font-size:11px;white-space:nowrap;">${esc(String(r.ts).slice(0,19))}</td><td style="font-weight:700;">${esc(r.method)}</td><td style="font-family:monospace;font-size:11px;">${esc(r.path)}</td><td>${esc(r.status_code)}</td><td style="font-size:11px;color:var(--gray-600);">${esc(r.authed_user||'n/a')}</td></tr>`).join('');
  const topPaths=(http.top_paths||[]).map(p=>`<span style="display:inline-block;background:var(--gray-100);border-radius:3px;padding:1px 7px;margin:2px;font-size:11px;font-family:monospace;">${esc(p.path)} <b>×${p.count}</b></span>`).join('');
  const wl=d.web_logins||{};
  const wlRows=(wl.recent||[]).slice(0,40).map((r,i)=>`<tr style="cursor:pointer;${r.success?'':'background:color-mix(in srgb, var(--danger) 5%, transparent)'}" onclick="openLineDetail('Web login',_ipProfileData.web_logins.recent[${i}])"><td style="font-size:11px;white-space:nowrap;">${esc(String(r.ts).slice(0,19))}</td><td style="font-family:monospace;">${esc(r.username||'n/a')}</td><td style="color:${r.success?'var(--success)':'var(--danger)'};font-weight:700;">${r.success?'OK':'FAIL'}</td><td>${(!r.success&&r.tried_password)?`<code style="font-size:11px;color:var(--danger);">${esc(r.tried_password)}</code>`:'<span style="color:var(--gray-400)">n/a</span>'}</td></tr>`).join('');
  const sess=(d.sessions||[]).map((r,i)=>`<tr style="cursor:pointer;" onclick="openLineDetail('Web session',_ipProfileData.sessions[${i}])"><td style="font-size:11px;white-space:nowrap;">${esc(String(r.login_at).slice(0,19))}</td><td style="font-family:monospace;">${esc(r.username)}</td><td>${esc(r.status)}</td><td style="font-size:11px;color:var(--gray-600);">${esc(String(r.logout_at||'').slice(0,19)||'n/a')}</td></tr>`).join('');
  const ssh=d.ssh||{};
  const sshRows=(ssh.recent||[]).slice(0,40).map((r,i)=>`<tr style="cursor:pointer;" onclick="openLineDetail('SSH event',_ipProfileData.ssh.recent[${i}])"><td style="font-size:11px;white-space:nowrap;">${esc(String(r.ts).slice(0,19))}</td><td>${esc(r.event_type)}</td><td>${esc(r.username||'n/a')}</td><td style="font-family:monospace;font-size:10px;">${esc(r.fingerprint||'')}</td></tr>`).join('');
  b.innerHTML=`<div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:6px;">
      ${card('HTTP requests',s.http_requests??0)}${card('Login attempts',s.web_login_attempts??0)}${card('Failed logins',s.web_login_failed??0,(s.web_login_failed?'var(--danger)':''))}${card('Sessions',s.sessions??0)}${card('SSH events',s.ssh_events??0)}</div>
    <div style="margin:6px 0 2px;">${blocked}${users.length?`<span style="margin-left:10px;font-size:12px;color:var(--gray-600);">Accounts seen: ${users.map(u=>`<b>${esc(u)}</b>`).join(', ')}</span>`:''}</div>
    <div style="font-size:11px;color:var(--gray-500);">First seen ${esc(http.first||'n/a')} • last ${esc(http.last||'n/a')} • ${http.distinct_paths??0} distinct paths</div>
    ${section(`HTTP access (${http.total??0}), most-hit paths`,topPaths||none)}
    ${(http.recent||[]).length?`<table><thead><tr><th>Time</th><th>Method</th><th>Path</th><th>Status</th><th>User</th></tr></thead><tbody>${httpRows}</tbody></table>`:''}
    ${section(`Web-panel logins (${wl.total??0}, ${wl.failed??0} failed)`,(wl.recent||[]).length?`<table><thead><tr><th>Time</th><th>Username</th><th>Result</th><th>Tried password</th></tr></thead><tbody>${wlRows}</tbody></table>`:none)}
    ${section(`Sessions (${(d.sessions||[]).length})`,(d.sessions||[]).length?`<table><thead><tr><th>Login</th><th>User</th><th>Status</th><th>Logout</th></tr></thead><tbody>${sess}</tbody></table>`:none)}
    ${section(`SSH events (${ssh.total??0}, ${ssh.failed??0} failed)`,(ssh.recent||[]).length?`<table><thead><tr><th>Time</th><th>Event</th><th>User</th><th>Fingerprint</th></tr></thead><tbody>${sshRows}</tbody></table>`:none)}
    <div style="margin-top:14px;font-size:11px;color:var(--gray-500);">Tip: click any row above for the full record.</div>`;
}
async function blockIpFromProfile(ip){
  if(!(await appConfirm('Block '+ip+' from the web panel?',{title:'Block IP',danger:true}))) return;
  try{ await api('/api/system/web-block',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip,note:'Blocked from IP profile'})});
    appToast('Blocked '+ip,'ok'); renderIpProfile(); }catch(e){ appToast('Block failed: '+e,'err'); }
}

/* ---- server configuration + SSH on/off ---- */
async function loadServerConfig(){
  try{
    const r=await api('/api/system/config'); if(r&&r.ok){ const d=await r.json();
      if($('cfg-host')) $('cfg-host').value=d.host; if($('cfg-port')) $('cfg-port').value=d.port;
      const chips=[d.default_host,d.public_host,'127.0.0.1'].filter(Boolean);
      if($('host-chips')) $('host-chips').innerHTML=chips.map(c=>`<span class="host-chip" onclick="document.getElementById('cfg-host').value='${jsStr(c)}'">${esc(c)}</span>`).join('');
      const live=(d.running_host&&d.running_port)?`Currently serving on <strong>http://${esc(d.running_host)}:${d.running_port}</strong>.`:'';
      const pending=((d.host!==d.running_host||d.port!==d.running_port)&&d.running_host)?` <span class="cfg-warn">Saved ${esc(d.host)}:${d.port} applies after restart.</span>`:'';
      if($('cfg-running')) $('cfg-running').innerHTML=live+pending;
    }
  }catch(e){}
  loadSshStatus();
  loadSshKeyStatus();
  loadLinkedServers();
  loadMergeRequests();
}

/* ---- linked management servers ---- */
let _linkedServers=[];
function mergeStatusChip(status){
  const key=String(status||'pending').toLowerCase();
  const text={connected:'Connected',pending:'Waiting for approval',denied:'Denied',
              down:'Down',allowed:'Connected'}[key]||key;
  return `<span class="merge-status ${escAttr(key)}"><span class="status-dot"></span>${esc(text)}</span>`;
}
function mergeVersionWarningText(s){
  if(!s) return '';
  const status=String(s.status||'').toLowerCase();
  if(status!=='connected'&&status!=='allowed') return '';
  const local=String(s.local_version||'');
  const remote=String(s.remote_version||'');
  /* An empty remote_version means the other panel did not send one. That is
     not a mismatch, and the old "update both panels" banner was alarmist and
     often appeared for a healthy link whose status reply simply omitted it.
     The backend also knows that one install may report a release plus a git
     revision while a copied install reports the release alone. Trust its
     version_mismatch flag instead of comparing the raw strings here. */
  if(!remote||!local) return '';
  if(s.version_mismatch!==undefined) return s.version_mismatch
    ? `The device is connected, but the Argus Management versions do not match. The client is ${remote}; yours is ${local}. Please match them.`
    : '';
  const split=v=>{const parts=String(v).split('+',2);return {release:parts[0].trim(),build:(parts[1]||'').trim()};};
  const a=split(local), b=split(remote);
  if(a.release!==b.release) return `The device is connected, but the Argus Management versions do not match. The client is ${remote}; yours is ${local}. Please match them.`;
  if(a.build&&b.build&&a.build!==b.build) return `The device is connected, but the Argus Management versions do not match. The client is ${remote}; yours is ${local}. Please match them.`;
  return '';
}
function mergeTargetText(s){
  const scheme=String(s.scheme||'http').toLowerCase();
  const port=Number(s.port)||(scheme==='https'?443:80);
  const path=s.base_path||'';
  const host=String(s.host||'');
  const shownHost=(host.includes(':')&&!host.startsWith('['))?'['+host+']':host;
  const defaultPort=(scheme==='https'&&port===443)||(scheme==='http'&&port===80);
  return `${scheme}://${shownHost}${defaultPort?'':':'+port}${path}`;
}
async function loadLinkedServers(){
  const el=$('merge-server-list'); if(!el) return;
  el.innerHTML='<div class="empty-state">Loading&hellip;</div>';
  try{
    const d=await getJSON('/api/config/servers'); if(!d) return;
    if(d.identity){
      const name=$('merge-local-name'), uid=$('merge-local-id'), key=$('merge-local-key');
      if(name) name.textContent=d.identity.label||'This server';
      if(uid) uid.textContent=d.identity.server_uid||'';
      if(key) key.value=d.identity.key||'';
    }
    if(d.version&&$('merge-local-version')) $('merge-local-version').textContent='v'+d.version;
    _linkedServers=d.servers||[];
    renderLinkedServers();
  }catch(e){ el.innerHTML='<div class="empty-state">Could not read linked servers.</div>'; }
}
function renderLinkedServers(){
  const el=$('merge-server-list'); if(!el) return;
  if(!_linkedServers.length){
    el.innerHTML='<div class="empty-state">No linked servers yet. Add one above.</div>';
    return;
  }
  el.innerHTML=_linkedServers.map((s,i)=>{
    const err=s.last_error?`<div class="merge-err">${esc(s.last_error)}</div>`:'';
    const warning=mergeVersionWarningText(s);
    const versionWarn=warning?`<div class="merge-version-warn">${esc(warning)}</div>`:'';
    const hostLine=s.approved
      ? `This host is managing it using <b>${esc(s.remote_hostname||s.host)}</b>.`
      : (s.server_uid
        ? `Waiting for <b>${esc(s.remote_hostname||s.host)}</b> to allow this panel.`
        : `Waiting for <b>${esc(s.host)}</b> to answer.`);
    return `<div class="merge-row">
      <div class="merge-row-main">
        <div class="merge-row-top"><b>${esc(s.name||s.host)}</b>${mergeStatusChip(s.status)}</div>
        <div class="merge-row-sub">${esc(mergeTargetText(s))}</div>
        <div class="merge-row-sub">${hostLine}</div>${versionWarn}${err}
      </div>
      <div class="merge-row-actions">
        <button class="db-action-btn merge-arrow" title="Move up" onclick="moveLinkedServer('${jsStr(s.id)}',-1)"${i===0?' disabled':''}>&uarr;</button>
        <button class="db-action-btn merge-arrow" title="Move down" onclick="moveLinkedServer('${jsStr(s.id)}',1)"${i===_linkedServers.length-1?' disabled':''}>&darr;</button>
        <button class="db-action-btn" onclick="retryLinkedServer('${jsStr(s.id)}')"><svg class="ic"><use href="#ic-refresh-cw"/></svg>Retry</button>
        <button class="db-action-btn" title="Replace the stored private key" onclick="replaceLinkedServerKey('${jsStr(s.id)}')"><svg class="ic"><use href="#ic-lock-keyhole"/></svg>Key</button>
        <button class="db-action-btn merge-danger" onclick="removeLinkedServer('${jsStr(s.id)}')"><svg class="ic"><use href="#ic-trash-2"/></svg></button>
      </div>
    </div>`;
  }).join('');
}
async function loadMergeRequests(){
  const el=$('merge-request-list'); if(!el) return;
  el.innerHTML='<div class="empty-state">Loading&hellip;</div>';
  try{
    const d=await getJSON('/api/config/servers/requests'); if(!d) return;
    const rows=d.requests||[];
    if(!rows.length){ el.innerHTML='<div class="empty-state">No panel has asked for access.</div>'; return; }
    el.innerHTML=rows.map(r=>{
      const pending=r.status==='pending';
      const allowed=r.status==='allowed';
      const warning=mergeVersionWarningText(r);
      const versionWarn=warning?`<div class="merge-version-warn">${esc(warning)}</div>`:'';
      const action=pending
        ? `<button class="save-btn merge-allow" onclick="decideMergeRequest('${jsStr(r.server_uid)}','allow')">Allow</button>
           <button class="db-action-btn merge-danger" onclick="decideMergeRequest('${jsStr(r.server_uid)}','deny')">Deny</button>`
        : allowed
          ? `<span class="merge-locked" title="Only the managing panel can remove this link"><svg class="ic"><use href="#ic-lock-keyhole"/></svg>Managed</span>`
          : `<button class="save-btn merge-allow" onclick="decideMergeRequest('${jsStr(r.server_uid)}','allow')">Allow</button>`;
      return `<div class="merge-row">
        <div class="merge-row-main">
          <div class="merge-row-top"><b>${esc(r.hostname||r.host||r.server_uid)}</b>${mergeStatusChip(allowed?'connected':r.status)}</div>
          <div class="merge-row-sub">${esc(r.host||r.server_uid)}</div>
          <div class="merge-row-sub">${allowed?'Allowed: '+esc(r.hostname||r.host||'that panel')+' may manage this server. Only that panel can remove the link.':'Asked '+esc(String(r.requested_at||'').slice(0,19))}</div>${versionWarn}
        </div>
        <div class="merge-row-actions">${action}</div>
      </div>`;
    }).join('');
  }catch(e){ el.innerHTML='<div class="empty-state">Could not read access requests.</div>'; }
}
async function addLinkedServer(){
  const fb=$('merge-add-feedback'), btn=$('merge-add-btn');
  fb.textContent=''; fb.className='save-feedback';
  const host=($('merge-host').value||'').trim();
  const key=($('merge-key').value||'').trim();
  if(!host){ fb.textContent='Enter the server host.'; fb.classList.add('err'); return; }
  if(!key){ fb.textContent='Paste that server\'s private key.'; fb.classList.add('err'); return; }
  btn.disabled=true; fb.textContent='Contacting that server…'; fb.classList.add('info');
  try{
    const r=await api('/api/config/servers',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({name:($('merge-name').value||'').trim(),host,
        port:($('merge-port').value||'').trim(),path:($('merge-path').value||'').trim(),key})});
    const d=await r.json();
    if(!r.ok){ fb.textContent=d.error||'Could not add that server.'; fb.classList.add('err'); }
    else{
      const hs=d.handshake||{};
      const versionWarning=mergeVersionWarningText(hs);
      if(hs.ok&&hs.status==='connected'&&versionWarning){
        fb.textContent='Server linked. '+versionWarning;
        fb.classList.add('warn');
      }else if(hs.ok&&hs.status==='connected'){
        fb.textContent='Server linked. It appears in the Server page.';
        fb.classList.add('ok');
      }else if(hs.status==='denied'){
        fb.textContent='Saved. That panel has denied this server; its admin must allow it in Server Configuration.';
        fb.classList.add('err');
      }else if(hs.status==='key_mismatch'){
        fb.textContent='Saved, but that panel already has a different key for this server. Remove the link there and re-add it, or replace the key here.';
        fb.classList.add('err');
      }else if(hs.ok){
        fb.textContent='Request sent. That panel\'s admin must allow it in Server Configuration before the server appears.';
        fb.classList.add('info');
      }else{
        fb.textContent='Saved, but that server did not answer: '+(hs.error||'unreachable')+'. Retry when it is up.';
        fb.classList.add('err');
      }
      $('merge-key').value=''; $('merge-host').value=''; $('merge-name').value='';
      loadLinkedServers(); loadMergeRequests();
    }
  }catch(e){ fb.textContent='Request failed.'; fb.classList.add('err'); }
  btn.disabled=false;
}
function copyMergeKey(){ copyVal(($('merge-local-key')||{}).value||'','Private key'); }
async function rotateMergeKey(){
  if(!(await uiConfirm('Rotate this server\'s private key?',
       'Every other panel that links to this one must be given the new key. Until then their requests stop working.'))) return;
  try{
    const r=await api('/api/config/servers/rotate-key',{method:'POST'});
    const d=await r.json();
    if(!r.ok){ appToast(d.error||'Could not rotate the key','err'); return; }
    if(d.identity&&$('merge-local-key')) $('merge-local-key').value=d.identity.key||'';
    appToast('Private key rotated','ok');
  }catch(e){ appToast('Request failed','err'); }
}
async function retryLinkedServer(id){
  try{
    const r=await api('/api/config/servers/'+encodeURIComponent(id)+'/retry',{method:'POST'});
    const d=await r.json();
    if(!r.ok){ appToast(d.error||'Retry failed','err'); return; }
    const st=(d.result||{}).status;
    const versionWarning=mergeVersionWarningText(d.result||{});
    const msg=st==='connected'?'Server is connected'
      :st==='pending'?'Still waiting for approval'
      :st==='denied'?'That panel has not allowed this server'
      :(d.result&&d.result.error)||'Retry failed';
    appToast(versionWarning?versionWarning:msg,
             versionWarning?'err':st==='connected'?'ok':st==='pending'||st==='denied'?'info':'err',10000);
    loadLinkedServers(); loadMergeRequests();
  }catch(e){ appToast('Request failed','err'); }
}
async function replaceLinkedServerKey(id){
  const hit=_linkedServers.find(s=>s.id===id)||{};
  const name=hit.name||hit.host||'this server';
  const key=await uiPrompt('Replace the private key',
    'Paste the new private key for '+name+'. It replaces the stored key and contacts that panel again.','');
  if(key===null) return;
  if(!key.trim()){ appToast('No key entered','err'); return; }
  try{
    const r=await api('/api/config/servers/'+encodeURIComponent(id)+'/key',{method:'POST',
      headers:{'Content-Type':'application/json'},body:JSON.stringify({key:key.trim()})});
    const d=await r.json();
    if(!r.ok){ appToast(d.error||'Could not replace the key','err'); return; }
    const st=(d.result||{}).status, hsErr=(d.result||{}).error;
    const msg=st==='connected'?'Key replaced, server connected'
      :st==='pending'?'Key replaced, waiting for approval'
      :st==='denied'?'Key replaced, but that panel has not allowed this server'
      :st==='key_mismatch'?'Key replaced, but that panel is linked to a different key. Remove and re-add the link there.'
      :'Key replaced; '+(hsErr||'the server did not answer');
    appToast(msg,st==='connected'?'ok':st==='pending'||st==='denied'?'info':'err',7000);
    loadLinkedServers(); loadMergeRequests();
  }catch(e){ appToast('Request failed','err'); }
}
async function removeLinkedServer(id){
  const hit=_linkedServers.find(s=>s.id===id)||{};
  const name=hit.name||hit.host||'The linked server';
  if(!(await uiConfirm('Remove this server?',name+' will disappear from the Server page, and every staff rule for it is removed.'))) return;
  try{
    let r=await api('/api/config/servers/'+encodeURIComponent(id),{method:'DELETE'});
    if(!r) return;
    let d=await r.json();
    if(!r.ok&&r.status===502&&d.can_force){
      const go=await uiConfirm('Remove it locally?',
        (d.error||'That panel did not confirm the removal.')+'\n\nIt may keep an old entry until it is online. Remove locally anyway?',
        {okText:'Remove locally',danger:true});
      if(!go) return;
      r=await api('/api/config/servers/'+encodeURIComponent(id)+'?force=1',{method:'DELETE'});
      if(!r) return;
      d=await r.json();
      if(!r.ok){ appToast(d.error||'Could not remove it','err'); return; }
      appToast(d.warning||'Server removed locally','info',8000);
      loadLinkedServers(); loadMergeRequests();
      return;
    }
    if(!r.ok){ appToast(d.error||'Could not remove it','err'); return; }
    appToast('Server removed and the other panel cleaned up','ok');
    loadLinkedServers(); loadMergeRequests();
  }catch(e){ appToast('Request failed','err'); }
}
async function moveLinkedServer(id,delta){
  const ids=_linkedServers.map(s=>s.id), at=ids.indexOf(id), to=at+delta;
  if(at<0||to<0||to>=ids.length) return;
  ids.splice(to,0,ids.splice(at,1)[0]);
  try{
    const r=await api('/api/config/servers/reorder',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ids})});
    if(!r||!r.ok){ appToast('Could not reorder','err'); return; }
    loadLinkedServers();
  }catch(e){ appToast('Request failed','err'); }
}
async function decideMergeRequest(uid,action){
  const allow=action==='allow';
  const verb=allow?'Allow this server?':'Deny this request?';
  if(!(await uiConfirm(verb,'The other panel will see the change the next time it checks in.',{danger:!allow}))) return;
  try{
    const r=await api('/api/config/servers/requests/'+encodeURIComponent(uid),{method:'POST',
      headers:{'Content-Type':'application/json'},body:JSON.stringify({action})});
    const d=await r.json();
    if(!r.ok){ appToast(d.error||'Could not save that decision','err'); return; }
    appToast(allow?'Server allowed':'Access denied','ok');
    loadMergeRequests();
  }catch(e){ appToast('Request failed','err'); }
}

async function saveServerConfig(){
  const host=$('cfg-host').value.trim(), port=parseInt($('cfg-port').value,10);
  const fb=$('cfg-feedback'), btn=$('cfg-save-btn'); fb.textContent=''; fb.className='save-feedback'; btn.disabled=true;
  try{
    const r=await api('/api/system/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({host,port})});
    const d=await r.json();
    if(!r.ok){ fb.textContent=d.error||'Save failed'; fb.classList.add('err'); }
    else{ fb.textContent=d.needs_restart?`Saved ${d.host}:${d.port}. Restart to apply.`:`Saved ${d.host}:${d.port}.`; fb.classList.add('ok'); loadServerConfig(); }
  }catch(e){ fb.textContent='Request failed: '+e; fb.classList.add('err'); }
  btn.disabled=false;
}
async function loadSshStatus(){
  const stateEl=$('ssh-state'), btn=$('ssh-toggle-btn'); if(!stateEl||!btn) return; btn.disabled=true;
  try{
    const r=await api('/api/system/ssh-status'); const d=await r.json();
    if(!r.ok||d.error){ stateEl.textContent='Status error: '+esc(d.error||'unknown'); return; }
    const on=!!d.active;
    stateEl.innerHTML=`SSH is <b style="color:${on?'var(--success)':'var(--danger)'}">${on?'ON':'OFF'}</b> <span style="color:var(--gray-500);">(${esc(d.state)}, on boot: ${esc(d.enabled)})</span>`;
    btn.textContent=on?'Turn SSH Off':'Turn SSH On'; btn.dataset.enable=on?'0':'1'; btn.disabled=false;
  }catch(e){ stateEl.textContent='Could not reach server.'; }
}
async function toggleSsh(){
  const btn=$('ssh-toggle-btn'), fb=$('ssh-feedback'); const enable=btn.dataset.enable==='1';
  if(!enable){ if(!(await uiConfirm('Turn SSH off?','This stops and disables the SSH daemon. If SSH is your only way in, you may lock yourself out.'))) return; }
  btn.disabled=true; if(fb) fb.textContent='Applying…';
  try{
    const r=await api('/api/system/ssh-toggle',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({enable})});
    const d=await r.json();
    if(!r.ok||d.error){ if(fb) fb.textContent=''; await uiAlert('Failed',d.error||'Toggle failed.'); }
    else{ appToast('SSH is now '+(d.active?'ON':'OFF'),'ok'); if(fb) fb.textContent=''; }
  }catch(e){ if(fb) fb.textContent=''; await uiAlert('Failed','Network error.'); }
  loadSshStatus();
}

async function loadSshKeyStatus(){
  const stateEl=$('ssh-key-state'); if(!stateEl) return;
  try{
    const r=await api('/api/config/ssh/status'); const d=await r.json();
    if(!r.ok){ stateEl.textContent='Status error: '+esc(d.error||'unknown'); return; }
    $('ssh-genkey-btn').hidden=!!d.key_exists;
    $('ssh-key-details').hidden=!d.key_exists;
    if(d.key_exists){
      stateEl.textContent='Key generated '+(d.generated_at?String(d.generated_at).slice(0,19):'');
      $('ssh-pubkey').value=d.public_key||'';
      $('ssh-fingerprint').textContent=d.fingerprint||'';
    } else {
      stateEl.textContent='No key generated yet for this box.';
    }
    $('ssh-password').placeholder=d.password_saved?'(saved, leave blank to keep)':'not set';
    $('ssh-allow-password').checked=!!d.allow_password_login;
  }catch(e){ stateEl.textContent='Could not reach server.'; }
}
async function generateSshKey(){
  if(!(await uiConfirm('Generate a new SSH key?','This creates a new keypair on the server and replaces any existing one generated here. The public key is added to root’s authorized_keys.'))) return;
  const fb=$('ssh-key-feedback'), btn=$('ssh-genkey-btn'); btn.disabled=true; fb.textContent=''; fb.className='save-feedback';
  try{
    const r=await api('/api/config/ssh/generate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:$('ssh-password').value||''})});
    const d=await r.json();
    if(!r.ok){ fb.textContent=d.error||'Generation failed'; fb.classList.add('err'); }
    else{
      // "Key generated" used to be printed whether or not the key had been
      // installed or would authenticate. Report what actually happened.
      const lines=[];
      if(d.verified){
        lines.push('Key generated and confirmed working: '+(d.verify_detail||''));
        fb.classList.add('ok');
        appToast('SSH key generated and verified','ok');
      }else{
        lines.push('Key generated, but signing in with it did not succeed.');
        if(d.verify_detail) lines.push('SSH said: '+d.verify_detail);
        fb.classList.add('err');
        appToast('SSH key generated but not verified','err');
      }
      (d.problems||[]).forEach(p=>lines.push(p));
      if((d.steps||[]).length) lines.push('Done: '+d.steps.join('; ')+'.');
      fb.innerHTML=lines.map(l=>esc(l)).join('<br>');
    }
  }catch(e){ fb.textContent='Network error'; fb.classList.add('err'); }
  btn.disabled=false; loadSshKeyStatus();
}
function downloadSshPrivateKey(){ window.location.href=BASE+'/api/config/ssh/private-key'; }
async function saveSshPassword(){
  const fb=$('ssh-password-feedback'), btn=$('ssh-password-save'); btn.disabled=true; fb.textContent=''; fb.className='save-feedback';
  try{
    const r=await api('/api/config/ssh/password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:$('ssh-password').value||''})});
    const d=await r.json();
    if(!r.ok){ fb.textContent=d.error||'Save failed'; fb.classList.add('err'); }
    else{ fb.textContent='Saved.'; fb.classList.add('ok'); $('ssh-password').value=''; }
  }catch(e){ fb.textContent='Network error'; fb.classList.add('err'); }
  btn.disabled=false; loadSshKeyStatus();
}
async function toggleSshPasswordLogin(){
  const box=$('ssh-allow-password'), fb=$('ssh-login-mode-feedback'); const allow=box.checked; fb.textContent=''; fb.className='save-feedback';
  try{
    const r=await api('/api/config/ssh/login-mode',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({allow_password_login:allow})});
    const d=await r.json();
    if(!r.ok){ box.checked=!allow; fb.textContent=d.error||'Change failed'; fb.classList.add('err'); }
    else{ appToast(allow?'Password login allowed':'Key-only login enforced','ok'); }
  }catch(e){ box.checked=!allow; fb.textContent='Network error'; fb.classList.add('err'); }
}

/* ================= PERMISSION GRANTS =================
   The form below is generated from /api/config/grants, which serves the same
   registry the server enforces against. That is deliberate: a permission
   cannot appear here without an endpoint honouring it, and an endpoint cannot
   be gated on something the admin has no way to grant. Nothing here is a
   security boundary; every grant is checked again server-side. */
let _GRANT_DEFS=null, _GRANT_GROUPS=null;

async function loadGrantRegistry(){
  if(_GRANT_DEFS) return _GRANT_DEFS;
  const d=await getJSON('/api/config/grants'); if(!d) return null;
  _GRANT_DEFS=d.grants||[]; _GRANT_GROUPS=d.groups||[];
  return _GRANT_DEFS;
}

function grantDefaults(){
  const out={};
  (_GRANT_DEFS||[]).forEach(g=>{ out[g.key]=g.default; });
  return out;
}

/* One renderer for three surfaces: the create form, the edit form, and the
   read-only list a staff member sees on their own account. */
function grantFormHtml(values, opts){
  const readonly=!!(opts&&opts.readonly), idp=(opts&&opts.idPrefix)||'g';
  if(!_GRANT_DEFS||!_GRANT_DEFS.length) return '<div class="empty-state">No permissions defined.</div>';
  return (_GRANT_GROUPS||[]).map(group=>{
    // db_write is retained in the registry so stored grants keep loading, but
    // every DB write route is admin-only now, so offering it to staff would be
    // a control that does nothing.
    const defs=_GRANT_DEFS.filter(g=>g.group===group.key&&g.key!=='db_write');
    if(!defs.length) return '';
    const rows=defs.map(g=>{
      const val=values&&(g.key in values)?values[g.key]:g.default;
      const id=idp+'-'+g.key;
      if(g.kind==='choice'){
        const segs=g.choices.map(c=>{
          const on=String(val)===String(c);
          if(readonly) return on?`<span class="grant-seg-on">${esc(CHOICE_LABELS[c]||c)}</span>`:'';
          return `<label class="grant-seg${on?' on':''}">
            <input type="radio" name="${escAttr(id)}" value="${escAttr(c)}"${on?' checked':''}
                   onchange="grantSegSync(this)">
            <span>${esc(CHOICE_LABELS[c]||c)}</span></label>`;
        }).join('');
        return `<div class="grant-row grant-row-choice" data-grant="${escAttr(g.key)}">
          <div class="grant-copy"><span class="grant-label">${esc(g.label)}</span>
            <span class="grant-help">${esc(g.help)}</span></div>
          <div class="grant-seg-group">${segs||'<span class="grant-off">Not granted</span>'}</div>
        </div>`;
      }
      if(readonly){
        return `<div class="grant-row" data-grant="${escAttr(g.key)}">
          <div class="grant-copy"><span class="grant-label">${esc(g.label)}</span>
            <span class="grant-help">${esc(g.help)}</span></div>
          <span class="${val?'grant-on':'grant-off'}">${val?'Allowed':'No'}</span>
        </div>`;
      }
      return `<label class="grant-row grant-row-toggle" data-grant="${escAttr(g.key)}" for="${escAttr(id)}">
        <input type="checkbox" id="${escAttr(id)}" data-grantkey="${escAttr(g.key)}"${val?' checked':''}>
        <div class="grant-copy"><span class="grant-label">${esc(g.label)}</span>
          <span class="grant-help">${esc(g.help)}</span></div>
      </label>`;
    }).join('');
    return `<fieldset class="grant-group">
      <legend class="grant-legend">${esc(group.label)}</legend>${rows}</fieldset>`;
  }).join('');
}

const CHOICE_LABELS={none:'None',limited:'Own account only',root:'Root',
                      own:'Their own files',full:'Whole filesystem'};

/* Radio inputs cannot be styled by :checked on the label alone across the
   whole group, so the active class is moved by hand on change. */
function grantSegSync(input){
  const group=input.closest('.grant-seg-group'); if(!group) return;
  group.querySelectorAll('.grant-seg').forEach(l=>l.classList.remove('on'));
  const label=input.closest('.grant-seg'); if(label) label.classList.add('on');
}

/* One click for a full operations manager. Root terminal, database writes and
   Telegram stay off, so this is a manager, not a second admin. */
const MANAGER_GRANTS=new Set([
  'disk_download','disk_upload','disk_delete','disk_manage',
  'net_detail','net_proxy','firewall_manage',
  'cpumem_detail','proc_kill','proc_priority','fan_control',
  'svc_status','svc_restart','svc_stop'
]);
function applyManagerPreset(){
  const root=$('nu-grants'); if(!root) return;
  if(!root.querySelector('input[data-grantkey]')){ appToast('Permissions are still loading.','info'); return; }
  root.querySelectorAll('input[type="checkbox"][data-grantkey]').forEach(cb=>{
    cb.checked=MANAGER_GRANTS.has(cb.dataset.grantkey);
  });
  const disk=root.querySelector('input[name="nu-disk_scope"][value="own"]');
  if(disk){ disk.checked=true; grantSegSync(disk); }
  const term=root.querySelector('input[name="nu-terminal"][value="limited"]');
  if(term){ term.checked=true; grantSegSync(term); }
  const sub=$('nu-card-sub');
  if(sub) sub.textContent='Manager preset: every operational control, including fan, kill and priority. Own files only. Database access, logs, tunnels and root terminal stay off. Review before saving.';
  appToast('Manager preset applied','ok');
}

function readGrantForm(idPrefix){
  const out=grantDefaults(), root=$('nu-grants'); if(!root) return out;
  root.querySelectorAll('input[type="checkbox"][data-grantkey]').forEach(cb=>{
    out[cb.dataset.grantkey]=cb.checked;
  });
  (_GRANT_DEFS||[]).filter(g=>g.kind==='choice').forEach(g=>{
    const picked=root.querySelector(`input[name="${idPrefix}-${g.key}"]:checked`);
    if(picked) out[g.key]=picked.value;
  });
  return out;
}

/* ================= USER MANAGEMENT ================= */
let _editingUser=null;

/* A staff account's linked-server rules are their own list, with their own
   order. CPU, memory and network are switches; disk is full disk access on
   that server, not the local "own files" scope. Terminal is never listed. */
async function ensureLinkedServersData(){
  try{
    const d=await getJSON('/api/config/servers');
    if(d) _linkedServers=d.servers||[];
  }catch(e){ return _linkedServers; }
  return _linkedServers;
}
function _userServerRowsHtml(rows){
  if(!_linkedServers.length){
    return '<div class="empty-state">No linked servers yet. Add one in Server Configuration first.</div>';
  }
  const ordered=[];
  (rows||[]).forEach(r=>{ const s=_linkedServers.find(x=>x.id===r.server_id); if(s) ordered.push({s,p:r.permissions||{},access:true}); });
  _linkedServers.forEach(s=>{ if(!ordered.find(o=>o.s.id===s.id)) ordered.push({s,p:{},access:false}); });
  return ordered.map(({s,p,access})=>{
    const off=access?'':' disabled';
    const bits=['cpu','memory','network','disk'].map(k=>
      `<label class="us-check"><input type="checkbox" data-us-scope="${k}"${p[k]?' checked':''}${off}>${k==='memory'?'Memory':k[0].toUpperCase()+k.slice(1)}</label>`).join('');
    return `<div class="user-server-row" data-sid="${escAttr(s.id)}">
      <div class="user-server-order">
        <button type="button" class="db-action-btn merge-arrow" title="Move up" onclick="moveUserServerRow(this,-1)">&uarr;</button>
        <button type="button" class="db-action-btn merge-arrow" title="Move down" onclick="moveUserServerRow(this,1)">&darr;</button>
      </div>
      <div class="user-server-copy">
        <div class="user-server-name">${esc(s.name||s.host)}</div>
        <div class="user-server-host">${esc(s.remote_hostname||s.host)} · ${mergeStatusChip(s.status)}</div>
      </div>
      <div class="user-server-scopes">
        <label class="us-check us-access" title="Show this server even without any metric scope">
          <input type="checkbox" data-us-access${access?' checked':''} onchange="toggleUserServerAccess(this)">Access</label>
        ${bits}
      </div>
      <span class="user-server-terminal" title="Only an admin can open a linked terminal">Terminal: admin only</span>
    </div>`;
  }).join('');
}
function renderUserServerRules(rows){
  const box=$('nu-servers'); if(!box) return;
  box.innerHTML=_userServerRowsHtml(rows||[]);
  refreshUserServerArrows();
}
function moveUserServerRow(btn,delta){
  const row=btn.closest('.user-server-row'); if(!row) return;
  const sib=delta<0?row.previousElementSibling:row.nextElementSibling;
  if(!sib) return;
  row.parentNode.insertBefore(row, delta<0?sib:sib.nextElementSibling);
  refreshUserServerArrows();
}
function refreshUserServerArrows(){
  const rows=Array.from(document.querySelectorAll('#nu-servers .user-server-row'));
  rows.forEach((row,i)=>{
    const btns=row.querySelectorAll('.merge-arrow');
    if(btns[0]) btns[0].disabled=i===0;
    if(btns[1]) btns[1].disabled=i===rows.length-1;
  });
}
function toggleUserServerAccess(cb){
  const row=cb.closest('.user-server-row'); if(!row) return;
  row.querySelectorAll('input[data-us-scope]').forEach(scope=>{
    scope.disabled=!cb.checked;
    if(!cb.checked) scope.checked=false;
  });
}
function readUserServerRules(){
  const rows=[];
  document.querySelectorAll('#nu-servers .user-server-row').forEach(row=>{
    const access=row.querySelector('input[data-us-access]');
    if(!access||!access.checked) return;
    const permissions={};
    row.querySelectorAll('input[data-us-scope]').forEach(cb=>{ permissions[cb.dataset.usScope]=cb.checked; });
    rows.push({server_id:row.dataset.sid,permissions});
  });
  return rows;
}

function grantSummary(grants){
  if(!_GRANT_DEFS) return '';
  const parts=[];
  _GRANT_DEFS.forEach(g=>{
    const v=grants?grants[g.key]:g.default;
    if(g.kind==='choice'){ if(v&&v!=='none') parts.push(g.label+': '+(CHOICE_LABELS[v]||v)); }
    else if(v) parts.push(g.label);
  });
  return parts.length?parts.join(', '):'No permissions';
}

async function loadUserManagement(){
  const el=$('user-list'); if(!el) return;
  el.innerHTML='<div class="empty-state">Loading&hellip;</div>';
  try{
    await loadGrantRegistry();
    await ensureLinkedServersData();
    if($('nu-servers')) renderUserServerRules(readUserServerRules());
    if(!$('nu-grants').dataset.ready) resetUserForm();
    const d=await getJSON('/api/config/users'); if(!d) return;
    const users=d.users||[];
    if(!users.length){ el.innerHTML='<div class="empty-state">No staff accounts yet. Create one below.</div>'; return; }
    el.innerHTML=users.map(u=>`<div class="staff-row">
      <div class="staff-main">
        <div class="staff-name">${esc(u.username)}${u.full_name?` <span class="staff-full">${esc(u.full_name)}</span>`:''}</div>
        <div class="staff-grants">${esc(grantSummary(u.grants))}</div>
      </div>
      <div class="staff-actions">
        <button class="db-action-btn" onclick="editPanelUser('${jsStr(u.username)}')">
          <svg class="ic"><use href="#ic-settings"/></svg>Edit</button>
        <button class="db-action-btn staff-del" onclick="deletePanelUser('${jsStr(u.username)}')">
          <svg class="ic"><use href="#ic-trash-2"/></svg>Delete</button>
      </div>
    </div>`).join('');
  }catch(e){ el.innerHTML='<div class="empty-state">Failed to load.</div>'; }
}

function resetUserForm(){
  _editingUser=null;
  const box=$('nu-grants'); if(!box) return;
  box.innerHTML=grantFormHtml(grantDefaults(),{idPrefix:'nu'});
  box.dataset.ready='1';
  $('nu-card-title').textContent='Add a user';
  $('nu-card-sub').textContent='Every permission below is off until you grant it.';
  $('nu-username-group').hidden=false;
  $('nu-username').value=''; $('nu-password').value='';
  $('nu-password-hint').textContent='At least 8 characters, and not only digits.';
  $('nu-submit').textContent='Create User';
  $('nu-cancel').hidden=true;
  renderUserServerRules([]);
  const fb=$('nu-feedback'); fb.textContent=''; fb.className='save-feedback';
}

async function editPanelUser(username){
  await loadGrantRegistry();
  const d=await getJSON('/api/config/users'); if(!d) return;
  const user=(d.users||[]).find(u=>u.username===username);
  if(!user){ appToast('That account is gone','err'); loadUserManagement(); return; }
  _editingUser=username;
  const box=$('nu-grants');
  box.innerHTML=grantFormHtml(user.grants,{idPrefix:'nu'});
  box.dataset.ready='1';
  renderUserServerRules(user.servers||[]);
  $('nu-card-title').textContent='Edit '+username;
  $('nu-card-sub').textContent='Unchecking a permission revokes it, and signs them out straight away.';
  $('nu-username-group').hidden=true;
  $('nu-password').value='';
  $('nu-password-hint').textContent='Leave blank to keep their current password.';
  $('nu-submit').textContent='Save Changes';
  $('nu-cancel').hidden=false;
  const fb=$('nu-feedback'); fb.textContent=''; fb.className='save-feedback';
  $('nu-card').scrollIntoView({behavior:'smooth',block:'nearest'});
}

async function submitPanelUser(){
  const fb=$('nu-feedback'), btn=$('nu-submit');
  fb.textContent=''; fb.className='save-feedback';
  const grants=readGrantForm('nu'), password=$('nu-password').value;
  const servers=readUserServerRules();
  const editing=_editingUser;
  let url, body;
  if(editing){
    url='/api/config/users/'+encodeURIComponent(editing);
    body={grants,servers}; if(password) body.password=password;
  }else{
    const username=$('nu-username').value.trim();
    if(!username){ fb.textContent='Enter a username.'; fb.classList.add('err'); return; }
    url='/api/config/users'; body={username,password,grants,servers};
  }
  btn.disabled=true;
  try{
    const r=await api(url,{method:'POST',headers:{'Content-Type':'application/json'},
                           body:JSON.stringify(body)});
    const d=await r.json();
    if(!r.ok){ fb.textContent=d.error||'Could not save.'; fb.classList.add('err'); }
    else{
      appToast(editing?'Changes saved':'User created','ok');
      resetUserForm();
      loadUserManagement();
    }
  }catch(e){ fb.textContent='Network error'; fb.classList.add('err'); }
  btn.disabled=false;
}

async function deletePanelUser(username){
  if(!(await uiConfirm('Delete this user?',username+' will lose access immediately.'))) return;
  const r=await api('/api/config/users/'+encodeURIComponent(username),{method:'DELETE'});
  const d=await r.json();
  if(!r.ok){ appToast(d.error||'Delete failed','err'); return; }
  appToast('User deleted','ok');
  if(_editingUser===username) resetUserForm();
  loadUserManagement();
}

/* The staff-facing mirror of the same registry: read-only, no controls. */
async function loadMyAccount(){
  const box=$('acct-grants'); if(!box) return;
  await loadGrantRegistry();
  box.innerHTML=grantFormHtml(window.MGMT_PERMS||{},{readonly:true,idPrefix:'ac'});
  const role=$('acct-role');
  if(role) role.textContent=(window.MGMT_PERMS||{}).role==='admin'?'Administrator':'Staff account';
}

/* ================= DATABASE ================= */
let DB_CURRENT_TABLE='', DB_CURRENT_PAGE=1, DB_WRITE=false, DB_COLUMNS=[];
async function loadDbTables(){
  const sel=$('db-table-sel'); if(!sel) return;
  try{
    const d=await getJSON('/api/config/db/tables'); if(!d) return;
    DB_WRITE=!!d.write;
    sel.innerHTML='<option value="">Pick a table&hellip;</option>'+(d.tables||[]).map(t=>`<option value="${escAttr(t)}">${esc(t)}</option>`).join('');
  }catch(e){}
}
async function loadDbTable(page){
  const sel=$('db-table-sel'), view=$('db-table-view'); if(!sel||!view) return;
  const name=sel.value; DB_CURRENT_TABLE=name;
  if(!name){ view.innerHTML='<div class="empty-state">Pick a table to browse it.</div>'; return; }
  DB_CURRENT_PAGE=page||1;
  view.innerHTML='<div class="empty-state">Loading&hellip;</div>';
  try{
    const d=await getJSON('/api/config/db/table/'+encodeURIComponent(name)+'?page='+DB_CURRENT_PAGE);
    if(!d||d.error){ view.innerHTML='<div class="empty-state">'+esc((d&&d.error)||'Failed to load.')+'</div>'; return; }
    DB_COLUMNS=d.columns||[];
    const pkCol=DB_COLUMNS[0];
    const head=DB_COLUMNS.map(c=>`<th>${esc(c)}</th>`).join('')+(DB_WRITE?'<th></th>':'');
    const rows=(d.rows||[]).map(r=>{
      const pkVal=r[0];
      // The full value goes in title so the hover tooltip still shows
      // everything. The visible text is capped by CSS ellipsis rather than by
      // slicing, so a wide column shortens instead of crushing its neighbours.
      const cells=r.map(v=>{
        const full=v==null?'':String(v);
        const nul=v==null?' db-null':'';
        return `<td class="db-cell${nul}" title="${escAttr(full)}">`
             + `<span class="db-cell-text">${esc(v==null?'null':full.slice(0,400))}</span></td>`;
      }).join('');
      const actions=DB_WRITE?`<td class="db-row-actions"><button class="db-action-btn" onclick="dbEditRow(${escAttr(JSON.stringify(String(pkVal)))})">Edit</button><button class="db-action-btn" style="color:var(--danger);" onclick="dbDeleteRow('${jsStr(pkCol)}','${jsStr(String(pkVal))}')">Delete</button></td>`:'';
      return `<tr data-pk="${escAttr(String(pkVal))}">${cells}${actions}</tr>`;
    }).join('');
    const totalPages=Math.max(1,Math.ceil((d.total||0)/25));
    const addForm=DB_WRITE?`<div class="db-add-row-form" id="db-add-row-form">${DB_COLUMNS.map(c=>`<input placeholder="${escAttr(c)}" data-col="${escAttr(c)}">`).join('')}<button class="save-btn" onclick="dbInsertRow()">Add Row</button></div>
      <div class="db-add-row-form"><input id="db-newcol-name" placeholder="new column name"><select id="db-newcol-type"><option>TEXT</option><option>INTEGER</option><option>BIGINT</option><option>BOOLEAN</option><option>TIMESTAMPTZ</option><option>NUMERIC</option><option>DATE</option></select><button class="db-action-btn" onclick="dbAddColumn()"><svg class="ic"><use href="#ic-plus"/></svg>Add Column</button></div>`:'';
    view.innerHTML=`<div class="db-toolbar-row"><button class="db-action-btn" onclick="loadDbTable(${Math.max(1,DB_CURRENT_PAGE-1)})" ${DB_CURRENT_PAGE<=1?'disabled':''}>Prev</button><span class="page-info">Page ${DB_CURRENT_PAGE} / ${totalPages} &middot; ${d.total} rows</span><button class="db-action-btn" onclick="loadDbTable(${DB_CURRENT_PAGE+1})" ${DB_CURRENT_PAGE>=totalPages?'disabled':''}>Next</button></div>
      <div style="overflow-x:auto;"><table><thead><tr>${head}</tr></thead><tbody>${rows||'<tr><td colspan="'+(DB_COLUMNS.length+1)+'">No rows.</td></tr>'}</tbody></table></div>${addForm}`;
    markClippedCells(view);
  }catch(e){ view.innerHTML='<div class="empty-state">Failed to load.</div>'; }
}

/* Only cells whose text actually got cut off get the hover affordance. CSS
   cannot ask "did this overflow", so it is measured once after layout. */
function markClippedCells(root){
  root.querySelectorAll('.db-cell').forEach(td=>{
    const span=td.firstElementChild;
    if(span && span.scrollWidth > span.clientWidth + 1) td.classList.add('is-clipped');
  });
}
async function dbInsertRow(){
  const form=$('db-add-row-form'); if(!form) return;
  const values={}; form.querySelectorAll('input[data-col]').forEach(i=>{ if(i.value!=='') values[i.dataset.col]=i.value; });
  try{
    const r=await api('/api/config/db/table/'+encodeURIComponent(DB_CURRENT_TABLE)+'/row',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({values})});
    const d=await r.json();
    if(!r.ok){ appToast(d.error||'Insert failed','err'); return; }
    appToast('Row added','ok'); loadDbTable(DB_CURRENT_PAGE);
  }catch(e){ appToast('Network error','err'); }
}
function dbEditRow(pkVal){
  const row=document.querySelector(`tr[data-pk="${CSS.escape(pkVal)}"]`); if(!row) return;
  const cells=row.querySelectorAll('td'); const pkCol=DB_COLUMNS[0];
  const inputs=DB_COLUMNS.map((c,i)=>`<input data-col="${escAttr(c)}" value="${escAttr(cells[i].getAttribute('title')||'')}" ${c===pkCol?'disabled':''} style="width:100px;">`).join('');
  row.innerHTML=`<td colspan="${DB_COLUMNS.length}"><div class="db-add-row-form" style="margin:0;">${inputs}</div></td>
    <td class="db-row-actions"><button class="save-btn" onclick="dbSaveRow(${escAttr(JSON.stringify(pkVal))})">Save</button><button class="db-action-btn" onclick="loadDbTable(DB_CURRENT_PAGE)">Cancel</button></td>`;
}
async function dbSaveRow(pkVal){
  const row=document.querySelector(`tr[data-pk="${CSS.escape(pkVal)}"]`); if(!row) return;
  const values={}; row.querySelectorAll('input[data-col]').forEach(i=>{ if(!i.disabled) values[i.dataset.col]=i.value; });
  try{
    const r=await api('/api/config/db/table/'+encodeURIComponent(DB_CURRENT_TABLE)+'/row',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({pk_column:DB_COLUMNS[0],pk_value:pkVal,values})});
    const d=await r.json();
    if(!r.ok){ appToast(d.error||'Update failed','err'); return; }
    appToast('Row updated','ok'); loadDbTable(DB_CURRENT_PAGE);
  }catch(e){ appToast('Network error','err'); }
}
async function dbDeleteRow(pkCol,pkVal){
  if(!(await uiConfirm('Delete this row?','This cannot be undone.'))) return;
  try{
    const r=await api('/api/config/db/table/'+encodeURIComponent(DB_CURRENT_TABLE)+'/row',{method:'DELETE',headers:{'Content-Type':'application/json'},body:JSON.stringify({pk_column:pkCol,pk_value:pkVal})});
    const d=await r.json();
    if(!r.ok){ appToast(d.error||'Delete failed','err'); return; }
    appToast('Row deleted','ok'); loadDbTable(DB_CURRENT_PAGE);
  }catch(e){ appToast('Network error','err'); }
}
async function dbAddColumn(){
  const name=$('db-newcol-name').value.trim(), type=$('db-newcol-type').value;
  if(!name) return;
  try{
    const r=await api('/api/config/db/table/'+encodeURIComponent(DB_CURRENT_TABLE)+'/column',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name,type})});
    const d=await r.json();
    if(!r.ok){ appToast(d.error||'Could not add column','err'); return; }
    appToast('Column added','ok'); loadDbTable(DB_CURRENT_PAGE);
  }catch(e){ appToast('Network error','err'); }
}

/* ================= PROXY =================
   A server block has a lot of knobs, so the form is generated from one
   place and read back from the same place. PX_EDITING carries which file
   is being edited (null means a new host), which is the only difference
   between the create and the edit path. */
let PX_EDITING=null, PX_EDITING_CERT='', PX_EDITING_KEY='', PX_STREAM_OK=true, PX_STREAM_WHY='', PX_LOC_SEQ=0;

async function loadProxyHosts(){
  /* The firewall and Cloudflare live on their own Config pages now, each behind
     its own grant, so this loads proxy hosts and nothing else. */
  const el=$('proxy-list'); if(!el) return;
  el.innerHTML='<div class="empty-state">Loading&hellip;</div>';
  try{
    const d=await getJSON('/api/config/proxy/hosts'); if(!d) return;
    if(!d.installed){
      el.innerHTML='<div class="empty-state">nginx is not installed on this server.</div>';
      const nb=$('px-new'); if(nb) nb.disabled=true;
      return;
    }
    PX_STREAM_OK=d.stream_supported!==false;
    PX_STREAM_WHY=d.stream_problem||'';
    const hosts=d.hosts||[];
    if(!hosts.length){
      el.innerHTML='<div class="empty-state">No proxy hosts yet. Add one to route a domain at something running on this server.</div>';
      return;
    }
    el.innerHTML=hosts.map(h=>{
      const s=h.spec||null;
      const meta=[];
      if(s){
        meta.push(s.listen_scheme.toUpperCase()+' in');
        if(s.force_ssl) meta.push('force SSL');
        if(s.hsts) meta.push('HSTS');
        if(s.http2) meta.push('HTTP/2');
        if(s.cache_assets) meta.push('cached');
        if(s.block_exploits) meta.push('exploit guard');
        if(s.websockets) meta.push('websockets');
        if(s.locations&&s.locations.length) meta.push(s.locations.length+' custom location'+(s.locations.length>1?'s':''));
      }else if(h.websockets){ meta.push('websockets'); }
      return `<div class="proxy-host">
      <div class="proxy-host-info">
        <div class="proxy-host-domain">${esc(h.domain||h.file)}</div>
        <div class="proxy-host-target">&rarr; ${esc(h.target||'unknown target')}</div>
        ${meta.length?`<div class="proxy-host-meta">${meta.map(m=>`<span>${esc(m)}</span>`).join('')}</div>`:''}
      </div>
      <span class="proxy-host-badge ${h.managed?'managed':''}">${h.managed?'managed here':'detected'}</span>
      <div class="proxy-host-actions">
        ${h.managed?`<button class="db-action-btn" title="Edit this host" onclick="editProxyHost('${jsStr(h.file)}')"><svg class="ic"><use href="#ic-pencil"/></svg></button>
        <button class="db-action-btn" title="Remove this host" style="color:var(--danger);" onclick="deleteProxyHost('${jsStr(h.file)}')"><svg class="ic"><use href="#ic-trash-2"/></svg></button>`
        :`<span class="proxy-host-readonly" title="This server block was written by hand. Editing or deleting it here would overwrite somebody's work, so it is left alone.">Read-only</span>`}
      </div>
    </div>`;}).join('');
    PX_HOSTS=hosts;
  }catch(e){ el.innerHTML='<div class="empty-state">Failed to load.</div>'; }
}
let PX_HOSTS=[];

function pxRadio(name){
  const el=document.querySelector(`input[name="${name}"]:checked`);
  return el?el.value:'';
}
function pxSetRadio(name, value){
  const el=document.querySelector(`input[name="${name}"][value="${value}"]`);
  if(el){ el.checked=true; }
}
function pxFlag(field){ const el=document.querySelector(`[data-px="${field}"]`); return el?el.checked:false; }
function pxSetFlag(field, on){ const el=document.querySelector(`[data-px="${field}"]`); if(el) el.checked=!!on; }

/* The form shows only what the chosen scheme actually has. A stream host has
   no certificate, no caching and no locations, so those groups go away rather
   than sitting there inert. */
function pxSyncScheme(){
  const listen=pxRadio('px-listen');
  const stream=(listen==='tcp'||listen==='udp');
  const show=(id,on)=>{ const el=$(id); if(el) el.hidden=!on; };
  show('px-tls-group', listen==='https');
  show('px-behaviour-group', !stream);
  show('px-locations-group', !stream);
  const fs=$('px-forward-scheme-field'); if(fs) fs.hidden=stream;
  const note=$('px-stream-note');
  if(note){
    if(stream&&!PX_STREAM_OK){
      note.textContent=PX_STREAM_WHY||'TCP and UDP forwarding is unavailable on this server.';
      note.hidden=false;
    }else if(stream){
      note.textContent='TCP and UDP hosts forward raw connections, so certificates and caching do not apply.';
      note.hidden=false;
    }else{ note.hidden=true; }
  }
  pxSyncHsts();
}
function pxSyncHsts(){
  const hsts=document.querySelector('[data-px="hsts"]');
  const sub=document.querySelector('[data-px="hsts_subdomains"]');
  if(!hsts||!sub) return;
  sub.disabled=!hsts.checked;
  if(!hsts.checked) sub.checked=false;
}

function pxLocationTarget(values){
  const v=values||{};
  const scheme=String(v.forward_scheme||'http').toUpperCase();
  const host=String(v.forward_host||'').trim();
  const port=String(v.forward_port||'').trim();
  if(!host) return 'Choose a destination';
  return scheme.toLowerCase()+'://'+host+(port?':'+port:'');
}
function pxSyncLocation(row){
  if(!row) return;
  const get=f=>row.querySelector(`[data-loc="${f}"]`);
  const path=(get('path')?.value||'').trim();
  const host=(get('forward_host')?.value||'').trim();
  const port=(get('forward_port')?.value||'').trim();
  const scheme=(get('forward_scheme')?.value||'http');
  const pathView=row.querySelector('[data-loc-preview="path"]');
  const targetView=row.querySelector('[data-loc-preview="target"]');
  const schemeView=row.querySelector('[data-loc-preview="scheme"]');
  if(pathView) pathView.textContent=path||'/path';
  if(targetView) targetView.textContent=host?pxLocationTarget({forward_scheme:scheme,forward_host:host,forward_port:port}):'Choose a destination';
  if(schemeView) schemeView.textContent=String(scheme).toUpperCase();
}
function pxRenumberLocations(){
  document.querySelectorAll('#px-locations [data-px-location]').forEach((row,i)=>{
    const kicker=row.querySelector('[data-loc-preview="route"]');
    if(kicker) kicker.textContent='Route '+String(i+1).padStart(2,'0');
  });
}
function pxLocationHtml(values){
  const v=values||{};
  const id=++PX_LOC_SEQ;
  const toggle=(field,icon,label,help,on)=>`
        <label class="px-location-toggle">
          <input type="checkbox" data-loc="${field}"${on?' checked':''}>
          <span class="px-location-toggle-icon"><svg class="ic"><use href="#${icon}"/></svg></span>
          <span class="px-location-toggle-copy"><b>${label}</b><small>${help}</small></span>
          <span class="px-location-toggle-check" aria-hidden="true"><svg class="ic"><use href="#ic-check"/></svg></span>
        </label>`;
  return `<div class="px-location" data-px-location="${id}">
    <div class="px-location-head">
      <div class="px-location-heading">
        <span class="px-location-kicker"><svg class="ic"><use href="#ic-globe"/></svg><span data-loc-preview="route">Route ${String(id).padStart(2,'0')}</span></span>
        <div class="px-location-flow" aria-live="polite">
          <code class="px-location-path" data-loc-preview="path">${esc(v.path||'/path')}</code>
          <span class="px-location-arrow" aria-hidden="true"><svg class="ic"><use href="#ic-arrow-left-right"/></svg></span>
          <code class="px-location-target" data-loc-preview="target">${esc(pxLocationTarget(v))}</code>
        </div>
      </div>
      <button class="px-location-remove" type="button" title="Remove this route" onclick="removeProxyLocation(this)">
        <svg class="ic"><use href="#ic-trash-2"/></svg>Remove</button>
    </div>
    <div class="px-location-body">
      <div class="px-location-step-card">
        <span class="px-location-step">01</span>
        <div class="px-location-step-copy">
          <span class="px-location-step-label">Incoming path</span>
          <div class="px-field px-field-grow">
            <input class="field-input" data-loc="path" type="text" placeholder="/api"
                   spellcheck="false" autocomplete="off" value="${escAttr(v.path||'')}" aria-label="Incoming path">
          </div>
        </div>
      </div>
      <div class="px-location-connector" aria-hidden="true"><span></span><svg class="ic"><use href="#ic-chevron-right"/></svg></div>
      <div class="px-location-step-card">
        <span class="px-location-step">02</span>
        <div class="px-location-step-copy">
          <span class="px-location-step-label">Destination <span class="px-location-scheme" data-loc-preview="scheme">${String(v.forward_scheme||'http').toUpperCase()}</span></span>
          <div class="px-row">
            <div class="px-field">
              <select class="field-input" data-loc="forward_scheme" aria-label="Destination scheme">
                <option value="http"${(v.forward_scheme||'http')==='http'?' selected':''}>HTTP</option>
                <option value="https"${v.forward_scheme==='https'?' selected':''}>HTTPS</option>
              </select>
            </div>
            <div class="px-field px-field-grow">
              <input class="field-input" data-loc="forward_host" type="text" placeholder="127.0.0.1"
                     spellcheck="false" autocomplete="off" value="${escAttr(v.forward_host||'')}" aria-label="Destination hostname or IP">
            </div>
            <div class="px-field px-field-port">
              <input class="field-input" data-loc="forward_port" type="number" min="1" max="65535"
                     placeholder="9000" inputmode="numeric" autocomplete="off" value="${escAttr(v.forward_port||'')}" aria-label="Destination port">
            </div>
          </div>
        </div>
      </div>
    </div>
    <div class="px-location-options">
      <div class="px-location-options-head"><span>On this route</span><span class="px-location-options-hint">Only this path is affected</span></div>
      <div class="px-location-toggle-grid">
        ${toggle('cache_assets','ic-snowflake','Cache assets','Keep static files for 30 days',v.cache_assets)}
        ${toggle('block_exploits','ic-shield-alert','Block exploits','Reject injection and traversal probes',v.block_exploits)}
        ${toggle('websockets','ic-activity','Websockets','Pass live upgrades through',v.websockets!==false&&!!v.websockets)}
      </div>
    </div>
  </div>`;
}
function addProxyLocation(values){
  const wrap=$('px-locations'); if(!wrap) return;
  wrap.insertAdjacentHTML('beforeend', pxLocationHtml(values));
  const row=wrap.lastElementChild;
  row.querySelectorAll('[data-loc]').forEach(el=>{
    el.addEventListener('input',()=>pxSyncLocation(row));
    el.addEventListener('change',()=>pxSyncLocation(row));
  });
  pxSyncLocation(row);
  pxRenumberLocations();
}
function removeProxyLocation(btn){
  const row=btn.closest('[data-px-location]');
  if(row) row.remove();
  pxRenumberLocations();
}
function pxReadLocations(){
  return Array.from(document.querySelectorAll('#px-locations [data-px-location]')).map(row=>{
    const get=f=>row.querySelector(`[data-loc="${f}"]`);
    return {
      path:(get('path')?.value||'').trim(),
      forward_scheme:get('forward_scheme')?.value||'http',
      forward_host:(get('forward_host')?.value||'').trim(),
      forward_port:parseInt(get('forward_port')?.value||'0',10)||0,
      cache_assets:!!get('cache_assets')?.checked,
      block_exploits:!!get('block_exploits')?.checked,
      websockets:!!get('websockets')?.checked,
    };
  });
}

async function openProxyForm(spec, filename){
  const card=$('px-form-card'); if(!card) return;
  PX_EDITING=filename||null;
  const title=$('px-form-title');
  if(title) title.textContent=PX_EDITING?'Edit proxy host':'Add a proxy host';
  const save=$('px-save'); if(save) save.textContent=PX_EDITING?'Save changes':'Add host';
  const fb=$('px-feedback'); if(fb){ fb.textContent=''; fb.className='save-feedback'; }
  /* The card comes up before its fields are filled: an error while filling
     must never swallow the open. Worst case the form shows with a value
     missing, and Cancel recovers from that. */
  card.hidden=false;

  const s=spec||{listen_scheme:'https',forward_scheme:'http',websockets:true,locations:[]};
  pxSetRadio('px-listen', s.listen_scheme||'https');
  pxSetRadio('px-forward-scheme', s.forward_scheme||'http');
  $('px-domain').value=s.domain||'';
  $('px-listen-port').value=s.listen_port||'';
  $('px-forward-host').value=s.forward_host||'';
  $('px-forward-port').value=s.forward_port||'';
  PX_EDITING_CERT=s.cert_path||'';
  PX_EDITING_KEY=s.cert_key_path||'';
  ['force_ssl','hsts','hsts_subdomains','http2','cache_assets','block_exploits','websockets']
    .forEach(f=>pxSetFlag(f, s[f]));
  const wrap=$('px-locations'); if(wrap) wrap.innerHTML='';
  (s.locations||[]).forEach(loc=>addProxyLocation(loc));

  pxSyncScheme();
  card.scrollIntoView({behavior:'smooth', block:'start'});
}
function closeProxyForm(){
  const card=$('px-form-card'); if(card) card.hidden=true;
  PX_EDITING=null;
  PX_EDITING_CERT=''; PX_EDITING_KEY='';
}
function editProxyHost(filename){
  const host=PX_HOSTS.find(h=>h.file===filename);
  if(!host){ appToast('That host is no longer in the list','err'); return; }
  if(!host.managed){ appToast('This host was written by hand, so it is read-only here','err'); return; }
  if(!host.spec){
    appToast('This host has no saved settings to edit. Remove it and add it again.','err');
    return;
  }
  openProxyForm(host.spec, filename);
}

function pxReadForm(){
  const listen=pxRadio('px-listen');
  const stream=(listen==='tcp'||listen==='udp');
  const body={
    domain:$('px-domain').value.trim(),
    listen_scheme:listen,
    listen_port:parseInt($('px-listen-port').value||'0',10)||0,
    forward_scheme:stream?'http':pxRadio('px-forward-scheme'),
    forward_host:$('px-forward-host').value.trim(),
    forward_port:parseInt($('px-forward-port').value||'0',10)||0,
    cert_path:listen==='https'?PX_EDITING_CERT:'',
    cert_key_path:listen==='https'?PX_EDITING_KEY:'',
    locations:stream?[]:pxReadLocations(),
  };
  ['force_ssl','hsts','hsts_subdomains','http2'].forEach(f=>{ body[f]=listen==='https'&&pxFlag(f); });
  ['cache_assets','block_exploits','websockets'].forEach(f=>{ body[f]=!stream&&pxFlag(f); });
  return body;
}

async function saveProxyHost(){
  const fb=$('px-feedback'), btn=$('px-save');
  fb.textContent=''; fb.className='save-feedback'; btn.disabled=true;
  const body=pxReadForm();
  const editing=PX_EDITING;
  const url=editing?'/api/config/proxy/hosts/'+encodeURIComponent(editing):'/api/config/proxy/hosts';
  try{
    const r=await api(url,{method:editing?'PUT':'POST',
      headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const d=await r.json();
    if(!r.ok){ fb.textContent=d.error||'Could not save the host.'; fb.classList.add('err'); }
    else{
      let msg=editing?'Changes saved and nginx reloaded.':'Host created and nginx reloaded.';
      if(d.firewall&&d.firewall.port&&d.firewall.opened&&!d.firewall.enforced){
        msg+=' Port '+d.firewall.port+' is on the allow list, but the firewall did not apply it.';
      }else if(d.firewall&&d.firewall.port&&d.firewall.opened){
        msg+=' Port '+d.firewall.port+' opened.';
      }
      fb.textContent=msg; fb.classList.add('ok');
      closeProxyForm();
      appToast(editing?'Proxy host updated':'Proxy host added','ok');
      loadProxyHosts();
    }
  }catch(e){ fb.textContent='Network error'; fb.classList.add('err'); }
  btn.disabled=false;
}
async function deleteProxyHost(filename){
  if(!(await uiConfirm('Remove this proxy host?','nginx will reload without it.'))) return;
  try{
    const r=await api('/api/config/proxy/hosts/'+encodeURIComponent(filename),{method:'DELETE'});
    const d=await r.json();
    if(!r.ok){ appToast(d.error||'Delete failed','err'); return; }
    appToast('Host removed','ok'); loadProxyHosts();
  }catch(e){ appToast('Network error','err'); }
}

/* ================= MAIL =================
   One pane, two audiences. An admin may still have to set the whole thing
   up, so they get the setup cards until a domain exists. Everybody else
   either has an address, in which case they get their mail, or does not,
   in which case they are told so plainly and told who can fix it.

   Which way a message went is part of every row, because "did that leave
   the building" is the first thing anybody asks about a sent message. */
let MAIL={}, MAIL_FOLDER='inbox', MAIL_MSGS=[], MAIL_OPEN=null, _mailBadgeTimer=null, MAIL_JOB=null;

async function loadMail(){
  const setup=$('mail-setup'); if(!setup) return;
  try{
    const d=await getJSON('/api/mail/overview'); if(!d) return;
    MAIL=d;
    renderMailSetup();
    /* Local mail needs nothing set up, so the pane is always usable: a staff
       member with no address assigned can still write to somebody on the
       panel. An empty inbox that says so is better than a hidden pane. */
    cfShow('mail-main', true);
    fillMailBoxes();
    loadMailMessages();
    setMailBadge(d.unread||0);
  }catch(e){
    setup.innerHTML='<div class="empty-state">Could not load mail.</div>';
  }
}

function renderMailSetup(){
  const el=$('mail-setup'); const d=MAIL||{}; const inb=d.inbound||{};
  const boxes=d.boxes||[];
  const running=boxes.length>0;
  cfShow('mail-settings-btn', !!d.is_admin&&running);
  el.hidden=false;
  if(!d.is_admin){
    if(!boxes.length){
      /* The honest sentence, then what still works. */
      el.innerHTML=`<div class="mail-empty-note">
        <b>You have no email address yet.</b><br>
        Nothing has been assigned to <b>${esc(d.username||'this account')}</b>, so mail
        from outside will not reach you.
        <br><br>
        <b>Local mail still works.</b> You can write to other people on this panel
        as <span class="mono">${esc(d.local_sender||'')}</span>. Those messages are
        delivered inside the panel and never leave this server. An administrator
        can assign you a real address on <b>${esc(d.domain||d.local_domain||'the mail domain')}</b>
        when it is set up.</div>`;
      return;
    }
    if(boxes.every(b=>b.local_only)){
      el.innerHTML=`<div class="mail-empty-note">
        <b>Local mail only.</b><br>
        Your address <span class="mono">${esc(boxes[0].address)}</span> delivers inside
        this panel. Mail from outside will not arrive until an administrator sets up
        the mail domain.</div>`;
      return;
    }
    el.innerHTML='';
    return;
  }
  el.innerHTML=mailAdminHtml(d);
  /* Nobody opens Mail to look at a relay password. Once there is mail to read,
     the settings fold away behind the button in the bar; while there is not,
     they stay open, because they are the whole page. */
  el.hidden=running;
  const btn=$('mail-settings-btn');
  if(btn) btn.setAttribute('aria-expanded','false');
  /* A job that was already running when the page loaded still has progress to
     show, so the poll is picked back up rather than waiting for a click. */
  if(inb.busy) mailWatchJob();
  else if(inb.install&&inb.install.busy) installWatchJob();
  /* A finished job is worth keeping on the card: the last install lines are
     how the operator knows why something did or did not work. */
  if(MAIL_JOB) jobRender('mail-job-progress', MAIL_JOB);
}

function mailNothingOpenHtml(){
  return `<div class="mail-read-nothing">
    <svg class="ic"><use href="#ic-mail"/></svg>
    <b>Nothing open</b>
    Pick a message on the left and it opens here. Unread ones carry a red dot.</div>`;
}

function mailToggleSettings(){
  const el=$('mail-setup'); if(!el) return;
  const opening=el.hidden;
  el.hidden=!opening;
  const btn=$('mail-settings-btn');
  if(btn) btn.setAttribute('aria-expanded', opening?'true':'false');
  if(opening) el.scrollIntoView({behavior:reduceMotion()?'auto':'smooth', block:'start'});
}

/* What the panel would have to install before mail can run. Kept out of the
   button's markup so the onclick stays a plain call. */
let MAIL_NEEDS=[];

function mailAdminHtml(d){
  const cfg=d.config||{}, inb=d.inbound||{};
  MAIL_NEEDS=inb.needs||[];
  const boxes=d.all_boxes||[], staff=d.staff||[];
  /* Every value here is the value to paste, not a description of one: the
     A record carries this server's real address and the DKIM row carries the
     key mailcow generated. A row still being worked out says so, rather than
     showing an empty cell that reads as "nothing needed". */
  const dns=(d.dns||[]).map(r=>`<tr><td class="mono">${esc(r.type)}</td>
      <td class="mono">${esc(r.name)}</td>
      <td class="mono dns-val">${r.pending
        ? `<span class="mc-pending">${esc(r.pending)}…</span>`
        : `<span class="dns-v">${esc(r.value)}</span>
           <button class="mc-copy" title="Copy value" onclick="copyVal(this.previousElementSibling.textContent,'${jsStr(r.type)} value')">copy</button>`}</td>
      <td style="color:var(--gray-600);">${esc(r.why)}</td></tr>`).join('');

  const inboundState=inb.ready?'<span class="cf-state cf-ok">receiving</span>'
    :inb.installed?'<span class="cf-state cf-wait">set up, not receiving</span>'
    :'<span class="cf-state">not set up</span>';
  /* The mailcow admin login, kept on the card so it can be found again.
     It is not a secret that is only shown once: this is a personal server
     panel, and the operator logging in tomorrow needs the same URL. */
  const mcHost=inb.hostname||'';
  const mcPw=inb.admin_password||'';
  const mcKey=inb.api_key||'';
  const mcLogin=inb.installed&&mcHost?`
    <div class="field-label" style="margin-top:16px;">mailcow admin login</div>
    <div class="mc-creds">
      <div class="mc-row">
        <span class="mc-k">Web UI</span>
        <span class="mc-v">https://${esc(mcHost)}:${esc(inb.https_port)}</span>
        <button class="mc-copy" title="Copy URL" onclick="copyVal('https://${jsStr(mcHost)}:${jsStr(inb.https_port)}','Web UI URL')">copy</button>
      </div>
      <div class="mc-row">
        <span class="mc-k">Username</span>
        <span class="mc-v">${esc(inb.admin_username||'admin')}</span>
        <button class="mc-copy" title="Copy username" onclick="copyVal('${jsStr(inb.admin_username||'admin')}','Username')">copy</button>
      </div>
      ${mcPw?`<div class="mc-row">
        <span class="mc-k">Password</span>
        <span class="mc-v" id="mailcow-pw" data-real="${escAttr(mcPw)}">••••••••••••</span>
        <button class="mc-copy" id="mailcow-pw-toggle" title="Show or hide the password" onclick="mailcowPwToggle()">show</button>
        <button class="mc-copy" title="Copy password" onclick="copyVal('${jsStr(mcPw)}','Password')">copy</button>
      </div>`:`<div class="mc-row">
        <span class="mc-k">Password</span>
        <span class="mc-v mc-pending">${inb.setup_busy?'Being set…':'Appears once the stack is running.'}</span>
      </div>`}
      <div class="mc-row">
        <span class="mc-k">SMTP</span>
        <span class="mc-v">port 25 in, 587 / 465 out${inb.smtp_listening?'':', nothing listening yet'}</span>
      </div>
      ${mcKey?`<div class="mc-row">
        <span class="mc-k">API key</span>
        <span class="mc-v" id="mailcow-key" data-real="${escAttr(mcKey)}">••••••••••••</span>
        <button class="mc-copy" id="mailcow-key-toggle" title="Show or hide the API key" onclick="mailcowKeyToggle()">show</button>
        <button class="mc-copy" title="Copy API key" onclick="copyVal('${jsStr(mcKey)}','API key')">copy</button>
      </div>`:`<div class="mc-row">
        <span class="mc-k">API key</span>
        <span class="mc-v mc-pending">${inb.setup_busy?'Being created…':'Created automatically once the stack is running.'}</span>
      </div>`}
    </div>
    ${inb.setup_busy?`<div class="mc-working">
      <span class="cf-pulse"></span>Finishing setup: API key, domain, and DKIM key.
    </div>`:''}`:'';
  const outState=cfg.relay_host?'<span class="cf-state cf-ok">configured</span>'
    :'<span class="cf-state">not set up</span>';

  const setup=!d.configured?`
    <div class="cfg-card cfg-card-wide">
      <div class="device-title">Set the mail domain (optional)</div>
      <div class="settings-subtitle" style="margin:6px 0 14px;">
        Local mail works without this: people on this panel can message each other
        as <span class="mono">username@${esc(d.local_domain||'')}</span> and nothing
        leaves this server. Set a domain when you want mail from outside, which is
        also what sets up mailcow.
      </div>
      <div class="cf-add-row">
        <input class="field-input" id="mail-domain" type="text" maxlength="253"
               placeholder="example.com" autocomplete="off" spellcheck="false">
      </div>
      <div class="cf-btn-row" style="margin-top:12px;">
        <button class="save-btn" onclick="mailConfigureInbound()">Configure inbound mail</button>
        <button class="db-action-btn" onclick="mailConfigureOutbound()">Save the domain only</button>
      </div>
      <div class="field-hint" style="margin-top:10px;">
        Inbound sets up mailcow on this server and opens port 25 so mail can
        arrive. Saving the domain only is for a panel that sends through a relay
        and is not ready to pull the mailcow stack yet.
      </div>
      <div class="save-feedback" id="mail-domain-feedback"></div>
    </div>`:'';

  return `${setup}
  <div class="mail-setup-grid" ${d.configured?'':'style="margin-top:16px;"'}>
    <div class="cfg-card cfg-card-wide">
      <div class="px-card-head">
        <div><div class="device-title">Inbound mail</div>
          <div class="settings-subtitle" style="margin-top:6px;">mailcow, on port 25.
            Nothing arrives until this is running and DNS points here.</div></div>
        ${inboundState}
      </div>
      <div class="px-fw-status" style="margin-top:12px;">
        <span>Docker: ${inb.docker?'ready':esc(inb.docker_note||'not available')}</span>
        <span>Compose: ${inb.compose?'ready':'missing'}</span>
        <span>Containers: ${inb.containers_running||0}/${inb.containers_total||0}</span>
        <span>Port 25: ${inb.smtp_listening?'listening':'closed'}</span>
        <span>Web UI: ${esc(inb.https_port||'')}</span>
      </div>
      <div class="field-hint" style="margin-top:10px;">
        Local mail works with none of this installed. An address on
        <span class="mono">${esc(d.local_domain||'')}</span> delivers inside this panel
        only, which is what lets staff with no address assigned yet still write to
        each other. mailcow is only needed to send and receive mail outside.
      </div>
      ${mcLogin}
      ${(inb.problems||[]).map(p=>`<div class="cf-missing">${esc(p)}</div>`).join('')}
      <div class="cf-btn-row" style="margin-top:14px;">
        ${inb.can_install?`<button class="save-btn" onclick="installMissing()">Install what is missing</button>`:''}
        ${d.configured?`<button class="save-btn" onclick="mailInbound('prepare')">${inb.installed?'Re-run setup':'Set up mailcow'}</button>`:''}
        <button class="db-action-btn" onclick="mailInbound('start')" ${inb.installed?'':'disabled'}>Start containers</button>
        <button class="db-action-btn" onclick="mailInbound('stop')" ${inb.installed?'':'disabled'}>Stop</button>
      </div>
      <div class="save-feedback" id="mail-inbound-feedback">${inb.busy?esc(inb.action+'…'):''}</div>
      <div class="job-progress" id="mail-job-progress" hidden></div>
      <div class="field-group" style="margin-top:16px;">
        <label class="field-label" for="mail-api-key">mailcow API key</label>
        <div class="field-hint">Read and write, from mailcow's own admin page. With it,
          an address created here is created on the mail server too.
          ${cfg.mailcow_key_set?'A key is stored.':'No key stored yet.'}</div>
        <input class="field-input" id="mail-api-key" type="password" maxlength="200"
               autocomplete="off" placeholder="${cfg.mailcow_key_set?'stored, type to replace':''}">
      </div>
      <button class="db-action-btn" onclick="mailSaveKey()">Save key</button>
      ${dns?`<div class="field-label" style="margin-top:18px;">DNS this needs</div>
      <div class="mail-dns"><table><thead><tr><th>Type</th><th>Name</th><th>Value</th><th>Why</th></tr></thead>
      <tbody>${dns}</tbody></table></div>`:''}
    </div>

    <div class="cfg-card cfg-card-wide">
      <div class="px-card-head">
        <div><div class="device-title">Outbound mail</div>
          <div class="settings-subtitle" style="margin-top:6px;">The relay external
            mail is handed to. Internal mail never goes near it.</div></div>
        ${outState}
      </div>
      <div class="field-group" style="margin-top:14px;">
        <label class="field-label" for="mail-relay-host">Relay host</label>
        <input class="field-input" id="mail-relay-host" type="text" maxlength="255"
               value="${escAttr(cfg.relay_host||'')}" placeholder="smtp.example.com"
               autocomplete="off" spellcheck="false">
      </div>
      <div class="cf-route-form">
        <div class="cf-field cf-field-port">
          <label class="field-label" for="mail-relay-port">Port</label>
          <input class="field-input" id="mail-relay-port" type="number" min="1" max="65535"
                 value="${escAttr(cfg.relay_port||587)}" inputmode="numeric">
        </div>
        <div class="cf-field">
          <label class="field-label" for="mail-relay-user">Username</label>
          <input class="field-input" id="mail-relay-user" type="text" maxlength="255"
                 value="${escAttr(cfg.relay_user||'')}" autocomplete="off" spellcheck="false">
        </div>
        <div class="cf-field">
          <label class="field-label" for="mail-relay-pass">Password</label>
          <input class="field-input" id="mail-relay-pass" type="password" maxlength="300"
                 autocomplete="new-password"
                 placeholder="${cfg.relay_secret_set?'stored, type to replace':''}">
        </div>
      </div>
      <label class="px-check-row" style="margin-top:12px;">
        <input type="checkbox" id="mail-relay-tls" ${cfg.relay_starttls!==false?'checked':''}>
        <span class="grant-copy">
          <span class="grant-label">STARTTLS</span>
          <span class="grant-help">Upgrade the connection to TLS before signing in.
            Leave this on unless the relay does not support it.</span></span>
      </label>
      <div class="cf-btn-row" style="margin-top:14px;">
        <button class="save-btn" onclick="mailSaveRelay()">Save relay</button>
        <button class="db-action-btn" onclick="mailCheckRelay()" ${cfg.relay_host?'':'disabled'}>Test connection</button>
      </div>
      <div class="field-hint" style="margin-top:10px;">
        ${cfg.relay_checked_at?esc('Last checked '+cfg.relay_checked_at+', '+(cfg.relay_check_detail||'')):'Not tested yet.'}
      </div>
      <div class="save-feedback" id="mail-relay-feedback"></div>
    </div>
  </div>

  <div class="cfg-card cfg-card-wide" style="margin-top:16px;">
    <div class="device-title">Addresses on ${esc(d.domain||d.local_domain)}</div>
    <div class="settings-subtitle" style="margin:6px 0 14px;">
      ${d.configured
        ? 'Create an address and hand it to somebody. An address with no owner is one only you can read.'
        : `No mail domain is set up, so these addresses are local only: they deliver inside this panel and nothing from outside can reach them.`}
    </div>
    <div class="cf-route-form">
      <div class="cf-field">
        <label class="field-label" for="mail-new-local">Address</label>
        <input class="field-input" id="mail-new-local" type="text" maxlength="64"
               placeholder="sales" autocomplete="off" spellcheck="false">
      </div>
      <div class="cf-field">
        <label class="field-label" for="mail-new-name">Full name on the message</label>
        <input class="field-input" id="mail-new-name" type="text" maxlength="160"
               placeholder="Sales Desk" autocomplete="off">
      </div>
      <div class="cf-field">
        <label class="field-label" for="mail-new-owner">Belongs to</label>
        <select class="field-input" id="mail-new-owner">
          <option value="">Admin only</option>
          ${staff.map(u=>`<option value="${escAttr(u)}">${esc(u)}</option>`).join('')}
        </select>
      </div>
      <button class="save-btn" onclick="mailCreateBox()">Create address</button>
    </div>
    <div class="save-feedback" id="mail-box-feedback"></div>
    <div style="margin-top:16px;">
      ${boxes.length?boxes.map(b=>`<div class="cf-row">
        <div class="cf-row-main">
          <div class="cf-row-name">${esc(b.address)}${b.local_only?' <span class="cf-badge">local only</span>':b.server_side?' <span class="cf-badge">on the server</span>':''}</div>
          <div class="cf-row-sub">${esc(b.full_name||'no display name')} · ${b.owner?'belongs to '+esc(b.owner):'admin only'}${b.unread?' · '+b.unread+' unread':''}</div>
        </div>
        <div class="cf-row-acts">
          <select class="field-input" style="padding:5px 8px;font-size:12px;"
                  onchange="mailAssign('${jsStr(b.address)}',this.value)">
            <option value=""${b.owner?'':' selected'}>Admin only</option>
            ${staff.map(u=>`<option value="${escAttr(u)}"${b.owner===u?' selected':''}>${esc(u)}</option>`).join('')}
          </select>
          <button class="db-action-btn cf-danger" onclick="mailDeleteBox('${jsStr(b.address)}')">Delete</button>
        </div></div>`).join('')
      :'<div class="empty-state">No addresses yet.</div>'}
    </div>
  </div>`;
}

function mailFeedback(id, ok, text){
  const fb=$(id); if(!fb) return;
  fb.className='save-feedback '+(ok?'ok':'err'); fb.textContent=text;
}

/* A long install is the one thing on this page that takes minutes. Steps, a
   bar and the last lines of output are what tell a working install from a
   stalled one, so every job (packages and mailcow alike) is drawn the same. */
function jobProgressHtml(j){
  const steps=(j&&j.steps)||[], lines=(j&&j.log)||[];
  if(!steps.length&&!lines.length) return '';
  const pct=Math.max(0,Math.min(100,Number(j&&j.percent)||0));
  const list=steps.map(s=>`<li class="job-step is-${escAttr(s.state)}">${esc(s.label)}</li>`).join('');
  const tail=lines.slice(-6).map(l=>`<div class="job-log-line">${esc(l)}</div>`).join('');
  return `<div class="job-head"><span>${esc((j&&j.action)||'Working')}</span>
      <span class="job-pct">${pct}%</span></div>
    <div class="job-bar"><span style="width:${pct}%"></span></div>
    ${list?`<ol class="job-steps">${list}</ol>`:''}
    ${tail?`<div class="job-log">${tail}</div>`:''}`;
}
function jobRender(id, j){
  const el=$(id); if(!el) return;
  const html=jobProgressHtml(j);
  el.innerHTML=html;
  el.hidden=!html;
}

async function mailPost(path, payload, feedbackId, okMessage){
  try{
    const r=await api(path,{method:'POST',headers:{'Content-Type':'application/json'},
                            body:JSON.stringify(payload||{})});
    const d=await r.json();
    if(!r.ok){ if(feedbackId) mailFeedback(feedbackId,false,d.error||'That did not work.'); return null; }
    if(feedbackId) mailFeedback(feedbackId,true,d.message||okMessage||'Saved.');
    return d;
  }catch(e){ if(feedbackId) mailFeedback(feedbackId,false,'Network error.'); return null; }
}

async function mailConfigureInbound(){
  const domain=($('mail-domain').value||'').trim().toLowerCase();
  if(!domain){ mailFeedback('mail-domain-feedback',false,'Type the domain first.'); return; }
  const d=await mailPost('/api/mail/inbound/prepare',{domain},'mail-domain-feedback');
  if(d){ appToast('Setting up inbound mail','ok'); mailWatchJob(); loadMail(); }
}
async function mailConfigureOutbound(){
  const domain=($('mail-domain').value||'').trim().toLowerCase();
  if(!domain){ mailFeedback('mail-domain-feedback',false,'Type the domain first.'); return; }
  const d=await mailPost('/api/mail/domain',{domain},'mail-domain-feedback');
  if(d){ appToast('Domain saved, now fill in the relay','ok'); loadMail(); }
}
async function mailInbound(action){
  if(action==='prepare'){
    const domain=(MAIL.domain||'');
    const d=await mailPost('/api/mail/inbound/prepare',{domain},'mail-inbound-feedback');
    if(d) mailWatchJob();
    return;
  }
  const d=await mailPost('/api/mail/inbound/'+action,{},'mail-inbound-feedback');
  if(d) mailWatchJob();
}
function mcReveal(id){
  /* The secret sits masked on the card, and the real value is kept in a data
     attribute on the same element, so showing it is a class flip that never
     re-fetches and never disappears when the card re-renders. */
  const el=$(id), btn=$(id+'-toggle'); if(!el||!btn) return;
  const shown=el.classList.toggle('revealed');
  el.textContent=shown?(el.getAttribute('data-real')||''):'••••••••••••';
  btn.textContent=shown?'hide':'show';
}
function mailcowPwToggle(){ mcReveal('mailcow-pw'); }
function mailcowKeyToggle(){ mcReveal('mailcow-key'); }
async function installMissing(){
  /* apt takes minutes on a cold machine, so this starts a background job and
     reports on it in the same place the mailcow jobs report. */
  const components=MAIL_NEEDS.slice();
  if(!components.length){ loadMail(); return; }
  const d=await mailPost('/api/system/install',{components},'mail-inbound-feedback');
  if(d) installWatchJob();
}

let _installJobTimer=null;
function installWatchJob(){
  if(_installJobTimer){ clearTimeout(_installJobTimer); _installJobTimer=null; }
  const tick=async()=>{
    _installJobTimer=null;
    try{
      const j=await getJSON('/api/system/install'); if(!j) return;
      MAIL_JOB=j;
      if(j.busy){
        mailFeedback('mail-inbound-feedback',true,
          'Installing '+(j.action||'packages')+'… '+(j.seconds||0)+'s'+(j.step?' · '+j.step:''));
        jobRender('mail-job-progress',j);
        _installJobTimer=setTimeout(tick,2000); return;
      }
      if(j.error) mailFeedback('mail-inbound-feedback',false,j.error);
      else if(j.action) mailFeedback('mail-inbound-feedback',true,j.output||'Installed.');
      jobRender('mail-job-progress',j);
      loadMail();
    }catch(e){ _installJobTimer=setTimeout(tick,4000); }
  };
  _installJobTimer=setTimeout(tick,1000);
}

let _mailJobTimer=null;
function mailWatchJob(){
  /* Cloning mailcow, installing Docker and pulling several gigabytes of images
     take minutes, so the server runs it in the background and this reports on
     it, step by step, until it finishes. The timer is kept in one place so a
     re-render cannot start a second poll. */
  if(_mailJobTimer){ clearTimeout(_mailJobTimer); _mailJobTimer=null; }
  const tick=async()=>{
    _mailJobTimer=null;
    try{
      const j=await getJSON('/api/mail/inbound-job'); if(!j) return;
      MAIL_JOB=j;
      if(j.busy){
        mailFeedback('mail-inbound-feedback',true,
          (j.action||'Working')+'… '+(j.seconds||0)+'s'+(j.step?' · '+j.step:''));
        jobRender('mail-job-progress',j);
        _mailJobTimer=setTimeout(tick,2000); return;
      }
      if(j.error){ mailFeedback('mail-inbound-feedback',false,j.error); }
      else if(j.action){ mailFeedback('mail-inbound-feedback',true,j.output||'Done.'); }
      jobRender('mail-job-progress',j);
      loadMail();
    }catch(e){ _mailJobTimer=setTimeout(tick,4000); }
  };
  _mailJobTimer=setTimeout(tick,1000);
}
async function mailSaveKey(){
  const key=($('mail-api-key').value||'').trim();
  if(!key){ mailFeedback('mail-inbound-feedback',false,'Paste the API key first.'); return; }
  const d=await mailPost('/api/mail/inbound/key',{key},'mail-inbound-feedback');
  if(d){ $('mail-api-key').value=''; loadMail(); }
}
async function mailSaveRelay(){
  const payload={host:($('mail-relay-host').value||'').trim(),
                 port:($('mail-relay-port').value||'587').trim(),
                 user:($('mail-relay-user').value||'').trim(),
                 password:$('mail-relay-pass').value||'',
                 starttls:$('mail-relay-tls').checked};
  const d=await mailPost('/api/mail/relay',payload,'mail-relay-feedback');
  if(d){ $('mail-relay-pass').value=''; loadMail(); }
}
async function mailCheckRelay(){
  mailFeedback('mail-relay-feedback',true,'Connecting…');
  try{
    const r=await api('/api/mail/relay/check',{method:'POST'});
    const d=await r.json();
    mailFeedback('mail-relay-feedback',!!d.ok,(d.ok?'Works: ':'Failed: ')+(d.detail||''));
    loadMail();
  }catch(e){ mailFeedback('mail-relay-feedback',false,'Network error.'); }
}
async function mailCreateBox(){
  const payload={local_part:($('mail-new-local').value||'').trim().toLowerCase(),
                 full_name:($('mail-new-name').value||'').trim(),
                 owner:$('mail-new-owner').value||''};
  if(!payload.local_part){ mailFeedback('mail-box-feedback',false,'Type the part before the @.'); return; }
  const d=await mailPost('/api/mail/box',payload,'mail-box-feedback');
  if(d){ $('mail-new-local').value=''; $('mail-new-name').value=''; loadMail(); }
}
async function mailAssign(address, owner){
  const d=await mailPost('/api/mail/box/assign',{address,owner},'mail-box-feedback');
  if(d) loadMail();
}
async function mailDeleteBox(address){
  if(!(await uiConfirm('Delete '+address+'?','Every message stored for it goes too.'))) return;
  try{
    const r=await api('/api/mail/box/'+encodeURIComponent(address),{method:'DELETE'});
    const d=await r.json();
    if(!r.ok){ mailFeedback('mail-box-feedback',false,d.error||'Could not delete it.'); return; }
    appToast('Address deleted','ok'); loadMail();
  }catch(e){ mailFeedback('mail-box-feedback',false,'Network error.'); }
}

/* ---- reading ---- */
function fillMailBoxes(){
  const sel=$('mail-box'); if(!sel) return;
  const boxes=MAIL.boxes||[]; const keep=sel.value;
  sel.innerHTML=(boxes.length>1?'<option value="">All my addresses</option>':'') 
    +boxes.map(b=>`<option value="${escAttr(b.address)}">${esc(b.address)}${b.unread?' ('+b.unread+')':''}</option>`).join('');
  sel.hidden=!boxes.length;
  if(keep&&[...sel.options].some(o=>o.value===keep)) sel.value=keep;
  const sync=$('mail-sync-btn');
  if(sync) sync.hidden=!boxes.some(b=>b.server_side);
}
function mailFolder(folder){
  MAIL_FOLDER=folder;
  document.querySelectorAll('[data-mailfolder]').forEach(b=>
    b.classList.toggle('active', b.dataset.mailfolder===folder));
  loadMailMessages();
}
async function loadMailMessages(){
  const list=$('mail-list'); if(!list) return;
  list.innerHTML='<div class="empty-state">Loading&hellip;</div>';
  const box=$('mail-box')?$('mail-box').value:'';
  try{
    const d=await getJSON(`/api/mail/messages?folder=${encodeURIComponent(MAIL_FOLDER)}&box=${encodeURIComponent(box)}`);
    if(!d) return;
    MAIL_MSGS=d.messages||[];
    renderMailList();
  }catch(e){ list.innerHTML='<div class="empty-state">Could not load messages.</div>'; }
}
function renderMailList(){
  const list=$('mail-list');
  if(!MAIL_MSGS.length){
    list.innerHTML=`<div class="empty-state">${MAIL_FOLDER==='sent'
      ?'Nothing sent yet.':'No mail here yet.'}</div>`;
    return;
  }
  list.innerHTML=MAIL_MSGS.map((m,i)=>{
    const who=MAIL_FOLDER==='sent'?m.to_addr:(m.from_name||m.from_addr);
    const preview=(m.body||'').replace(/\s+/g,' ').slice(0,110);
    return `<button class="mail-item${m.unread&&m.direction==='in'?' unread':''}${MAIL_OPEN===m.id?' active':''}"
      onclick="mailOpen(${i})">
      <div class="mail-item-top">
        <span class="mail-item-who">${esc(who||'unknown')}</span>
        <span class="mail-item-when">${esc(String(m.ts).slice(5,16))}</span>
      </div>
      <div class="mail-item-subject">${esc(m.subject||'(no subject)')}</div>
      <div class="mail-item-preview">${esc(preview)}</div>
    </button>`;
  }).join('');
}
function mailInitials(name, addr){
  const source=(name||addr||'?').trim();
  const parts=source.split(/[\s.@_-]+/).filter(Boolean);
  return ((parts[0]||'?')[0]+((parts[1]||'')[0]||'')).toUpperCase();
}
/* An address on this system belongs to somebody, and if that somebody has a
   picture it goes here. Mail from outside has no account behind it, so it gets
   initials: an honest answer rather than a broken image. */
function mailFace(addr, name){
  const face=((MAIL.faces||{})[String(addr||'').toLowerCase()])||{};
  if(face.avatar) return `<span class="mail-avatar"><img src="${escAttr(face.avatar)}" alt=""></span>`;
  return `<span class="mail-avatar">${esc(face.initials||mailInitials(name,addr))}</span>`;
}
function mailOpen(index){
  const m=MAIL_MSGS[index]; if(!m) return;
  MAIL_OPEN=m.id;
  const split=document.querySelector('.mail-split'); if(split) split.classList.add('reading');
  const routeClass=m.status==='failed'?'failed':(m.route||'internal');
  const routeLabel=m.status==='failed'?'not sent':(m.route==='internal'?'internal':'external');
  const who=m.direction==='in'?(m.from_name||m.from_addr):m.to_addr;
  const addr=m.direction==='in'?m.from_addr:m.to_addr;
  $('mail-read').innerHTML=`
    <div class="mail-read-subject">${esc(m.subject||'(no subject)')}</div>
    <div class="mail-read-meta">
      ${mailFace(addr, m.from_name)}
      <span><span class="mail-who-name">${esc(who||'unknown')}</span><br>
        <span class="mail-who-addr">${esc(addr||'')}</span></span>
      <span class="mail-route ${routeClass}">${esc(routeLabel)}</span>
      <span class="mail-item-when" style="margin-left:auto;">${esc(m.ts)}</span>
    </div>
    ${m.status==='failed'&&m.detail?`<div class="cf-missing">${esc(m.detail)}</div>`:''}
    <div class="mail-read-body">${esc(m.body||'(empty message)')}</div>
    <div class="mail-read-acts">
      <button class="save-btn" onclick="mailReply(${index})"><svg class="ic"><use href="#ic-send"/></svg>Reply</button>
      <button class="db-action-btn" onclick="mailMarkUnread(${m.id})">Mark unread</button>
      <button class="db-action-btn cf-danger" onclick="mailDelete(${m.id})">Delete</button>
    </div>`;
  if(m.unread&&m.direction==='in'){
    m.unread=false; renderMailList();
    mailPost('/api/mail/read',{id:m.id,read:true}).then(()=>refreshMailBadge());
  }
}
async function mailMarkUnread(id){
  await mailPost('/api/mail/read',{id,read:false});
  loadMail();
}
async function mailDelete(id){
  if(!(await uiConfirm('Delete this message?','It is removed from this panel.'))) return;
  try{
    const r=await api('/api/mail/message/'+id,{method:'DELETE'});
    if(!r.ok){ appToast('Could not delete it','err'); return; }
    MAIL_OPEN=null;
    $('mail-read').innerHTML=mailNothingOpenHtml();
    appToast('Deleted','ok'); loadMailMessages(); refreshMailBadge();
  }catch(e){ appToast('Network error','err'); }
}
async function mailSync(){
  const boxes=(MAIL.boxes||[]).filter(b=>b.server_side);
  if(!boxes.length){ appToast('No mailbox on the mail server to collect from','warn'); return; }
  const btn=$('mail-sync-btn'); if(btn){ btn.disabled=true; }
  let added=0;
  for(const b of boxes){
    const d=await mailPost('/api/mail/sync',{address:b.address});
    if(d) added+=d.added||0;
  }
  if(btn) btn.disabled=false;
  appToast(added?added+' new message(s)':'Nothing new', added?'ok':'info');
  loadMail();
}

/* ---- writing ---- */
function mailFromChoices(){
  const boxes=MAIL.boxes||[];
  if(boxes.length) return boxes;
  /* No address assigned yet: local mail still has a sender, and the server
     creates that mailbox the first time this account sends. */
  return MAIL.local_sender
    ? [{address:MAIL.local_sender, full_name:(MAIL.me||{}).full_name||'', local_only:true}]
    : [];
}
function mailFromAddress(){
  const sel=$('mail-from');
  if(sel&&sel.value) return sel.value;
  return ($('mail-from-row')&&$('mail-from-row').dataset.address)||'';
}
function mailCompose(prefill){
  const boxes=mailFromChoices(); if(!boxes.length) return;
  const preferred=boxes.find(b=>!b.local_only)||boxes[0];
  const mine=MAIL.me||{};
  const options=boxes.map(b=>`<option value="${escAttr(b.address)}"${b.address===preferred.address?' selected':''}>${esc(b.address)}${b.local_only?' (local)':''}</option>`).join('');
  const face=mailFace(preferred.address, preferred.full_name);
  const who=preferred.local_only
    ? `<span class="mail-who-addr">${esc(preferred.address)}</span>
       <span class="cf-badge">local only, delivers inside this panel</span>`
    : `<span class="mail-who-name">${esc(preferred.full_name||mine.full_name||MAIL.username||'')}</span><br>
       <span class="mail-who-addr">${esc(preferred.address)}</span>`;
  $('mail-from-row').innerHTML=`${face}
    <span class="mail-from-who" id="mail-from-who">${who}</span>
    ${boxes.length>1?`<select class="field-input mail-from-pick" id="mail-from"
        aria-label="Send from" onchange="mailSyncFromHint()">${options}</select>`:''}`;
  $('mail-from-row').dataset.address=preferred.address;
  $('mail-to').value=(prefill&&prefill.to)||'';
  $('mail-subject').value=(prefill&&prefill.subject)||'';
  $('mail-body').value=(prefill&&prefill.body)||'';
  mailFeedback('mail-send-feedback',true,'');
  cfShow('mail-compose-card', true);
  mailSyncRouteHint();
  $('mail-to').focus();
}
function mailSyncFromHint(){
  const sel=$('mail-from'); const who=$('mail-from-who');
  if(sel&&who){
    const box=(MAIL.boxes||[]).find(b=>b.address===sel.value)||{};
    who.innerHTML=box.local_only
      ? `<span class="mail-who-addr">${esc(box.address)}</span>
         <span class="cf-badge">local only, delivers inside this panel</span>`
      : `<span class="mail-who-name">${esc(box.full_name||(MAIL.me||{}).full_name||MAIL.username||'')}</span><br>
         <span class="mail-who-addr">${esc(box.address||'')}</span>`;
    if($('mail-from-row')) $('mail-from-row').dataset.address=sel.value;
  }
  mailSyncRouteHint();
}
function mailCloseCompose(){ cfShow('mail-compose-card', false); }
function mailReply(index){
  const m=MAIL_MSGS[index]; if(!m) return;
  const quoted=(m.body||'').split('\n').map(l=>'> '+l).join('\n');
  mailCompose({to:m.direction==='in'?m.from_addr:m.to_addr,
               subject:/^re:/i.test(m.subject||'')?m.subject:'Re: '+(m.subject||''),
               body:'\n\n'+quoted});
}
function mailRoute(){
  const el=document.querySelector('input[name="mail-route"]:checked');
  return el?el.value:'internal';
}
function mailSyncRouteHint(){
  const hint=$('mail-to-hint'); if(!hint) return;
  const from=mailFromAddress();
  const box=(MAIL.boxes||[]).find(b=>b.address===from)||{};
  const local=!!box.local_only;
  if(local||!MAIL.configured){
    hint.textContent='Local mail: delivered inside this panel as '+from+
      '. Type a username like bob, or a full local address. Nothing leaves this server.';
  } else if(mailRoute()==='internal'){
    hint.textContent='Internal: delivered inside this panel. A full address or a '
      +'username both work, and the message never touches the relay.';
  } else if(!MAIL.outbound_ready){
    hint.textContent='External mail has no relay configured yet, so this cannot be sent.';
  } else {
    hint.textContent='External: handed to the relay and delivered outside.';
  }
}
async function mailSend(){
  const from=mailFromAddress();
  const payload={from, to:($('mail-to').value||'').trim(),
                 subject:($('mail-subject').value||'').trim(),
                 body:$('mail-body').value||'', route:mailRoute()};
  if(!payload.to){ mailFeedback('mail-send-feedback',false,'Who is it going to?'); return; }
  const btn=$('mail-send'); if(btn){ btn.disabled=true; btn.textContent='Sending…'; }
  const d=await mailPost('/api/mail/send',payload,'mail-send-feedback');
  if(btn){ btn.disabled=false; btn.textContent='Send'; }
  if(d){
    appToast(d.route==='internal'?'Delivered internally':'Handed to the relay','ok');
    mailCloseCompose();
    MAIL_FOLDER='sent'; mailFolder('sent');
    loadMail();
  }
}

/* ---- the badge ---- */
function setMailBadge(count){
  [['mail-badge'],['mail-badge-m']].forEach(([id])=>{
    const el=$(id); if(!el) return;
    el.textContent=count>99?'99+':String(count);
    el.hidden=!count;
  });
  const inbox=$('mail-inbox-count');
  if(inbox){ inbox.textContent=count?String(count):''; inbox.style.display=count?'':'none'; }
}
async function refreshMailBadge(){
  if(!$('mail-badge')&&!$('mail-badge-m')) return;
  try{
    const d=await getJSON('/api/mail/unread');
    if(d) setMailBadge(d.unread||0);
  }catch(e){ /* the badge is not worth a message */ }
}
function startMailBadgePolling(){
  if(_mailBadgeTimer) return;
  refreshMailBadge();
  /* A minute is often enough for a mailbox and rare enough to be invisible. */
  _mailBadgeTimer=setInterval(refreshMailBadge, 60000);
}

/* ================= CLOUDFLARE TUNNEL =================
   Four steps, and which one you are on is decided by the server's answer
   rather than by clicking through: no account means step 1, an account and
   no tunnel means step 2, and so on. A step that is not reachable yet is
   dimmed instead of hidden so the whole path is visible from the start.

   While the login link is live the page polls, because the thing being
   waited on happens in a different browser tab and cloudflared exits by
   itself when it is done. The poll stops as soon as the account arrives,
   or when the card is left. */
let CF={}, _cfPoll=null;

function cfStep(id, state, label){
  const step=$('cf-step-'+id); const chip=$('cf-'+state.chip+'-state');
  if(step){
    step.classList.toggle('cf-locked', !!state.locked);
    step.classList.toggle('cf-done', !!state.done);
  }
  if(chip){
    chip.textContent=label;
    chip.className='cf-state'+(state.done?' cf-ok':state.bad?' cf-bad':state.waiting?' cf-wait':'');
  }
}
function cfShow(id, on){ const el=$(id); if(el) el.hidden=!on; }
function cfDisable(id, off){ const el=$(id); if(el) el.disabled=!!off; }

async function loadTunnel(){
  if(!$('cf-card')) return;          /* the card is absent without the grant */
  try{
    const d=await getJSON('/api/config/tunnel'); if(!d) return;
    CF=d;
    renderTunnel();
  }catch(e){
    const fb=$('cf-account-feedback');
    if(fb){ fb.className='save-feedback err'; fb.textContent='Could not read the tunnel state.'; }
  }
}

function renderTunnel(){
  const d=CF||{}, login=d.login||{}, svc=d.service||{};
  const ver=$('cf-version');
  if(ver) ver.textContent=d.version||'';

  const miss=$('cf-missing');
  if(miss){
    if(!d.installed){
      miss.hidden=false;
      miss.textContent='cloudflared is not installed on this server, so tunnels cannot be created. '
        +'Run the installer again, or install cloudflared by hand, and reload this page.';
    } else { miss.hidden=true; }
  }

  /* 1. account */
  const connected=!!d.logged_in, waiting=login.state==='waiting'&&!!login.url;
  cfStep('account', {chip:'account', done:connected, waiting:waiting,
                     bad:login.state==='error', locked:!d.installed},
         connected?'connected':waiting?'waiting':login.state==='error'?'failed':'not connected');
  cfShow('cf-account-idle', d.installed&&!connected&&!waiting);
  cfShow('cf-link-row', waiting);
  cfShow('cf-account-done', connected);
  const link=$('cf-link');
  if(link&&waiting){ link.href=login.url; link.textContent=login.url; }
  const afb=$('cf-account-feedback');
  if(afb&&login.error&&!connected){ afb.className='save-feedback err'; afb.textContent=login.error; }
  else if(afb&&!login.error){ afb.textContent=''; afb.className='save-feedback'; }
  if(waiting) cfStartPoll(); else cfStopPoll();

  /* 2. tunnels */
  const tunnels=d.tunnels||[], remote=d.remote||[], active=d.active||'';
  const conns={}; remote.forEach(t=>{ conns[t.name]=t; });
  cfStep('tunnel', {chip:'tunnel', done:tunnels.length>0, locked:!connected},
         tunnels.length?(tunnels.length+' created'):'none yet');
  const list=$('cf-tunnel-list');
  if(list){
    if(!tunnels.length){
      list.innerHTML='<div class="empty-state">No tunnel yet. One tunnel can carry as many hostnames as you like, so a single one named after this server is usually enough.</div>';
    } else {
      list.innerHTML=tunnels.map(t=>{
        const r=conns[t.name]||null;
        const bits=[t.tunnel_id?t.tunnel_id:'id unknown'];
        if(r) bits.push(r.connections?(r.connections+' live connection'+(r.connections>1?'s':'')):'not connected');
        else if(d.remote_error) bits.push('Cloudflare could not be asked');
        else bits.push('not at Cloudflare any more');
        return `<div class="cf-row">
          <div class="cf-row-main">
            <div class="cf-row-name">${esc(t.name)}${t.name===active?' <span class="cf-badge">runs here</span>':''}</div>
            <div class="cf-row-sub">${esc(bits.join(' · '))}</div>
          </div>
          <div class="cf-row-acts">
            ${t.name===active?'':`<button class="db-action-btn" onclick="tunnelSetActive('${jsStr(t.name)}')">Run this one</button>`}
            <button class="db-action-btn cf-danger" onclick="tunnelDelete('${jsStr(t.name)}')">Delete</button>
          </div></div>`;
      }).join('');
    }
  }
  cfDisable('cf-tunnel-create', !connected);

  /* 3. forwards */
  const routes=d.routes||[];
  cfStep('forward', {chip:'route', done:routes.length>0, locked:!tunnels.length},
         routes.length?(routes.length+' forward'+(routes.length>1?'s':'')):'none yet');
  const rlist=$('cf-route-list');
  if(rlist){
    if(!routes.length){
      rlist.innerHTML='<div class="empty-state">Nothing is forwarded yet. Pick the name people will type and the port it should reach on this machine.</div>';
    } else {
      rlist.innerHTML=routes.map(r=>`<div class="cf-row">
        <div class="cf-row-main">
          <div class="cf-row-name">${esc(r.hostname)}<span class="cf-arrow"> &rarr; </span>${esc(r.local_host)}:${esc(r.local_port)}</div>
          <div class="cf-row-sub">${esc(r.tunnel)} · ${r.dns_ok?'DNS record in place':'DNS record missing'+(r.detail?': '+r.detail:'')}</div>
        </div>
        <div class="cf-row-acts">
          <button class="db-action-btn cf-danger" onclick="tunnelDeleteRoute('${jsStr(r.hostname)}')">Remove</button>
        </div></div>`).join('');
    }
  }
  cfDisable('cf-route-add', !tunnels.length);

  /* 4. running */
  const running=!!svc.active;
  cfStep('run', {chip:'service', done:running, bad:svc.installed&&!running,
                 locked:!routes.length},
         running?'running':svc.installed?(svc.state||'stopped'):'not installed');
  const note=$('cf-service-note');
  if(note){
    note.textContent=running
      ? 'The tunnel is up and will come back by itself after a reboot.'
      : svc.installed
        ? 'The service is installed but not running right now.'
        : 'Installed as a service, the tunnel comes back by itself after a reboot.';
  }
  cfDisable('cf-svc-install', !routes.length);
  cfDisable('cf-svc-restart', !svc.installed);
  cfDisable('cf-svc-stop', !running);
  cfDisable('cf-svc-remove', !svc.installed);
}

function cfStartPoll(){
  if(_cfPoll) return;
  _cfPoll=setInterval(async()=>{
    if(!$('cf-card')||CURRENT!=='config'){ cfStopPoll(); return; }
    try{
      const s=await getJSON('/api/config/tunnel/login'); if(!s) return;
      if(s.state==='connected'){ cfStopPoll(); appToast('Cloudflare account connected','ok'); loadTunnel(); return; }
      if(s.state!=='waiting'){ cfStopPoll(); CF.login=s; renderTunnel(); }
    }catch(e){ /* a poll that fails is not worth a message; the next one may work */ }
  }, 3000);
}
function cfStopPoll(){ if(_cfPoll){ clearInterval(_cfPoll); _cfPoll=null; } }

function cfFeedback(id, ok, text){
  const fb=$(id); if(!fb) return;
  fb.className='save-feedback '+(ok?'ok':'err');
  fb.textContent=text;
}

async function tunnelLogin(){
  const btn=$('cf-login'); if(btn){ btn.disabled=true; btn.textContent='Asking Cloudflare…'; }
  try{
    const r=await api('/api/config/tunnel/login',{method:'POST'});
    const d=await r.json();
    if(!r.ok||d.error){ cfFeedback('cf-account-feedback', false, d.error||'Could not start the login.'); return; }
    CF.login=d;
    if(d.state==='connected'){ loadTunnel(); return; }
    renderTunnel();
  }catch(e){ cfFeedback('cf-account-feedback', false, 'Network error.'); }
  finally{ if(btn){ btn.disabled=false; btn.textContent='Create the link'; } }
}

function tunnelCopyLink(){
  const link=$('cf-link');
  if(link&&link.href) copyVal(link.href,'Login link');
}

async function tunnelDisconnect(){
  if(!(await uiConfirm('Disconnect this Cloudflare account?','Tunnels stay at Cloudflare, but this server cannot manage them until it signs in again.'))) return;
  try{
    const r=await api('/api/config/tunnel/disconnect',{method:'POST'});
    const d=await r.json();
    if(!r.ok){ cfFeedback('cf-account-feedback', false, d.error||'Could not disconnect.'); return; }
    appToast('Account disconnected','ok'); loadTunnel();
  }catch(e){ cfFeedback('cf-account-feedback', false, 'Network error.'); }
}

async function tunnelCreate(){
  const input=$('cf-tunnel-name'); const name=(input?input.value:'').trim().toLowerCase();
  if(!name){ cfFeedback('cf-tunnel-feedback', false, 'Give the tunnel a name.'); return; }
  const btn=$('cf-tunnel-create'); if(btn) btn.disabled=true;
  try{
    const r=await api('/api/config/tunnel/create',{method:'POST',
      headers:{'Content-Type':'application/json'}, body:JSON.stringify({name})});
    const d=await r.json();
    if(!r.ok){ cfFeedback('cf-tunnel-feedback', false, d.error||'Could not create the tunnel.'); return; }
    if(input) input.value='';
    cfFeedback('cf-tunnel-feedback', true, d.message||'Tunnel created.');
    loadTunnel();
  }catch(e){ cfFeedback('cf-tunnel-feedback', false, 'Network error.'); }
  finally{ if(btn) btn.disabled=false; }
}

async function tunnelSetActive(name){
  try{
    const r=await api('/api/config/tunnel/active',{method:'POST',
      headers:{'Content-Type':'application/json'}, body:JSON.stringify({name})});
    const d=await r.json();
    if(!r.ok){ cfFeedback('cf-tunnel-feedback', false, d.error||'Could not switch tunnel.'); return; }
    appToast(name+' will be the one that runs','ok'); loadTunnel();
  }catch(e){ cfFeedback('cf-tunnel-feedback', false, 'Network error.'); }
}

async function tunnelDelete(name){
  if(!(await uiConfirm('Delete the tunnel '+name+'?','Every hostname forwarded through it stops working.'))) return;
  try{
    const r=await api('/api/config/tunnel/'+encodeURIComponent(name),{method:'DELETE'});
    const d=await r.json();
    if(!r.ok){ cfFeedback('cf-tunnel-feedback', false, d.error||'Could not delete the tunnel.'); return; }
    appToast('Tunnel deleted','ok'); loadTunnel();
  }catch(e){ cfFeedback('cf-tunnel-feedback', false, 'Network error.'); }
}

async function tunnelAddRoute(){
  const tunnel=(CF.active||((CF.tunnels||[])[0]||{}).name||'');
  const hostname=($('cf-hostname').value||'').trim().toLowerCase();
  const local_host=($('cf-local-host').value||'').trim().toLowerCase();
  const local_port=($('cf-local-port').value||'').trim();
  if(!tunnel){ cfFeedback('cf-route-feedback', false, 'Create a tunnel first.'); return; }
  if(!hostname||!local_port){ cfFeedback('cf-route-feedback', false, 'A hostname and a local port are both needed.'); return; }
  const btn=$('cf-route-add'); if(btn){ btn.disabled=true; btn.textContent='Adding…'; }
  try{
    const r=await api('/api/config/tunnel/route',{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({tunnel, hostname, local_host:local_host||'127.0.0.1', local_port})});
    const d=await r.json();
    if(!r.ok){ cfFeedback('cf-route-feedback', false, d.error||'Could not add the forward.'); loadTunnel(); return; }
    $('cf-hostname').value=''; $('cf-local-port').value='';
    cfFeedback('cf-route-feedback', true, d.message||'Forward added.');
    loadTunnel();
  }catch(e){ cfFeedback('cf-route-feedback', false, 'Network error.'); }
  finally{ if(btn){ btn.disabled=false; btn.textContent='Add forward'; } }
}

async function tunnelDeleteRoute(hostname){
  if(!(await uiConfirm('Stop forwarding '+hostname+'?','The DNS record at Cloudflare is left in place.'))) return;
  try{
    const r=await api('/api/config/tunnel/route/'+encodeURIComponent(hostname),{method:'DELETE'});
    const d=await r.json();
    if(!r.ok){ cfFeedback('cf-route-feedback', false, d.error||'Could not remove the forward.'); return; }
    appToast('Forward removed','ok'); loadTunnel();
  }catch(e){ cfFeedback('cf-route-feedback', false, 'Network error.'); }
}

async function tunnelService(action){
  if(action==='uninstall'&&!(await uiConfirm('Remove the tunnel service?','The tunnel stops and will not come back after a reboot.'))) return;
  const ids={install:'cf-svc-install', restart:'cf-svc-restart', stop:'cf-svc-stop', uninstall:'cf-svc-remove'};
  const btn=$(ids[action]); const label=btn?btn.textContent:'';
  if(btn){ btn.disabled=true; btn.textContent='Working…'; }
  try{
    const r=await api('/api/config/tunnel/service',{method:'POST',
      headers:{'Content-Type':'application/json'}, body:JSON.stringify({action})});
    const d=await r.json();
    if(!r.ok){ cfFeedback('cf-service-feedback', false, d.error||'That did not work.'); return; }
    cfFeedback('cf-service-feedback', true, d.message||'Done.');
    loadTunnel();
  }catch(e){ cfFeedback('cf-service-feedback', false, 'Network error.'); }
  finally{ if(btn){ btn.disabled=false; btn.textContent=label; } }
}

/* ================= FIREWALL SETTINGS ================= */
async function loadFirewall(){
  if(!$('px-fw-in')) return;   /* the card is absent without the grant */
  try{
    const d=await getJSON('/api/config/firewall'); if(!d) return;
    const st=d.status||{};
    const backend=st.backend?st.backend:'none';
    const bits=[`Backend: ${backend==='none'?'no firewall tool found, rules are recorded only':esc(backend)}`,
                `SSH auto-block: ${d.ssh_limit} failures within ${d.ssh_window_minutes} minutes`];
    $('px-fw-status').innerHTML=bits.map(b=>`<span>${b}</span>`).join('');

    const rules=d.rules||[];
    const draw=(dir, el)=>{
      const rows=rules.filter(r=>r.direction===dir);
      if(!rows.length){ el.innerHTML=`<div class="empty-state">No ${dir==='in'?'inbound':'outbound'} rules.</div>`; return; }
      el.innerHTML=rows.map(r=>`<div class="px-fw-rule">
        <div class="px-fw-rule-info">
          <div class="px-fw-rule-port">${r.port}/${esc(r.protocol)}</div>
          ${r.note?`<div class="px-fw-rule-note" title="${escAttr(r.note)}">${esc(r.note)}</div>`:''}
        </div>
        ${r.auto?'<span class="px-fw-auto">auto</span>':''}
        <span class="px-switch" title="${r.enabled?'Allowed':'Closed'}">
          <input type="checkbox"${r.enabled?' checked':''}
                 onchange="toggleFirewallRule(${r.port},'${jsStr(r.protocol)}','${jsStr(r.direction)}',this)">
          <span class="px-switch-track"><span class="px-switch-knob"></span></span>
        </span>
        <button class="db-action-btn" style="color:var(--danger);" title="Delete this rule"
                onclick="deleteFirewallRule(${r.port},'${jsStr(r.protocol)}','${jsStr(r.direction)}')">
          <svg class="ic"><use href="#ic-trash-2"/></svg></button>
      </div>`).join('');
    };
    draw('in', $('px-fw-in'));
    draw('out', $('px-fw-out'));

    const blocks=d.blocks||[];
    $('px-fw-blocks').innerHTML=blocks.length?blocks.map(b=>`<div class="px-fw-block">
      <div style="flex:1;min-width:0;">
        <div class="px-fw-block-ip">${esc(b.ip)}</div>
        <div class="px-fw-block-why">${esc(b.reason||'no reason recorded')}${b.source?' &middot; '+esc(b.source):''}</div>
      </div>
      <button class="db-action-btn" onclick="unblockFirewallIp('${jsStr(b.ip)}')">Unblock</button>
    </div>`).join(''):'<div class="empty-state">Nothing is blocked.</div>';
  }catch(e){
    $('px-fw-in').innerHTML='<div class="empty-state">Failed to load.</div>';
  }
}
async function addFirewallRule(){
  const fb=$('px-fw-feedback'), btn=$('px-fw-add');
  fb.textContent=''; fb.className='save-feedback';
  const port=parseInt($('px-fw-port').value||'0',10);
  if(!port){ fb.textContent='Enter a port number.'; fb.classList.add('err'); return; }
  btn.disabled=true;
  const body={port, protocol:$('px-fw-protocol').value, direction:$('px-fw-direction').value,
              enabled:true, note:$('px-fw-note').value.trim()};
  try{
    const r=await api('/api/config/firewall/rule',{method:'POST',
      headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const d=await r.json();
    if(!r.ok){ fb.textContent=d.error||'Could not add the rule.'; fb.classList.add('err'); }
    else{
      fb.textContent=d.enforced?'Rule added and applied.':'Rule recorded. '+(d.detail||'The firewall did not apply it.');
      fb.classList.add(d.enforced?'ok':'err');
      $('px-fw-port').value=''; $('px-fw-note').value='';
      loadFirewall();
    }
  }catch(e){ fb.textContent='Network error'; fb.classList.add('err'); }
  btn.disabled=false;
}
async function toggleFirewallRule(port, protocol, direction, el){
  const enabled=el.checked;
  try{
    const r=await api('/api/config/firewall/rule',{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({port, protocol, direction, enabled})});
    const d=await r.json();
    if(!r.ok){ appToast(d.error||'Could not change the rule','err'); el.checked=!enabled; return; }
    appToast(enabled?`Port ${port} allowed`:`Port ${port} closed`,'ok');
  }catch(e){ appToast('Network error','err'); el.checked=!enabled; }
}
async function deleteFirewallRule(port, protocol, direction){
  if(!(await uiConfirm(`Delete the ${direction==='in'?'inbound':'outbound'} rule for ${port}/${protocol}?`,
      'The port goes back to whatever the firewall default is.'))) return;
  try{
    const r=await api('/api/config/firewall/rule',{method:'DELETE',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({port, protocol, direction})});
    const d=await r.json();
    if(!r.ok){ appToast(d.error||'Delete failed','err'); return; }
    appToast('Rule deleted','ok'); loadFirewall();
  }catch(e){ appToast('Network error','err'); }
}
async function unblockFirewallIp(ip){
  if(!(await uiConfirm(`Unblock ${ip}?`,'It will be able to reach this server again.'))) return;
  try{
    const r=await api('/api/system/ssh-unblock',{method:'POST',
      headers:{'Content-Type':'application/json'},body:JSON.stringify({ip})});
    const d=await r.json();
    if(!r.ok){ appToast(d.error||'Could not unblock','err'); return; }
    appToast('Unblocked','ok'); loadFirewall();
  }catch(e){ appToast('Network error','err'); }
}

/* ================= SERVICES ================= */
let SVC_ALL=[];
async function loadServices(){ const d=await getJSON('/api/services'); if(!d) return; SVC_ALL=d.services||[]; renderServices(); }
function renderServices(){
  const q=($('svc-search')?.value||'').toLowerCase();
  const list=SVC_ALL.filter(s=>!q||s.name.toLowerCase().includes(q)||(s.description||'').toLowerCase().includes(q));
  const body=$('svc-list'); if(!body) return;
  const canRestart=!!((window.MGMT_PERMS||{}).svc_restart);
  const canStop=!!((window.MGMT_PERMS||{}).svc_stop);
  body.innerHTML=`<table><thead><tr><th>Service</th><th>State</th><th>Description</th><th>Actions</th></tr></thead><tbody>`+
    list.map(s=>{ const on=s.active==='active';
      const restart=canRestart?`<button class="db-action-btn" onclick="svc('${jsStr(s.short)}','restart')">Restart</button>`:'';
      const stopStart=on
        ? (canStop?`<button class="db-action-btn" style="border-color:var(--danger);color:var(--danger);" onclick="svc('${jsStr(s.short)}','stop')">Stop</button>`:'')
        : (canRestart?`<button class="db-action-btn" style="border-color:var(--success);color:var(--success);" onclick="svc('${jsStr(s.short)}','start')">Start</button>`:'');
      return `<tr><td style="font-family:var(--mono);font-size:12px;">${esc(s.short)}</td>
        <td><span style="font-weight:700;color:${on?'var(--success)':(s.active==='failed'?'var(--danger)':'var(--gray-500)')}">${esc(s.active)}</span><span style="color:var(--gray-500);font-size:11px;"> / ${esc(s.sub)}</span></td>
        <td style="color:var(--gray-600);">${esc(s.description)}</td>
        <td style="white-space:nowrap;">${restart}${stopStart}
          <button class="db-action-btn" onclick="svcDetail('${jsStr(s.short)}')">Status</button></td></tr>`;
    }).join('')+`</tbody></table>`;
}
async function svc(name,action){
  if((action==='stop'||action==='restart')&&!(await appConfirm(action+' '+name+'?',{title:'Confirm',danger:true}))) return;
  const r=await api('/api/services/'+encodeURIComponent(name)+'/'+action,{method:'POST'}); if(!r) return;
  const d=await r.json(); if(!d.ok) appToast('Failed: '+(d.message||'error'),'err'); else appToast(name+' '+action+' ✓','ok');
  setTimeout(loadServices,700);
}
async function svcDetail(name){
  _srvDetailKind=null; $('srv-detail-title').textContent='Service, '+name; $('srv-detail-overlay').classList.add('open');
  const b=$('srv-detail-body'); b.innerHTML='<div class="empty-state">Loading…</div>';
  const d=await getJSON('/api/services/'+encodeURIComponent(name)); if(!d) return;
  b.innerHTML=`<div style="margin-bottom:8px;">active: <b>${esc(d.active)}</b> · on boot: <b>${esc(d.enabled)}</b></div>
    <pre style="background:var(--gray-50);border:1px solid var(--gray-200);border-radius:6px;padding:12px;max-height:56vh;overflow:auto;font-size:12px;white-space:pre-wrap;font-family:var(--mono);">${esc(d.status||'')}</pre>`;
}

/* ================= LOGS (security + panel actions) ================= */
let _secSection='panel-actions', _secSSHData=null, _secCounts={};
const LOG_CAT_DEFAULT_SECTION={ssh:'ssh-sessions',web:'access-log',server:'panel-actions'};
function showLogCategory(cat){
  document.querySelectorAll('.log-cat-tab').forEach(b=>b.classList.toggle('active',b.dataset.logcat===cat));
  document.querySelectorAll('.sec-cat-group').forEach(g=>{ g.hidden=(g.dataset.logcat!==cat); });
  showSecSection(LOG_CAT_DEFAULT_SECTION[cat]||'panel-actions');
}
function showSecSection(name){
  _secSection=name;
  document.querySelectorAll('.sec-section-btn').forEach(b=>b.classList.toggle('active',b.dataset.sec===name));
  renderSecSection();
}
function secHeader(label,clearKind,liveNote){
  const n=_secCounts[clearKind]; const total=(n===undefined||n===null)?'n/a':n.toLocaleString();
  const clearBtn=clearKind?`<button class="db-action-btn" style="border-color:var(--danger);color:var(--danger);" onclick="clearSecLog('${clearKind}','${jsStr(label)}')"><svg class="ic"><use href="#ic-trash-2"/></svg>Clear ${esc(label)}</button>`:'';
  return `<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px;"><span style="font-size:12px;color:var(--gray-600);">${esc(liveNote||'')}</span>
    <span style="margin-left:auto;font-size:12px;font-weight:700;padding:3px 9px;border-radius:4px;background:var(--gray-100);">Total stored: ${total}</span>${clearBtn}</div>`;
}
async function clearSecLog(kind,label){
  if(!(await appConfirm(`Permanently delete ALL stored "${label}" records? This cannot be undone.`,{title:'Clear '+label,danger:true}))) return;
  try{ const r=await api('/api/system/clear-log',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({kind})});
    const d=await r.json(); if(d.error){ appToast('Could not clear: '+d.error,'err'); return; }
    appToast(`Cleared ${d.removed} record(s) from ${label}.`,'ok'); loadSecurityLogs();
  }catch(e){ appToast('Network error: '+e,'err'); }
}
/* The range control drives both the tiles and the SSH event list, so the
   numbers and the rows below them always describe the same window. The server
   resolves the range name; sending it raw would let a query string pick an
   interval. */
function secRange(){
  const el=document.querySelector('input[name="sec-range"]:checked');
  return el?el.value:'today';
}
const SEC_RANGE_SINCE={today:'today','3days':'3 days ago',week:'7 days ago',month:'30 days ago'};

async function loadSecurityLogs(){
  const range=secRange();
  const since=SEC_RANGE_SINCE[range]||'today';
  $('sec-content').innerHTML='<div class="empty-state">Loading…</div>';
  try{
    const [sshRes,webRes,cntRes,sumRes]=await Promise.all([
      api('/api/system/ssh-logs?limit=300&since='+encodeURIComponent(since)),
      api('/api/system/web-login-logs?limit=100'),
      api('/api/system/log-counts'),
      api('/api/system/security-summary?range='+encodeURIComponent(range))]);
    try{ _secCounts=await cntRes.json()||{}; }catch(_){ _secCounts={}; }
    _secSSHData=await sshRes.json(); const webData=await webRes.json();
    _secSSHData._webLogs=webData.logs||[]; _secSSHData._webTotal=webData.total||0;
    _secSSHData._webSuccess=webData.success||0; _secSSHData._webFailed=webData.failed||0;

    let sum={}; try{ sum=await sumRes.json()||{}; }catch(_){}
    const n=v=>(v==null?'n/a':Number(v).toLocaleString());
    const win=(sum.range_label||'today').toLowerCase();
    $('sec-ssh-ok').textContent=n(sum.ssh_success);
    $('sec-ssh-bad').textContent=n(sum.ssh_failed);
    $('sec-web-ok').textContent=n(sum.web_success);
    $('sec-web-bad').textContent=n(sum.web_failed);
    $('sec-ssh-ok-foot').textContent='accepted over SSH, '+win;
    $('sec-ssh-bad-foot').textContent='refused over SSH, '+win;
    $('sec-web-ok-foot').textContent='signed in here, '+win;
    $('sec-web-bad-foot').textContent='wrong credentials, '+win;
    _secBlocked={ips:sum.blocked_ips||0,devices:sum.blocked_devices||0,sessions:sum.active_sessions||0};
  }catch(e){ _secSSHData={error:String(e)}; }
  renderSecSection();
}
let _secBlocked={ips:0,devices:0,sessions:0};
function renderSecSection(){
  const c=$('sec-content');
  if(_secSection==='panel-actions') return loadPanelActions(c);
  if(_secSection==='access-log') return loadAccessLog(c);
  if(_secSection==='web-sessions') return loadWebSessions(c);
  if(_secSection==='fp-blocked') return loadFpBlocked(c);
  if(_secSection==='web-blocked') return loadWebBlocked(c);
  if(!_secSSHData){ c.innerHTML='<div class="empty-state">No data loaded.</div>'; return; }
  if(_secSSHData.error){ c.innerHTML=`<div class="empty-state">Error: ${esc(_secSSHData.error)}</div>`; return; }
  if(_secSection==='ssh-sessions'){
    const rows=(_secSSHData.current_sessions||[]).map(s=>`<tr><td>${esc(s.remote)}</td><td>${esc(s.local)}</td><td>${esc(s.process)}</td><td>${esc(s.pid??'n/a')}</td></tr>`).join('');
    c.innerHTML=secHeader('SSH Events','ssh','Live SSH connections on port 22 right now.')+`<table><thead><tr><th>Remote IP:Port</th><th>Local</th><th>Process</th><th>PID</th></tr></thead><tbody>${rows||'<tr><td colspan="4" style="color:var(--gray-400);text-align:center;">No active SSH sessions.</td></tr>'}</tbody></table>`; return;
  }
  if(_secSection==='ssh-accepted'){
    const rows=(_secSSHData.accepted||[]).slice(0,100).map(e=>`<tr><td style="white-space:nowrap;">${esc(e.ts)}</td><td><b>${esc(e.ip??'n/a')}</b></td><td>${esc(e.user??'n/a')}</td><td>${esc(e.method??'n/a')}</td><td>${esc(e.port??'n/a')}</td></tr>`).join('');
    c.innerHTML=secHeader('SSH Events','ssh',`${(_secSSHData.accepted||[]).length} successful SSH logins.`)+`<table><thead><tr><th>Timestamp</th><th>IP</th><th>User</th><th>Method</th><th>Port</th></tr></thead><tbody>${rows||'<tr><td colspan="5" style="color:var(--gray-400);text-align:center;">No successful logins.</td></tr>'}</tbody></table>`; return;
  }
  if(_secSection==='ssh-fingerprints'){
    const rows=(_secSSHData.fingerprints||[]).slice(0,100).map(e=>`<tr><td style="white-space:nowrap;">${esc(e.ts)}</td><td>${esc(e.ip??'n/a')}</td><td style="font-family:monospace;font-size:11px;">${esc(e.fingerprint??'n/a')}</td></tr>`).join('');
    c.innerHTML=secHeader('SSH Events','ssh','SSH key fingerprints presented during authentication.')+`<table><thead><tr><th>Timestamp</th><th>IP</th><th>Fingerprint</th></tr></thead><tbody>${rows||'<tr><td colspan="3" style="color:var(--gray-400);text-align:center;">No fingerprint events.</td></tr>'}</tbody></table>`; return;
  }
  if(_secSection==='ssh-top-ips'){
    const rows=(_secSSHData.ip_stats||[]).map(s=>`<tr><td style="cursor:pointer;text-decoration:underline dotted;" onclick="sshAttacker('${jsStr(s.ip)}')"><b>${esc(s.ip)}</b></td><td>${s.attempts}</td><td style="color:${s.success>0?'var(--success)':'var(--danger)'}">${s.success>0?s.success+' ✓':'0'}</td><td style="color:var(--gray-600);font-size:11px;">${esc(s.last_seen)}</td><td><button class="db-action-btn" style="border-color:var(--danger);color:var(--danger);font-size:11px;padding:2px 8px;" onclick="sshBlock('${jsStr(s.ip)}')">Block device</button></td></tr>`).join('');
    c.innerHTML=secHeader('SSH Events','ssh','Top IPs by connection attempts (green = got in). Click an IP to see what it tried.')+`<table><thead><tr><th>IP</th><th>Attempts</th><th>Success</th><th>Last Seen</th><th>Action</th></tr></thead><tbody>${rows||'<tr><td colspan="5" style="color:var(--gray-400);text-align:center;">No data.</td></tr>'}</tbody></table>`; return;
  }
  if(_secSection==='ssh-events'){
    /* Every row that names an address carries a Block action. Seeing a source
       hammering the log and then having to go find it in another section to do
       anything about it is where the old layout gave up. */
    const rows=(_secSSHData.events||[]).slice(0,200).map(e=>{ const color=e.event==='ACCEPTED'?'var(--success)':e.event==='FAILED'?'var(--danger)':'var(--gray-600)';
      const act=e.ip?`<button class="db-action-btn" style="border-color:var(--danger);color:var(--danger);font-size:11px;padding:2px 8px;" onclick="sshBlock('${jsStr(e.ip)}')">Block IP</button>`:'';
      return `<tr><td style="white-space:nowrap;font-size:11px;">${esc(e.ts)}</td><td style="color:${color};font-weight:${e.event==='ACCEPTED'?'700':'400'}">${esc(e.event)}</td><td style="cursor:pointer;text-decoration:underline dotted;" onclick="sshAttacker('${jsStr(e.ip||'')}')">${esc(e.ip??'n/a')}</td><td>${esc(e.user??'n/a')}</td><td>${esc(e.method??'n/a')}</td><td style="font-family:monospace;font-size:10px;">${esc(e.fingerprint??'')}</td><td>${act}</td></tr>`;}).join('');
    c.innerHTML=secHeader('SSH Events','ssh',`All SSH events (most recent first), persisted across journald rotation. ${_secSSHData.autoblock_note||''}`)+`<table><thead><tr><th>Timestamp</th><th>Event</th><th>IP</th><th>User</th><th>Method</th><th>Fingerprint</th><th>Action</th></tr></thead><tbody>${rows||'<tr><td colspan="7" style="color:var(--gray-400);text-align:center;">No events.</td></tr>'}</tbody></table>`; return;
  }
  if(_secSection==='web-logs'){
    /* The attempted password used to have a column here. It is no longer stored:
       people mistype, so it was a plaintext password store readable by anyone
       with the Logs grant. What replaced it is the device, which is what you
       actually need to know when the same machine keeps trying. */
    const rows=(_secSSHData._webLogs||[]).map((e,i)=>{ const ok=e.success;
      const dev=e.fingerprint?`<span title="${escAttr((e.fingerprint||'')+' · '+(e.fp_hash||''))}">${esc(e.fingerprint)}</span>`:'<span style="color:var(--gray-400);">not recorded</span>';
      const act=e.ip?`<button class="db-action-btn" style="border-color:var(--danger);color:var(--danger);font-size:11px;padding:2px 8px;" onclick="sshBlock('${jsStr(e.ip)}')">Block IP</button>`:'';
      return `<tr style="${!ok?'background:color-mix(in srgb, var(--danger) 4%, transparent)':''}"><td style="white-space:nowrap;font-size:11px;cursor:pointer;text-decoration:underline dotted;" onclick="openLineDetail('Web login',_secSSHData._webLogs[${i}])">${esc(String(e.ts).slice(0,19))}</td><td style="cursor:pointer;text-decoration:underline dotted;" onclick="openIpDetail('${jsStr(e.ip)}')"><b>${esc(e.ip)}</b></td><td style="font-family:monospace;">${esc(e.username??'n/a')}</td><td style="color:${ok?'var(--success)':'var(--danger)'};font-weight:700">${ok?'OK':'FAIL'}</td><td style="font-size:11px;">${dev}</td><td style="font-size:11px;color:var(--gray-600);">${esc(e.details??'')}</td><td>${act}</td></tr>`;}).join('');
    c.innerHTML=secHeader('Web Login Logs','web_logins',`Panel login history, ${_secSSHData._webTotal??0} total · ${_secSSHData._webSuccess??0} ok · ${_secSSHData._webFailed??0} failed. ${_secBlocked.ips} address(es) and ${_secBlocked.devices} device(s) blocked right now.`)+`<table><thead><tr><th>Timestamp</th><th>IP</th><th>Username</th><th>Result</th><th>Device</th><th>Details</th><th>Action</th></tr></thead><tbody>${rows||'<tr><td colspan="7" style="color:var(--gray-400);text-align:center;">No login records.</td></tr>'}</tbody></table>`; return;
  }
}
async function loadPanelActions(c){
  c.innerHTML='<div class="empty-state">Loading panel actions…</div>';
  const lvl=$('pa-level')?.value||'', cat=$('pa-cat')?.value||'', q=$('pa-q')?.value||'';
  const d=await getJSON('/api/logs?level='+lvl+'&category='+cat+'&q='+encodeURIComponent(q)+'&limit=400'); if(!d) return;
  const cc=await getJSON('/api/logs/counts');
  const lvlColor=l=>({INFO:'var(--gray-600)',ACTION:'var(--accent)',WARN:'var(--warn)',ERROR:'var(--danger)'}[l]||'var(--gray-600)');
  const rows=(d.logs||[]).map(l=>`<tr>
    <td style="white-space:nowrap;font-size:11px;font-family:var(--mono);color:var(--gray-600);">${esc(l.ts)}</td>
    <td style="font-weight:700;color:${lvlColor(l.level)};">${esc(l.level)}</td>
    <td><span style="font-size:11px;background:var(--gray-100);border-radius:3px;padding:1px 7px;">${esc(l.category)}</span></td>
    <td>${esc(l.action)}${l.target?` <span style="color:var(--gray-500);">→ ${esc(l.target)}</span>`:''}</td>
    <td>${esc(l.actor)}${l.ip?` <span style="color:var(--gray-500);">· ${esc(l.ip)}</span>`:''}</td>
    <td style="color:${l.status==='ok'?'var(--success)':(l.status==='failed'||l.status==='denied'?'var(--danger)':'var(--gray-600)')};font-weight:600;">${esc(l.status)}</td>
    <td style="font-size:11px;font-family:var(--mono);color:var(--gray-600);max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escAttr(l.detail)}">${esc((l.detail||'').slice(0,120))}</td></tr>`).join('');
  const b=cc?cc.by_level:{};
  c.innerHTML=`<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
      <span style="font-size:12px;color:var(--gray-600);">Every action and data movement performed through this panel by any user, logins, service control, terminal commands, security actions.</span>
      <span style="margin-left:auto;"></span>
      <select id="pa-level" onchange="loadPanelActions(document.getElementById('sec-content'))" style="padding:5px 8px;border:1px solid var(--gray-200);border-radius:4px;font-size:12px;background:var(--white);color:var(--black);"><option value="">All levels</option><option>INFO</option><option>ACTION</option><option>WARN</option><option>ERROR</option></select>
      <select id="pa-cat" onchange="loadPanelActions(document.getElementById('sec-content'))" style="padding:5px 8px;border:1px solid var(--gray-200);border-radius:4px;font-size:12px;background:var(--white);color:var(--black);"><option value="">All categories</option><option>AUTH</option><option>SERVICE</option><option>TERMINAL</option><option>SYSTEM</option></select>
      <input id="pa-q" placeholder="search…" onkeydown="if(event.key==='Enter')loadPanelActions(document.getElementById('sec-content'))" style="width:140px;padding:5px 8px;border:1px solid var(--gray-200);border-radius:4px;font-size:12px;background:var(--white);color:var(--black);">
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
      <span style="font-size:12px;font-weight:700;padding:3px 9px;border-radius:4px;background:var(--gray-100);">${cc?cc.total:0} total</span>
      <span style="font-size:12px;padding:3px 9px;border-radius:4px;background:color-mix(in srgb, var(--accent) 12%, transparent);color:var(--accent);">${b.ACTION||0} actions</span>
      <span style="font-size:12px;padding:3px 9px;border-radius:4px;background:color-mix(in srgb, var(--warn) 14%, transparent);color:var(--warn);">${b.WARN||0} warn</span>
      <span style="font-size:12px;padding:3px 9px;border-radius:4px;background:color-mix(in srgb, var(--danger) 12%, transparent);color:var(--danger);">${b.ERROR||0} error</span></div>
    <table><thead><tr><th>Time</th><th>Level</th><th>Category</th><th>Action</th><th>Actor</th><th>Status</th><th>Detail</th></tr></thead>
    <tbody>${rows||'<tr><td colspan="7" style="color:var(--gray-400);text-align:center;">No actions logged yet.</td></tr>'}</tbody></table>`;
  // restore filter values
  if($('pa-level')) $('pa-level').value=lvl; if($('pa-cat')) $('pa-cat').value=cat; if($('pa-q')) $('pa-q').value=q;
}
let _alPage=1,_alIp='',_alPath='';
async function loadAccessLog(c,page,ipF,pathF){
  page=page??_alPage; ipF=ipF??_alIp; pathF=pathF??_alPath; _alPage=page; _alIp=ipF; _alPath=pathF;
  c.innerHTML='<div class="empty-state">Loading access log…</div>';
  const params=new URLSearchParams({page,limit:100}); if(ipF) params.set('ip',ipF); if(pathF) params.set('path',pathF);
  try{
    const d=await (await api('/api/system/access-log?'+params)).json(); const logs=d.logs||[];
    const methodColor=m=>({GET:'var(--info)',POST:'var(--success)',DELETE:'var(--danger)',PUT:'var(--warn)',PATCH:'var(--info)'}[m]||'var(--gray-500)');
    const statusColor=s=>s<300?'var(--success)':s<400?'var(--info)':s<500?'var(--warn)':'var(--danger)';
    const rows=logs.map(r=>{ const ua=r.user_agent||'';
      const browser=ua.match(/Chrome\/[\d.]+/)?'Chrome':ua.match(/Firefox\/[\d.]+/)?'Firefox':ua.match(/Safari\/[\d.]+/)?'Safari':ua.match(/curl/)?'curl':ua.match(/[Pp]ython/)?'Python':ua.match(/bot|crawl|spider/i)?'Bot':ua.slice(0,14)||'n/a';
      const pathCell=r.query?`${esc(r.path)}<span style="color:var(--gray-400);font-size:10px;">?${esc(r.query.slice(0,40))}</span>`:esc(r.path);
      return `<tr><td style="font-size:11px;white-space:nowrap;cursor:pointer;text-decoration:underline dotted;" onclick="openAccessDetail(${r.id})">${esc(String(r.ts).slice(0,19))}</td><td style="cursor:pointer;text-decoration:underline dotted;" onclick="openIpDetail('${jsStr(r.ip)}')"><b>${esc(r.ip)}</b></td><td style="font-weight:700;color:${methodColor(r.method)}">${esc(r.method)}</td><td style="font-family:monospace;font-size:11px;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;cursor:pointer;text-decoration:underline dotted;" onclick="loadAccessLog(document.getElementById('sec-content'),1,'','${jsStr(r.path)}')">${pathCell}</td><td style="font-weight:700;color:${statusColor(r.status_code)}">${r.status_code}</td><td style="font-size:11px;color:var(--gray-600);">${r.duration_ms??'n/a'}ms</td><td style="font-size:11px;color:var(--gray-600);">${esc(browser)}</td><td style="font-size:11px;color:var(--gray-600);">${esc(r.authed_user||'n/a')}</td></tr>`;}).join('');
    const totalPages=Math.max(1,Math.ceil((d.total||0)/100));
    const prevBtn=page>1?`<button class="db-action-btn" onclick="loadAccessLog(document.getElementById('sec-content'),${page-1})">← Prev</button>`:'';
    const nextBtn=page<totalPages?`<button class="db-action-btn" onclick="loadAccessLog(document.getElementById('sec-content'),${page+1})">Next →</button>`:'';
    const activeFilter=(ipF||pathF)?`<span style="background:color-mix(in srgb, var(--info) 12%, transparent);color:var(--info);padding:2px 8px;border-radius:3px;font-size:11px;margin-left:8px;">${ipF?'IP: '+esc(ipF):''}${ipF&&pathF?' · ':''}${pathF?'Path: '+esc(pathF):''} <span style="cursor:pointer;" onclick="loadAccessLog(document.getElementById('sec-content'),1,'','')">× clear</span></span>`:'';
    c.innerHTML=secHeader('Access Log','access','Every page and API request hitting the server (logins and admin actions included).')+`
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px;"><div style="font-size:12px;color:var(--gray-600);"><b>${d.total??0}</b> requests • <b>${d.unique_ips??0}</b> IPs • page ${page}/${totalPages}${activeFilter}</div>
        <div style="margin-left:auto;display:flex;gap:6px;align-items:center;"><input id="al-ip-f" placeholder="Filter IP" value="${escAttr(ipF)}" style="width:120px;padding:5px 8px;border:1px solid var(--gray-200);border-radius:4px;font-size:12px;background:var(--white);color:var(--black);"><input id="al-path-f" placeholder="Filter path" value="${escAttr(pathF)}" style="width:140px;padding:5px 8px;border:1px solid var(--gray-200);border-radius:4px;font-size:12px;background:var(--white);color:var(--black);"><button class="db-action-btn" onclick="loadAccessLog(document.getElementById('sec-content'),1,document.getElementById('al-ip-f').value,document.getElementById('al-path-f').value)">Filter</button>${prevBtn}${nextBtn}</div></div>
      <table><thead><tr><th>Timestamp</th><th>IP</th><th>Method</th><th>Path</th><th>Status</th><th>Time</th><th>Browser</th><th>User</th></tr></thead><tbody>${rows||'<tr><td colspan="8" style="color:var(--gray-400);text-align:center;">No requests logged yet.</td></tr>'}</tbody></table>`;
  }catch(e){ c.innerHTML=`<div class="empty-state">Error: ${esc(String(e))}</div>`; }
}
async function loadWebSessions(c){
  c.innerHTML='<div class="empty-state">Loading sessions…</div>';
  try{
    const d=await (await api('/api/system/web-sessions?limit=100')).json();
    const rows=(d.sessions||[]).map(s=>{ const isActive=s.status==='active', isExpired=s.status==='expired';
      const statusLabel=isActive?'<span style="color:var(--success);font-weight:700;">● ACTIVE</span>':isExpired?'<span style="color:var(--warn);">EXPIRED</span>':'<span style="color:var(--gray-500);">LOGGED OUT</span>';
      const ua=s.user_agent||''; const browser=ua.match(/Chrome\/[\d.]+/)?'Chrome':ua.match(/Firefox\/[\d.]+/)?'Firefox':ua.match(/Safari\/[\d.]+/)?'Safari':ua.slice(0,20)||'n/a';
      return `<tr style="${isActive?'background:color-mix(in srgb, var(--success) 5%, transparent)':''}"><td style="font-family:monospace;font-size:11px;" title="${escAttr(s.session_id)}">${esc((s.session_id||'').slice(0,12))}…</td><td style="font-weight:600;">${esc(s.username)}</td><td style="cursor:pointer;text-decoration:underline dotted;" onclick="openIpDetail('${jsStr(s.ip)}')"><b>${esc(s.ip)}</b></td><td style="font-size:11px;color:var(--gray-600);" title="${escAttr(ua)}">${esc(browser)}</td><td style="font-size:11px;white-space:nowrap;">${esc(String(s.login_at).slice(0,19))}</td><td style="font-size:11px;white-space:nowrap;">${esc(String(s.expires_at).slice(0,19))}</td><td style="font-size:11px;white-space:nowrap;">${s.logout_at?esc(String(s.logout_at).slice(0,19)):'<span style="color:var(--gray-400)">n/a</span>'}</td><td>${statusLabel}</td></tr>`;}).join('');
    c.innerHTML=secHeader('Sessions','sessions','Every web login session (active, expired, logged out).')+`
      <div style="display:flex;gap:16px;margin-bottom:14px;flex-wrap:wrap;"><div style="padding:10px 18px;border-radius:6px;border:1px solid var(--gray-200);background:var(--gray-50);"><div style="font-size:11px;color:var(--gray-600);text-transform:uppercase;letter-spacing:.6px;">Active Now</div><div style="font-size:22px;font-weight:700;color:var(--success);">${d.active??0}</div></div><div style="padding:10px 18px;border-radius:6px;border:1px solid var(--gray-200);background:var(--gray-50);"><div style="font-size:11px;color:var(--gray-600);text-transform:uppercase;letter-spacing:.6px;">Total Sessions</div><div style="font-size:22px;font-weight:700;">${d.total??0}</div></div></div>
      <table><thead><tr><th>Session ID</th><th>User</th><th>IP</th><th>Browser</th><th>Login</th><th>Expires</th><th>Logged Out</th><th>Status</th></tr></thead><tbody>${rows||'<tr><td colspan="8" style="color:var(--gray-400);text-align:center;">No sessions yet.</td></tr>'}</tbody></table>`;
  }catch(e){ c.innerHTML=`<div class="empty-state">Error: ${esc(String(e))}</div>`; }
}
async function loadWebBlocked(c){
  try{
    const d=await (await api('/api/system/web-blocked-ips')).json();
    const rows=(d.blocked||[]).map(b=>{ const isB=b.blocked_until&&new Date(b.blocked_until)>new Date();
      return `<tr><td><b>${esc(b.ip)}</b></td><td style="color:var(--danger);font-weight:600;">${b.fail_count}</td><td style="font-size:11px;">${esc(String(b.first_fail).slice(0,19))}</td><td style="font-size:11px;">${esc(String(b.last_fail).slice(0,19))}</td><td style="font-size:11px;">${isB?`<span style="color:var(--danger);font-weight:600;">${esc(String(b.blocked_until).slice(0,19))}</span>`:'<span style="color:var(--gray-400)">n/a</span>'}</td><td style="font-size:11px;color:var(--gray-600);">${esc(b.note??'')}</td><td><button class="db-action-btn" style="color:var(--danger);" onclick="unblockWebIp('${jsStr(b.ip)}',this)">Unblock</button></td></tr>`;}).join('');
    c.innerHTML=secHeader('Blocked IPs','blocked','IPs locked out of the panel.')+`
      <div style="background:var(--gray-50);border:1px solid var(--gray-200);border-radius:6px;padding:14px 16px;margin-bottom:16px;"><div style="font-weight:700;font-size:13px;margin-bottom:10px;">Block an IP manually</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;"><input id="block-ip-input" placeholder="IP (1.2.3.4 or 1.2.3.0/24)" style="flex:1;min-width:180px;padding:7px 10px;border:1px solid var(--gray-200);border-radius:4px;font-family:monospace;font-size:13px;background:var(--white);color:var(--black);"><select id="block-ip-dur" style="padding:7px 10px;border:1px solid var(--gray-200);border-radius:4px;font-size:13px;background:var(--white);color:var(--black);"><option value="1">1 hour</option><option value="24">24 hours</option><option value="168">1 week</option><option value="8760" selected>1 year</option></select><input id="block-ip-note" placeholder="Note (optional)" style="width:160px;padding:7px 10px;border:1px solid var(--gray-200);border-radius:4px;font-size:13px;background:var(--white);color:var(--black);"><button class="db-action-btn" style="background:var(--black);color:var(--white);padding:7px 16px;" onclick="manualBlockIp()">Block IP</button></div>
        <div id="block-ip-msg" style="margin-top:8px;font-size:12px;min-height:16px;"></div></div>
      <table><thead><tr><th>IP</th><th>Fails</th><th>First Seen</th><th>Last Attempt</th><th>Blocked Until</th><th>Note</th><th>Action</th></tr></thead><tbody>${rows||'<tr><td colspan="7" style="color:var(--gray-400);text-align:center;">No blocked IPs.</td></tr>'}</tbody></table>`;
  }catch(e){ c.innerHTML=`<div class="empty-state">Error: ${esc(String(e))}</div>`; }
}
async function loadFpBlocked(c){
  c.innerHTML='<div class="empty-state">Loading blocked devices…</div>';
  try{
    const d=await (await api('/api/system/fp-blocked')).json();
    const rows=(d.blocked||[]).map(b=>{ const isB=b.blocked_until&&new Date(b.blocked_until)>new Date(); let sample=b.sample||'';
      try{ const o=JSON.parse(b.sample); sample=[o.platform,o.screen,o.timezone,o.gpu].filter(Boolean).join(' · '); }catch(_){}
      return `<tr><td><code style="font-size:11px;">${esc((b.fp_hash||'').slice(0,16))}</code></td><td style="color:var(--danger);font-weight:600;">${b.fail_count}</td><td style="cursor:pointer;text-decoration:underline dotted;" onclick="openIpDetail('${jsStr(b.last_ip||'')}')"><b>${esc(b.last_ip||'n/a')}</b></td><td style="font-size:11px;color:var(--gray-600);max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escAttr(b.sample||'')}">${esc(sample.slice(0,60))}</td><td style="font-size:11px;">${esc(String(b.last_fail).slice(0,19))}</td><td style="font-size:11px;">${isB?`<span style="color:var(--danger);font-weight:600;">${esc(String(b.blocked_until).slice(0,19))}</span>`:'<span style="color:var(--gray-400)">expired</span>'}</td><td><button class="db-action-btn" style="color:var(--danger);" onclick="unblockFp('${jsStr(b.fp_hash)}',this)">Unblock</button></td></tr>`;}).join('');
    c.innerHTML=secHeader('Blocked Devices','fp_blocked','Machines locked out by device fingerprint (stay blocked even if IP changes).')+`<table><thead><tr><th>Device fingerprint</th><th>Fails</th><th>Last IP</th><th>Device summary</th><th>Last Attempt</th><th>Blocked Until</th><th>Action</th></tr></thead><tbody>${rows||'<tr><td colspan="7" style="color:var(--gray-400);text-align:center;">No devices blocked.</td></tr>'}</tbody></table>`;
  }catch(e){ c.innerHTML=`<div class="empty-state">Error: ${esc(String(e))}</div>`; }
}
async function unblockFp(fp,btn){ if(btn){ btn.disabled=true; btn.textContent='…'; }
  try{ await api('/api/system/fp-unblock',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({fp_hash:fp})}); loadSecurityLogs(); }
  catch(e){ appToast('Error: '+e,'err'); if(btn){ btn.disabled=false; btn.textContent='Unblock'; } } }
async function sshAttacker(ip){
  try{ const d=await (await api('/api/system/ssh-attacker?ip='+encodeURIComponent(ip))).json();
    openLineDetail('SSH attacker '+ip,{ip:d.ip,usernames_tried:(d.usernames_tried||[]).map(u=>`${u.username} (${u.attempts})`).join(', ')||'n/a',auth_methods:(d.auth_methods||[]).join(', ')||'n/a',key_fingerprints:(d.key_fingerprints||[]).join('  |  ')||'none',events_by_type:Object.entries(d.events_by_type||{}).map(([k,v])=>`${k}: ${v}`).join(' · ')||'n/a',password_note:d.password_note}); }
  catch(e){ appToast('Error: '+e,'err'); } }
async function sshBlock(ip){
  if(!(await appConfirm(`Block SSH IP ${ip} at the OS firewall (iptables DROP)?`,{title:'Block SSH device',danger:true}))) return;
  try{ const d=await (await api('/api/system/ssh-block',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip})})).json();
    if(d.firewall_enforced) appToast(`Firewall rule added, ${ip} dropped.`,'ok'); else appToast(`Recorded but NOT enforced: ${d.detail||''}`,'err',7000); }
  catch(e){ appToast('Error: '+e,'err'); } }
async function manualBlockIp(){
  const ip=($('block-ip-input').value||'').trim(), hours=$('block-ip-dur').value, note=($('block-ip-note').value||'').trim()||'Manually blocked', msg=$('block-ip-msg');
  if(!ip){ msg.style.color='var(--danger)'; msg.textContent='Enter an IP address.'; return; }
  msg.style.color='var(--gray-600)'; msg.textContent='Blocking…';
  try{ const d=await (await api('/api/system/web-block',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip,hours:parseInt(hours),note})})).json();
    if(d.status==='blocked'){ msg.style.color='var(--success)'; msg.textContent=`${ip} blocked.`; $('block-ip-input').value=''; $('block-ip-note').value=''; setTimeout(()=>loadWebBlocked($('sec-content')),800); }
    else{ msg.style.color='var(--danger)'; msg.textContent=d.error||'Failed.'; } }
  catch(e){ msg.style.color='var(--danger)'; msg.textContent=String(e); } }
async function unblockWebIp(ip,btn){ btn.disabled=true; btn.textContent='…';
  try{ await api('/api/system/web-unblock',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip})}); btn.textContent='Unblocked'; setTimeout(()=>loadWebBlocked($('sec-content')),600); }
  catch{ btn.disabled=false; btn.textContent='Error'; } }

/* ================= TERMINAL (xterm.js PTY, multi-session) ================= */
/* Tabs and view settings are per account. One browser can be logged into
   another panel user, and a tab list is that user's sessions, not the
   browser's. The old global tab key is not migrated: it carries no owner, so
   there is no way to know whose sids it holds. */
const TERM_STORE_PREFIX='management_terminals:';
const TERM_VIEW_PREFIX='management_terminal_view:';
const TERM_VIEW_DEFAULT={zoom:100,width:100,height:100,layout:'single',ratio:'free'};
const termTabs=[]; let activeSid=null, termViewReady=false, termLibLoading=null;
function termUserKey(){ return ((window.MGMT_PERMS||{}).username)||'guest'; }
function termViewKey(){ return TERM_VIEW_PREFIX+termUserKey(); }
function termStoreKey(){ return TERM_STORE_PREFIX+termUserKey(); }
function termViewLoad(){
  let saved=null; try{ saved=JSON.parse(localStorage.getItem(termViewKey())); }catch(e){}
  const v=Object.assign({},TERM_VIEW_DEFAULT,saved||{});
  v.zoom=Math.min(240,Math.max(60,parseInt(v.zoom,10)||100));
  v.width=Math.min(100,Math.max(30,parseInt(v.width,10)||100));
  v.height=Math.min(100,Math.max(30,parseInt(v.height,10)||100));
  v.layout=(v.layout==='horizontal'||v.layout==='vertical')?v.layout:'single';
  v.ratio=['free','16:9','4:3','1:1','21:9','9:16'].indexOf(v.ratio)>=0?v.ratio:'free';
  v.expanded=false;
  return v;
}
const termView=termViewLoad();
function termViewSave(){
  const saved={zoom:termView.zoom,width:termView.width,height:termView.height,layout:termView.layout,ratio:termView.ratio};
  try{ localStorage.setItem(termViewKey(),JSON.stringify(saved)); }catch(e){}
}
function termEnsureCanvas(){
  let canvas=$('term-canvas');
  const stack=$('term-stack');
  if(canvas||!stack||!stack.parentElement) return canvas;
  canvas=document.createElement('div'); canvas.id='term-canvas'; canvas.className='term-canvas';
  stack.parentElement.insertBefore(canvas,stack);
  canvas.appendChild(stack);
  return canvas;
}
let termFitRaf=null;
function termFitSoon(){
  if(termFitRaf) return;
  termFitRaf=requestAnimationFrame(()=>{
    termFitRaf=null;
    termTabs.forEach(tab=>{ if(tab.els&&tab.els.wrap.style.display!=='none') termFit(tab); });
  });
}
function termSyncViewControls(tab){
  if(!tab||!tab.els||!tab.els.wrap) return;
  const wrap=tab.els.wrap;
  const zoom=wrap.querySelector('.t-zoom-label'); if(zoom) zoom.textContent=termView.zoom+'%';
  const width=wrap.querySelector('.t-width'); if(width) width.value=termView.width;
  const height=wrap.querySelector('.t-height'); if(height) height.value=termView.height;
  const wv=wrap.querySelector('.t-width-val'); if(wv) wv.textContent=termView.width+'%';
  const hv=wrap.querySelector('.t-height-val'); if(hv) hv.textContent=termView.height+'%';
  const ratio=wrap.querySelector('.t-ratio'); if(ratio) ratio.value=termView.ratio;
  wrap.querySelectorAll('[data-term-layout]').forEach(b=>{
    const on=b.dataset.termLayout===termView.layout;
    b.classList.toggle('active',on); b.setAttribute('aria-pressed',on?'true':'false');
  });
  const selectMode=wrap.querySelector('.t-select');
  if(selectMode){
    selectMode.classList.toggle('active',!!tab._selectMode);
    selectMode.setAttribute('aria-pressed',tab._selectMode?'true':'false');
  }
  const ex=wrap.querySelector('.t-expand');
  if(ex){
    ex.classList.toggle('active',!!termView.expanded);
    ex.setAttribute('aria-pressed',termView.expanded?'true':'false');
    ex.title=termView.expanded?'Exit expanded view':'Expand terminal in this window';
    const label=ex.querySelector('span'); if(label) label.textContent=termView.expanded?'Collapse':'Expand';
  }
}
function termSyncAllViewControls(){ termTabs.forEach(termSyncViewControls); }
function termApplyView(save,resizing){
  termSyncAllViewControls();
  if(save) termViewSave();
  if(resizing) termFitSoon(); else termRefreshDisplay();
}
function termSetSize(width,height,save,resizing){
  if(termView.expanded) termSetExpanded(false);
  termView.width=Math.min(100,Math.max(30,parseInt(width,10)||100));
  termView.height=Math.min(100,Math.max(30,parseInt(height,10)||100));
  termApplyView(save,resizing);
}
function termIsMobile(){
  return document.body.classList.contains('mgmt-mobile') ||
    !!(window.matchMedia && window.matchMedia('(max-width:720px)').matches);
}
function termDisplayBox(tab){
  const host=tab&&tab.els&&tab.els.host;
  const box=tab&&tab.els&&tab.els.screenBox;
  if(!host||!box) return null;
  if(termIsMobile()) return {width:host.clientWidth, height:host.clientHeight};
  const W=host.clientWidth, H=host.clientHeight;
  if(W<2||H<2) return null;
  let baseW=W, baseH=H;
  if(termView.ratio!=='free'){
    const parts=String(termView.ratio).split(':');
    const rw=parseInt(parts[0],10), rh=parseInt(parts[1],10);
    if(rw&&rh){
      const target=rw/rh;
      if(W/H<=target){ baseW=W; baseH=W/target; }
      else { baseH=H; baseW=H*target; }
    }
  }
  return {width:Math.max(1,baseW*(termView.width/100)),
          height:Math.max(1,baseH*(termView.height/100))};
}
function termApplyDisplayBox(tab){
  if(!tab||!tab.els||!tab.els.screenBox) return;
  const box=tab.els.screenBox;
  if(termIsMobile()){
    /* Touch needs a 1:1 grid. Pixel sizing plus the stretch transform moves
       the glyphs away from the element the finger is on, and the viewport
       stops being scrollable. Let the fit addon own the grid here. */
    box.style.width='100%'; box.style.height='100%';
    box.style.transform='none';
    box._w=box._h=box._sx=box._sy=box._tx=box._ty=null;
    if(tab.term){ tab.term._stretchX=1; tab.term._stretchY=1; }
    return;
  }
  const size=termDisplayBox(tab);
  if(!size) return;
  if(box._w!==size.width||box._h!==size.height){
    box._w=size.width; box._h=size.height;
    box.style.width=size.width+'px';
    box.style.height=size.height+'px';
  }
}
function termFillDisplayBox(tab){
  if(!tab||!tab.term||!tab.els||!tab.els.screenBox) return;
  if(termIsMobile()){
    tab.els.screenBox.style.transform='none';
    tab.term._stretchX=1; tab.term._stretchY=1;
    return;
  }
  const host=tab.els.host, box=tab.els.screenBox, term=tab.term;
  const dims=term._core&&term._core._renderService&&term._core._renderService.dimensions;
  if(!dims) return;
  const screen=term.element&&term.element.querySelector('.xterm-screen');
  const gridW=screen?screen.offsetWidth:term.cols*dims.css.cell.width;
  const gridH=screen?screen.offsetHeight:term.rows*dims.css.cell.height;
  if(gridW<1||gridH<1) return;
  /* Stretch the fitted grid across the whole host, not just the display box.
     Width, height and aspect choose the grid shape (columns and rows); the
     contents then stretch to fill the pane, so there is no black area beside
     or below the terminal. */
  const W=host.clientWidth, H=host.clientHeight;
  if(W<2||H<2) return;
  const offX=screen?screen.offsetLeft:0, offY=screen?screen.offsetTop:0;
  const sx=W/gridW, sy=H/gridH;
  const tx=-offX*sx, ty=-offY*sy;
  if(box._sx!==sx||box._sy!==sy||box._tx!==tx||box._ty!==ty){
    box._sx=sx; box._sy=sy; box._tx=tx; box._ty=ty;
    box.style.transform='translate('+tx+'px, '+ty+'px) scale('+sx+', '+sy+')';
  }
  term._stretchX=sx; term._stretchY=sy;
}
function termRefreshDisplay(){
  termFitSoon();
}
function termSetRatio(ratio){
  if(termView.expanded) termSetExpanded(false);
  termView.ratio=ratio;
  termApplyView(true,false);
}
function termApplyLayout(){
  /* A phone has one usable column. A split saved on a desktop must not shrink
     the shell into two half-width grids when the same account opens on mobile. */
  const layout=termIsMobile()?'single':termView.layout;
  if(layout!=='single'){
    termTabs.forEach(tab=>{ if(!tab.built) termBuildPanel(tab); });
    termTabs.forEach(tab=>{ if(!tab.ws) termEnsureConnected(tab); });
  }
  const stack=$('term-stack');
  if(stack){
    stack.classList.toggle('term-split',layout!=='single');
    stack.classList.toggle('term-split-h',layout==='horizontal');
    stack.classList.toggle('term-split-v',layout==='vertical');
  }
  termTabs.forEach(tab=>{
    if(!tab.els) return;
    tab.els.wrap.style.display=(layout!=='single'||tab.sid===activeSid)?'flex':'none';
  });
  setTimeout(()=>{ termRefreshDisplay(); termTabs.forEach(tab=>{ if(tab.els&&tab.els.wrap.style.display!=='none') termFitWhenReady(tab,40,false); }); },30);
}
function termSetLayout(layout){
  if(termView.expanded) termSetExpanded(false);
  const wasSplit=termView.layout==='horizontal'||termView.layout==='vertical';
  termView.layout=(layout==='horizontal'||layout==='vertical')?layout:'single';
  if(termTabs.length<2){
    /* Side by side shrinks width; stacked shrinks height. */
    if(layout==='horizontal'){ termView.width=72; termView.height=100; termView.ratio='free'; }
    else if(layout==='vertical'){ termView.width=100; termView.height=72; termView.ratio='free'; }
    else if(wasSplit){ termView.width=100; termView.height=100; termView.ratio='free'; }
  }
  termViewSave(); termApplyView(false,false); termApplyLayout(); termSyncAllViewControls();
}
function termResetView(){
  if(termView.expanded) termSetExpanded(false);
  termView.width=100; termView.height=100; termView.ratio='free'; termView.layout='single';
  termViewSave(); termApplyView(false,false); termApplyLayout(); termSyncAllViewControls();
}
function termApplyZoom(next,save){
  termView.zoom=Math.min(240,Math.max(60,Math.round(next/10)*10));
  const size=Math.max(8,Math.round(13*(termView.zoom/100)));
  termTabs.forEach(tab=>{
    if(!tab.term) return;
    try{ tab.term.options.fontSize=size; }catch(e){ if(tab.term.setOption) tab.term.setOption('fontSize',size); }
  });
  termSyncAllViewControls();
  if(save) termViewSave();
  setTimeout(()=>termTabs.forEach(tab=>{ if(tab.els&&tab.els.wrap.style.display!=='none') termFitWhenReady(tab,40,false); }),30);
}
function termSetExpanded(on){
  termView.expanded=!!on;
  document.body.classList.toggle('term-expanded',termView.expanded);
  _hideTermCopyBtn();
  if(termView.expanded){
    termTabs.forEach(tab=>{
      if(!tab.els) return;
      const panel=tab.els.wrap.querySelector('.term-view-panel'); if(panel) panel.hidden=true;
      const btn=tab.els.wrap.querySelector('.t-view'); if(btn){ btn.classList.remove('active'); btn.setAttribute('aria-expanded','false'); }
    });
  }
  termSyncAllViewControls();
  setTimeout(()=>{ termRefreshDisplay(); termTabs.forEach(tab=>{ if(tab.els&&tab.els.wrap.style.display!=='none') termFitWhenReady(tab,40,false); }); },80);
}
function termToggleExpand(){ termSetExpanded(!termView.expanded); }
/* While select mode is on, force the app's mouse protocol to NONE. The guard
   keeps the forced NONE from being remembered as the app's own request. */
function termForceSelectNone(tab,core){
  if(!core||core.activeProtocol==='NONE') return;
  tab._forcingNone=true;
  try{ core.activeProtocol='NONE'; }catch(e){} finally{ tab._forcingNone=false; }
}
function termWatchMouseProtocol(tab,core){
  if(!core||typeof core.onProtocolChange!=='function'||tab._mouseSub) return;
  /* Apps like pi and opencode re-send the mouse-enable sequence while they
     draw. Remembering their latest request and forcing NONE back keeps the
     screen selectable instead of silently switching to app mouse reporting
     under a button that still says Select. */
  tab._mouseSub=core.onProtocolChange(()=>{
    if(!tab._selectMode||tab._forcingNone) return;
    tab._appMouseProtocol=core.activeProtocol||'NONE';
    termForceSelectNone(tab,core);
  });
}
function termToggleSelectMode(tab){
  const term=tab&&tab.term;
  const core=term&&term._core&&term._core.coreMouseService;
  if(!core) return;
  if(!tab._selectMode){
    tab._appMouseProtocol=core.activeProtocol||'NONE';
    tab._selectMode=true;
    termForceSelectNone(tab,core);
    appToast('Mouse selection on. Drag over text to select it. Click Select again to restore app mouse control.','info',4600);
  }else{
    tab._selectMode=false;
    const restore=tab._appMouseProtocol||'NONE';
    tab._appMouseProtocol=null;
    if(core.activeProtocol!==restore){
      tab._forcingNone=true;
      try{ core.activeProtocol=restore; }catch(e){} finally{ tab._forcingNone=false; }
    }
  }
  termSyncViewControls(tab);
  try{ term.focus(); }catch(e){}
}
function termBeginResize(ev){
  if(ev.button!==0) return;
  const canvas=$('term-canvas'), stack=$('term-stack'); if(!canvas||!stack) return;
  ev.preventDefault();
  const rect=canvas.getBoundingClientRect();
  const start={x:ev.clientX,y:ev.clientY,w:stack.offsetWidth,h:stack.offsetHeight};
  const move=(e)=>{
    const w=Math.min(rect.width,Math.max(1,start.w+(e.clientX-start.x)));
    const h=Math.min(rect.height,Math.max(1,start.h+(e.clientY-start.y)));
    termView.width=Math.min(100,Math.max(30,Math.round(w/rect.width*100)));
    termView.height=Math.min(100,Math.max(30,Math.round(h/rect.height*100)));
    termView.ratio='free';
    termApplyView(false,true);
  };
  const up=()=>{
    window.removeEventListener('pointermove',move);
    window.removeEventListener('pointerup',up);
    window.removeEventListener('pointercancel',up);
    termApplyView(true,false);
  };
  window.addEventListener('pointermove',move);
  window.addEventListener('pointerup',up);
  window.addEventListener('pointercancel',up);
}
function termInitGrip(){
  termEnsureCanvas();
  const stack=$('term-stack'); if(!stack) return;
  let grip=$('term-grip');
  if(!grip){
    grip=document.createElement('button'); grip.id='term-grip'; grip.className='term-grip'; grip.type='button';
    grip.title='Drag to resize the terminal'; grip.setAttribute('aria-label','Drag to resize the terminal');
    stack.appendChild(grip);
  }
  if(grip.dataset.bound) return;
  grip.dataset.bound='1';
  grip.addEventListener('pointerdown',termBeginResize);
  grip.addEventListener('dblclick',termResetView);
}
function loadScript(src){ return new Promise((res,rej)=>{ const el=document.createElement('script'); el.src=src; el.onload=res; el.onerror=()=>rej(new Error('load '+src)); document.head.appendChild(el); }); }
function ensureTermLib(){
  if(window.Terminal&&window.FitAddon) return Promise.resolve();
  if(termLibLoading) return termLibLoading;
  if(!$('xterm-css')){ const link=document.createElement('link'); link.id='xterm-css'; link.rel='stylesheet'; link.href=BASE+'/static/xterm.css'; document.head.appendChild(link); }
  termLibLoading=loadScript(BASE+'/static/xterm.js').then(()=>loadScript(BASE+'/static/addon-fit.js'));
  return termLibLoading;
}
function genSid(){ const a=new Uint8Array(8); (window.crypto||window.msCrypto).getRandomValues(a); return Array.from(a,b=>b.toString(16).padStart(2,'0')).join(''); }
function termGetTab(sid){ return termTabs.find(t=>t.sid===sid)||null; }
function termStoreSave(){ try{ localStorage.setItem(termStoreKey(),JSON.stringify(termTabs.filter(t=>!t.server).map(t=>({sid:t.sid,name:t.name,persist:t.persist})))); }catch(e){} }
function termStoreLoad(){ try{ return JSON.parse(localStorage.getItem(termStoreKey()))||[]; }catch(e){ return []; } }
function termMakeTab(sid,name,persist){ return {sid,name:name||('Terminal '+(termTabs.length+1)),persist:!!persist,term:null,fit:null,ws:null,els:null,built:false}; }
let termInitPromise=null;
function initTerminal(){
  if(termViewReady){ termFitActive(); return Promise.resolve(); }
  if(termInitPromise) return termInitPromise;
  termInitPromise=termInitNow().finally(()=>{ termInitPromise=null; });
  return termInitPromise;
}
async function termInitNow(){
  try{ await ensureTermLib(); }catch(e){ appToast('Terminal library failed to load','err'); return; }
  let live=[]; try{ const r=await api('/api/system/terminals'); if(r&&r.ok) live=(await r.json()).sessions||[]; }catch(e){}
  const liveById={}; live.forEach(s=>liveById[s.id]=s);
  const seen={};
  termStoreLoad().forEach(s=>{ if(seen[s.sid]) return; if(s.persist||liveById[s.sid]){ seen[s.sid]=true; termTabs.push(termMakeTab(s.sid,s.name,s.persist||(liveById[s.sid]&&liveById[s.sid].persist))); } });
  live.forEach(s=>{ if(seen[s.id]) return; seen[s.id]=true; termTabs.push(termMakeTab(s.id,null,s.persist)); });
  if(!termTabs.length) termTabs.push(termMakeTab(genSid(),null,false));
  termInitGrip();
  termViewReady=true; termApplyView(false,false); termRenderTabs(); termStoreSave(); termActivate(termTabs[0].sid);
}
function termRenderTabs(){
  const bar=$('term-tabs'); if(!bar) return; const addBtn=$('term-add');
  bar.querySelectorAll('.term-tab').forEach(el=>el.remove());
  termTabs.forEach(tab=>{
    const chip=document.createElement('div'); chip.className='term-tab'+(tab.sid===activeSid?' active':''); chip.dataset.sid=tab.sid;
    const dot=document.createElement('span'); dot.className='tt-dot'+(tab.persist?' on':''); dot.title=tab.persist?'Stay on':'Stay off';
    const nm=document.createElement('span'); nm.className='tt-name'; nm.textContent=tab.name;
    const x=document.createElement('button'); x.className='tt-x'; x.textContent='×'; x.onclick=(e)=>{ e.stopPropagation(); termCloseTab(tab.sid); };
    if(!tab.server) chip.appendChild(dot); chip.appendChild(nm); chip.appendChild(x); chip.onclick=()=>termActivate(tab.sid); bar.insertBefore(chip,addBtn);
  });
}
function termAddTab(){ const tab=termMakeTab(genSid(),null,false); termTabs.push(tab); termRenderTabs(); termStoreSave(); termActivate(tab.sid); }
function termCloseTab(sid){
  const idx=termTabs.findIndex(t=>t.sid===sid); if(idx<0) return; const tab=termTabs[idx];
  if(tab.ws){
    const ws=tab.ws;
    if(ws.readyState===WebSocket.OPEN) termKillSocket(ws);
    else if(ws.readyState===WebSocket.CONNECTING){
      /* The server may still be spawning a shell this browser has not
         attached to yet. Closing the handshake cancels it and can leave a
         Stay-on shell behind with no tab that knows its sid, so keep only
         onopen and kill the shell as soon as the socket is up. This also
         covers a socket that opens after the tab was removed. */
      tab._pendingClose=true;
      ws.onmessage=null; ws.onclose=null; ws.onerror=null;
      ws.onopen=()=>{
        if(!tab._pendingClose) return;
        tab._pendingClose=false;
        termKillSocket(ws);
      };
    }else termCloseSocket(ws);
    tab.ws=null;
  }
  termDropRetiring(tab);
  if(tab._mouseSub){ try{ tab._mouseSub.dispose(); }catch(e){} tab._mouseSub=null; }
  if(tab._ro){ try{ tab._ro.disconnect(); }catch(e){} tab._ro=null; }
  if(tab.term){ try{ tab.term.dispose(); }catch(e){} }
  if(tab.els&&tab.els.wrap){
    if(termFsElement()===tab.els.wrap){
      const exit=document.exitFullscreen||document.webkitExitFullscreen;
      if(exit){ try{ const p=exit.call(document); if(p&&p.catch) p.catch(()=>{}); }catch(e){} }
    }
    if(tab.els.wrap.classList.contains('term-fs')){
      tab.els.wrap.classList.remove('term-fs');
      document.body.classList.remove('term-fs-open');
    }
    tab.els.wrap.remove();
  }
  termTabs.splice(idx,1);
  if(!termTabs.length){ const t=termMakeTab(genSid(),null,false); termTabs.push(t); termRenderTabs(); termStoreSave(); termActivate(t.sid); return; }
  termRenderTabs(); termStoreSave();
  if(activeSid===sid) termActivate(termTabs[Math.max(0,idx-1)].sid);
  else termApplyLayout();
}
function termActivate(sid){
  activeSid=sid; const tab=termGetTab(sid); if(!tab) return;
  if(!tab.built) termBuildPanel(tab);
  termApplyLayout();
  termRenderTabs(); termSyncViewControls(tab); termFitWhenReady(tab);
  termEnsureConnected(tab);
}
function termScaledPoint(svc,event,element,sx,sy){
  const rect=element.getBoundingClientRect();
  const style=window.getComputedStyle(element);
  const padLeft=parseInt(style.getPropertyValue('padding-left'))||0;
  const padTop=parseInt(style.getPropertyValue('padding-top'))||0;
  return [(event.clientX-rect.left)/sx-padLeft,(event.clientY-rect.top)/sy-padTop];
}
function termScaledCoords(svc,event,element,cols,rows,isMouseReport,sx,sy){
  if(!svc._charSizeService.hasValidSize) return;
  const point=termScaledPoint(svc,event,element,sx,sy);
  const cell=svc._renderService.dimensions.css.cell;
  let col=Math.ceil((point[0]+(isMouseReport?cell.width/2:0))/cell.width);
  let row=Math.ceil(point[1]/cell.height);
  col=Math.min(Math.max(col,1),cols+(isMouseReport?1:0));
  row=Math.min(Math.max(row,1),rows);
  return [col,row];
}
function termScaledReport(svc,event,element,sx,sy){
  if(!svc._charSizeService.hasValidSize) return;
  const point=termScaledPoint(svc,event,element,sx,sy);
  const dim=svc._renderService.dimensions.css;
  const x=Math.min(Math.max(point[0],0),dim.canvas.width-1);
  const y=Math.min(Math.max(point[1],0),dim.canvas.height-1);
  return {col:Math.floor(x/dim.cell.width),row:Math.floor(y/dim.cell.height),x:Math.floor(x),y:Math.floor(y)};
}
function termPatchMouseMapping(term){
  const svc=term&&term._core&&term._core._mouseService;
  if(!svc||svc._argusScaled) return;
  svc._argusScaled=true;
  const originalCoords=svc.getCoords.bind(svc);
  const originalReport=svc.getMouseReportCoords.bind(svc);
  svc.getCoords=function(event,element,cols,rows,isMouseReport){
    const sx=term._stretchX||1, sy=term._stretchY||1;
    if(sx===1&&sy===1) return originalCoords(event,element,cols,rows,isMouseReport);
    return termScaledCoords(svc,event,element,cols,rows,isMouseReport,sx,sy);
  };
  svc.getMouseReportCoords=function(event,element){
    const sx=term._stretchX||1, sy=term._stretchY||1;
    if(sx===1&&sy===1) return originalReport(event,element);
    return termScaledReport(svc,event,element,sx,sy);
  };
}
function termFit(tab){ if(!tab||!tab.term||!tab.fit||!tab.els) return false; const host=tab.els.host;
  if(!host||host.clientWidth<2||host.clientHeight<2) return false;
  /* While the soft keyboard overlays the page the layout must not be refit:
     fewer rows would cram the screen and jump the cursor. The host is shifted
     up instead, and the next fit happens when the keyboard closes. */
  if(termIsMobile()&&document.body.classList.contains('term-kb-open')) return true;
  termApplyDisplayBox(tab);
  try{ tab.fit.fit(); }catch(e){}
  termFillDisplayBox(tab);
  return true; }
function termFitWhenReady(tab,tries,focus){ tries=(tries==null)?40:tries; if(termFit(tab)){ if(focus!==false){ try{ tab.term.focus(); }catch(e){} } return; } if(tries<=0) return; requestAnimationFrame(()=>termFitWhenReady(tab,tries-1,focus)); }
function termFitActive(){ termFitWhenReady(termGetTab(activeSid)); }
function termSetStatus(tab,text,cls){ if(tab&&tab.els){ tab.els.status.textContent=text; tab.els.status.className='term-status'+(cls?' '+cls:''); } }
/* Fullscreen works both ways: the Browser Fullscreen API where it exists, and
   a fixed-position fallback where it is refused (some embedded webviews). The
   fallback keeps Escape working too, since the browser has nothing to exit. */
function termFsElement(){ return document.fullscreenElement||document.webkitFullscreenElement||null; }
function termFullscreenActive(tab){
  const wrap=tab&&tab.els&&tab.els.wrap;
  return !!wrap&&(termFsElement()===wrap||wrap.classList.contains('term-fs'));
}
function termSyncFullscreenButton(tab){
  if(!tab||!tab.els||!tab.els.wrap) return;
  const btn=tab.els.wrap.querySelector('.t-full'); if(!btn) return;
  const on=termFullscreenActive(tab);
  const label=btn.querySelector('span'); if(label) label.textContent=on?'Exit fullscreen':'Fullscreen';
  btn.title=on?'Exit fullscreen':'Fullscreen terminal';
  btn.setAttribute('aria-pressed',on?'true':'false');
}
function termFallbackFullscreen(tab,on){
  const wrap=tab&&tab.els&&tab.els.wrap; if(!wrap) return;
  _hideTermCopyBtn();
  if(on){
    /* Only the pane that asked is fullscreen: a second fixed pane would sit on
       top of it and hold the scroll lock after the first one exits. */
    termTabs.forEach(t=>{
      if(t!==tab&&t.els&&t.els.wrap.classList.contains('term-fs')){
        t.els.wrap.classList.remove('term-fs');
        termSyncFullscreenButton(t);
      }
    });
  }
  wrap.classList.toggle('term-fs',!!on);
  document.body.classList.toggle('term-fs-open',!!on);
  termSyncFullscreenButton(tab);
  setTimeout(termFitActive,60);
}
function termToggleFullscreen(tab){
  const wrap=tab&&tab.els&&tab.els.wrap; if(!wrap) return;
  if(termFsElement()===wrap){
    const exit=document.exitFullscreen||document.webkitExitFullscreen;
    if(exit){ try{ const p=exit.call(document); if(p&&p.catch) p.catch(()=>{}); }catch(e){} }
    return;
  }
  if(wrap.classList.contains('term-fs')){ termFallbackFullscreen(tab,false); return; }
  const req=wrap.requestFullscreen||wrap.webkitRequestFullscreen;
  if(!req){ termFallbackFullscreen(tab,true); return; }
  try{
    const p=req.call(wrap);
    if(p&&p.catch) p.catch(()=>termFallbackFullscreen(tab,true));
  }catch(e){ termFallbackFullscreen(tab,true); }
}
function termSyncAllFullscreenButtons(){
  _hideTermCopyBtn();
  const fs=termFsElement();
  let fallback=false;
  termTabs.forEach(tab=>{
    const wrap=tab.els&&tab.els.wrap; if(!wrap) return;
    /* A native fullscreen pane replaces the fallback one, so drop the class
       from the others instead of leaving them fixed (and scroll-locked). */
    if(fs&&wrap!==fs&&wrap.classList.contains('term-fs')) wrap.classList.remove('term-fs');
    if(wrap.classList.contains('term-fs')) fallback=true;
    termSyncFullscreenButton(tab);
  });
  document.body.classList.toggle('term-fs-open',fallback);
  setTimeout(()=>{ const tab=fs?termTabs.find(t=>t.els&&t.els.wrap===fs):null;
    if(tab) termFitWhenReady(tab,40,false); else termFitActive(); },60);
}
document.addEventListener('fullscreenchange',termSyncAllFullscreenButtons);
document.addEventListener('webkitfullscreenchange',termSyncAllFullscreenButtons);
document.addEventListener('keydown',(e)=>{
  if(e.key!=='Escape') return;
  let changed=false;
  termTabs.forEach(tab=>{
    if(tab.els&&tab.els.wrap.classList.contains('term-fs')){
      tab.els.wrap.classList.remove('term-fs');
      termSyncFullscreenButton(tab);
      changed=true;
    }
  });
  if(changed){ document.body.classList.remove('term-fs-open'); setTimeout(termFitActive,60); return; }
  if(termView.expanded) termSetExpanded(false);
});
/* ---- Touch key bar ----
   A phone keyboard has no Esc, Tab or arrows, so every pane carries its own
   row of keys. The bytes are the ones xterm emits, sent through termSendData
   so Ctrl and Alt act as sticky modifiers for the next character. */
const TERM_MOBILE_KEYS={esc:'\x1b',tab:'\t',left:'\x1b[D',down:'\x1b[B',up:'\x1b[A',right:'\x1b[C',home:'\x1b[H',end:'\x1b[F',pgup:'\x1b[5~',pgdn:'\x1b[6~'};
function termSyncMobileMods(tab){
  if(!tab||!tab.els||!tab.els.wrap) return;
  const ctrl=tab.els.wrap.querySelector('[data-tkey="ctrl"]');
  const alt=tab.els.wrap.querySelector('[data-tkey="alt"]');
  if(ctrl){ ctrl.classList.toggle('active',!!tab._ctrl); ctrl.setAttribute('aria-pressed',tab._ctrl?'true':'false'); }
  if(alt){ alt.classList.toggle('active',!!tab._alt); alt.setAttribute('aria-pressed',tab._alt?'true':'false'); }
}
function termSendData(tab,data){
  if(!data) return;
  let out=data;
  /* The modifiers apply to the next single character only. Escape sequences
     (arrows, Home, End, page keys) and a paste are already complete input, so
     they pass through untouched. */
  if(tab&&data.length===1){
    if(tab._ctrl&&/[a-z]/i.test(data)){
      out=String.fromCharCode(data.toUpperCase().charCodeAt(0)-64);
      tab._ctrl=false;
      termSyncMobileMods(tab);
    } else if(tab._alt){
      out='\x1b'+data;
      tab._alt=false;
      termSyncMobileMods(tab);
    }
  }
  if(tab&&tab.ws&&tab.ws.readyState===WebSocket.OPEN) tab.ws.send(new TextEncoder().encode(out));
}
function termPasteText(tab){
  const term=tab&&tab.term;
  if(!navigator.clipboard||!navigator.clipboard.readText){ appToast('Paste is not available in this browser','err'); return; }
  navigator.clipboard.readText().then(text=>{
    if(!text) return;
    if(term&&term.paste) term.paste(text); else termSendData(tab,text);
    if(term) try{ term.focus(); }catch(e){}
  },()=>appToast('Could not read the clipboard','err'));
}
function termMobileKey(tab,key){
  if(!tab) return;
  if(key==='ctrl'){
    tab._ctrl=!tab._ctrl; termSyncMobileMods(tab);
    if(tab.term) try{ tab.term.focus(); }catch(e){}
    return;
  }
  if(key==='alt'){
    tab._alt=!tab._alt; termSyncMobileMods(tab);
    if(tab.term) try{ tab.term.focus(); }catch(e){}
    return;
  }
  if(key==='copy'){ termCopySelection(tab); return; }
  if(key==='paste'){ termPasteText(tab); return; }
  const seq=TERM_MOBILE_KEYS[key];
  if(!seq) return;
  termSendData(tab,seq);
  if(tab.term) try{ tab.term.focus(); }catch(e){}
}
function termBuildPanel(tab){
  const stack=$('term-stack'); const wrap=document.createElement('div'); wrap.className='term-wrap'+(tab.server?' term-remote':''); wrap.dataset.sid=tab.sid; wrap.style.display='none';
  const canPaste=!!(navigator.clipboard&&navigator.clipboard.readText);
  const perms=window.MGMT_PERMS||{}; const termTitle=tab.server?'Linked server: '+tab.name:(perms.terminal==='limited'?'Restricted terminal: your own system account':'Root terminal: live interactive shell');
  wrap.innerHTML='<div class="term-bar">'+
    '<button class="term-menu-btn" type="button" aria-label="Terminal menu" aria-expanded="false" title="Terminal menu"><svg class="ic" aria-hidden="true"><use href="#ic-menu"/></svg></button>'+
    '<div class="term-menu">'+
    '<div class="term-tools">'+
      '<button class="term-tool t-zoom-out" type="button" title="Zoom out terminal" aria-label="Zoom out terminal">−</button>'+
      '<button class="term-tool t-zoom-label" type="button" title="Reset terminal zoom">100%</button>'+
      '<button class="term-tool t-zoom-in" type="button" title="Zoom in terminal" aria-label="Zoom in terminal">+</button>'+
      '<button class="term-tool t-expand" type="button" aria-pressed="false" title="Expand terminal in this window"><svg class="ic"><use href="#ic-maximize-2"/></svg><span>Expand</span></button>'+
      '<button class="term-tool t-view" type="button" title="Terminal size and layout" aria-expanded="false"><svg class="ic"><use href="#ic-sliders-horizontal"/></svg><span>Display</span></button>'+
      '<button class="term-tool t-select" type="button" aria-pressed="false" title="Select text with the mouse instead of sending mouse events to apps like PI or opencode"><svg class="ic"><use href="#ic-square"/></svg><span>Select</span></button>'+
    '</div>'+
    (tab.server?'':'<label class="term-stay" title="Keep this session running even after you close the site"><input type="checkbox"'+(tab.persist?' checked':'')+'><span>Stay on</span></label>')+
    '<button class="term-clear t-copy" type="button" title="Copy the selected terminal text"><svg class="ic"><use href="#ic-copy"/></svg><span>Copy</span></button>'+
    '<button class="term-clear t-clear">Clear</button><button class="term-clear t-recon">Reconnect</button>'+
    '<button class="term-clear t-full" type="button" aria-pressed="false" title="Fullscreen terminal"><svg class="ic"><use href="#ic-maximize-2"/></svg><span>Fullscreen</span></button>'+
    '<button class="term-clear term-close t-close">Close</button>'+
    '</div>'+
    '<span class="term-title">'+esc(termTitle)+'</span><span class="term-status">connecting…</span>'+
    '</div>'+
    '<div class="term-view-panel" hidden>'+
      '<label class="tvp-field">Width <input class="t-width" type="range" min="30" max="100" step="1"><span class="tvp-val t-width-val"></span></label>'+
      '<label class="tvp-field">Height <input class="t-height" type="range" min="30" max="100" step="1"><span class="tvp-val t-height-val"></span></label>'+
      '<label class="tvp-field">Aspect <select class="t-ratio"><option value="free">Free</option><option value="16:9">16:9</option><option value="4:3">4:3</option><option value="1:1">1:1</option><option value="21:9">21:9</option><option value="9:16">9:16</option></select></label>'+
      '<div class="tvp-field">Layout <span class="tvp-modes">'+
        '<button class="tvp-mode" type="button" data-term-layout="single" title="Show only the active terminal">Single</button>'+
        '<button class="tvp-mode" type="button" data-term-layout="horizontal" title="Show all terminals side by side">Horizontal</button>'+
        '<button class="tvp-mode" type="button" data-term-layout="vertical" title="Show all terminals stacked">Vertical</button>'+
      '</span></div>'+
      '<button class="term-tool t-view-reset" type="button" title="Reset terminal size and layout">Reset</button>'+
      '<button class="term-tool t-view-close" type="button" title="Close display settings" aria-label="Close display settings">×</button>'+
    '</div>'+
    '<div class="term-keys" role="toolbar" aria-label="Terminal keys">'+
      '<button class="tkey" type="button" data-tkey="esc">Esc</button>'+
      '<button class="tkey" type="button" data-tkey="tab">Tab</button>'+
      '<button class="tkey tkey-mod" type="button" data-tkey="ctrl" aria-pressed="false" title="Control modifier for the next key">Ctrl</button>'+
      '<button class="tkey tkey-mod" type="button" data-tkey="alt" aria-pressed="false" title="Alt modifier for the next key">Alt</button>'+
      '<button class="tkey tkey-arrow" type="button" data-tkey="left" aria-label="Left arrow">Left</button>'+
      '<button class="tkey tkey-arrow" type="button" data-tkey="down" aria-label="Down arrow">Down</button>'+
      '<button class="tkey tkey-arrow" type="button" data-tkey="up" aria-label="Up arrow">Up</button>'+
      '<button class="tkey tkey-arrow" type="button" data-tkey="right" aria-label="Right arrow">Right</button>'+
      '<button class="tkey" type="button" data-tkey="home">Home</button>'+
      '<button class="tkey" type="button" data-tkey="end">End</button>'+
      '<button class="tkey" type="button" data-tkey="pgup">PgUp</button>'+
      '<button class="tkey" type="button" data-tkey="pgdn">PgDn</button>'+
      '<span class="tkey-sep" aria-hidden="true"></span>'+
      '<button class="tkey" type="button" data-tkey="copy">Copy</button>'+
      '<button class="tkey" type="button" data-tkey="paste"'+(canPaste?'':' hidden')+'>Paste</button>'+
    '</div>'+
    '<div class="term-host"></div>';
  stack.appendChild(wrap);
  const host=wrap.querySelector('.term-host'), status=wrap.querySelector('.term-status'), stay=wrap.querySelector('.term-stay input');
  const screenBox=document.createElement('div'); screenBox.className='term-screen-box'; host.appendChild(screenBox);
  tab.els={wrap,host,status,stay,screenBox};
  termApplyDisplayBox(tab);
  if(stay) stay.addEventListener('change',()=>{
    tab.persist=stay.checked;
    if(tab.ws&&tab.ws.readyState===WebSocket.OPEN){
      try{ tab.ws.send(JSON.stringify({persist:tab.persist})); }catch(e){}
      tab._persistDirty=false;
    }else tab._persistDirty=true;  /* sent from onopen, once the socket is up */
    termStoreSave(); termRenderTabs();
  });
  wrap.querySelector('.t-copy').onclick=()=>termCopySelection(tab);
  wrap.querySelector('.t-clear').onclick=()=>{ if(tab.term){ tab.term.clear(); tab.term.focus(); } };
  wrap.querySelector('.t-recon').onclick=()=>termTabReconnect(tab);
  wrap.querySelector('.t-full').onclick=()=>termToggleFullscreen(tab);
  wrap.querySelector('.t-close').onclick=()=>termCloseTab(tab.sid);
  const viewPanel=wrap.querySelector('.term-view-panel'), viewBtn=wrap.querySelector('.t-view');
  const menuBtn=wrap.querySelector('.term-menu-btn'), termMenu=wrap.querySelector('.term-menu');
  if(menuBtn&&termMenu){
    menuBtn.onclick=(e)=>{
      e.preventDefault(); e.stopPropagation();
      const open=termMenu.classList.toggle('open');
      menuBtn.setAttribute('aria-expanded',open?'true':'false');
    };
    termMenu.addEventListener('click',(e)=>{
      if(!e.target.closest('button')) return;
      termMenu.classList.remove('open');
      menuBtn.setAttribute('aria-expanded','false');
    });
  }
  const setViewPanel=(open)=>{ viewPanel.hidden=!open; viewBtn.classList.toggle('active',!!open); viewBtn.setAttribute('aria-expanded',open?'true':'false'); setTimeout(termRefreshDisplay,0); };
  viewBtn.onclick=()=>{
    if(termView.expanded) termSetExpanded(false);
    setViewPanel(viewPanel.hidden);
  };
  wrap.querySelector('.t-view-close').onclick=()=>setViewPanel(false);
  wrap.querySelector('.t-zoom-out').onclick=()=>termApplyZoom(termView.zoom-10,true);
  wrap.querySelector('.t-zoom-label').onclick=()=>termApplyZoom(100,true);
  wrap.querySelector('.t-zoom-in').onclick=()=>termApplyZoom(termView.zoom+10,true);
  wrap.querySelector('.t-expand').onclick=()=>termToggleExpand();
  wrap.querySelector('.t-select').onclick=()=>termToggleSelectMode(tab);
  const widthRange=wrap.querySelector('.t-width'), heightRange=wrap.querySelector('.t-height');
  widthRange.oninput=()=>termSetSize(widthRange.value,heightRange.value,false,true);
  heightRange.oninput=()=>termSetSize(widthRange.value,heightRange.value,false,true);
  widthRange.onchange=()=>termSetSize(widthRange.value,heightRange.value,true,false);
  heightRange.onchange=()=>termSetSize(widthRange.value,heightRange.value,true,false);
  wrap.querySelector('.t-ratio').onchange=(e)=>termSetRatio(e.target.value);
  wrap.querySelectorAll('[data-term-layout]').forEach(b=>{ b.onclick=()=>termSetLayout(b.dataset.termLayout); });
  wrap.querySelector('.t-view-reset').onclick=()=>termResetView();
  const keyBar=wrap.querySelector('.term-keys');
  if(keyBar){
    /* One delegated listener for the whole bar. data-tkey is the only thing
       in the markup, so no escape sequence ever sits in an attribute. */
    keyBar.addEventListener('click',(e)=>{
      const btn=e.target&&e.target.closest?e.target.closest('[data-tkey]'):null;
      if(!btn||!keyBar.contains(btn)) return;
      e.preventDefault();
      termMobileKey(tab,btn.dataset.tkey);
    });
    const pasteBtn=keyBar.querySelector('[data-tkey="paste"]');
    if(pasteBtn&&!canPaste) pasteBtn.hidden=true;
  }
  termSyncViewControls(tab);
  const isDark=document.documentElement.getAttribute('data-theme')==='dark';
  const termFont=Math.max(8,Math.round(13*(termView.zoom/100)));
  const term=new window.Terminal({cursorBlink:true,fontFamily:'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',fontSize:termFont,scrollback:5000,
    theme:isDark?{background:'#000000',foreground:'#e0e0e0',cursor:'#7ee787'}:{background:'#0c0c0c',foreground:'#e0e0e0',cursor:'#7ee787'}});
  const fit=new window.FitAddon.FitAddon(); term.loadAddon(fit); term.open(screenBox);
  termPatchMouseMapping(term);
  termWatchMouseProtocol(tab,term._core&&term._core.coreMouseService);
  term.onData(d=>termSendData(tab,d));
  /* On a phone the xterm textarea can be focused by its own tap handling, but
     some webviews swallow the touch first, so focusing the terminal here is
     what actually opens the soft keyboard. */
  host.addEventListener('click',()=>{ if(tab.term) try{ tab.term.focus(); }catch(e){} });
  term.onResize(({rows,cols})=>{ if(tab._suppressResize) return; if(tab.ws&&tab.ws.readyState===WebSocket.OPEN) tab.ws.send(JSON.stringify({resize:[rows,cols]})); });
  term.onSelectionChange(()=>{
    const selected=term.hasSelection()?term.getSelection():'';
    if(selected) term._lastSelection=selected;
    if(!selected){ _hideTermCopyBtn(); term._lastCopiedText=''; }
  });
  host.addEventListener('keyup',(e)=>{ if(term.hasSelection()&&(e.shiftKey||e.key==='Shift'||e.ctrlKey||e.metaKey)) _copyTermSelection(term); });
  if(term.attachCustomKeyEventHandler){
    term.attachCustomKeyEventHandler((ev)=>{
      const key=(ev.key||'').toLowerCase();
      if(ev.type==='keydown'&&key==='c'&&(ev.ctrlKey||ev.metaKey)&&term.hasSelection()){ _copyTermSelection(term); return false; }
      return true;
    });
  }
  tab.term=term; tab.fit=fit; tab.built=true;
  termApplyDisplayBox(tab);
  if(window.ResizeObserver){
    tab._ro=new ResizeObserver(()=>{ termFit(tab); });
    tab._ro.observe(host); tab._ro.observe(wrap);
  }
}
function termDetachSocket(ws){
  if(!ws) return;
  ws.onopen=null; ws.onmessage=null; ws.onclose=null; ws.onerror=null;
}
function termCloseSocket(ws){
  if(!ws) return;
  termDetachSocket(ws);
  try{ ws.close(); }catch(e){}
}
/* Ask the server to end this tab's shell before dropping the socket. */
function termKillSocket(ws){
  if(!ws) return;
  try{ if(ws.readyState===WebSocket.OPEN) ws.send(JSON.stringify({kill:true})); }catch(e){}
  termCloseSocket(ws);
}
/* The old socket of a manual Reconnect is closed once the replacement is up. */
function termDropRetiring(tab){
  const old=tab&&tab._retiring; if(!old) return;
  tab._retiring=null;
  termCloseSocket(old);
}
/* Auto-reconnect: the server replays its scrollback, so reset once first or
   switching away and back would append the same output to the old screen. */
function termEnsureConnected(tab){
  if(!tab||tab.ws) return;
  if(tab._needsReset){
    tab._needsReset=false;
    if(tab.term) try{ tab.term.reset(); }catch(e){}
  }
  termTabConnect(tab);
}
function termTabConnect(tab){
  if(tab.ws&&(tab.ws.readyState===WebSocket.OPEN||tab.ws.readyState===WebSocket.CONNECTING)) return;
  termSetStatus(tab,'connecting…');
  const proto=location.protocol==='https:'?'wss':'ws'; const rows=tab.term?tab.term.rows:24, cols=tab.term?tab.term.cols:80;
  const qs='?sid='+encodeURIComponent(tab.sid)+'&persist='+(tab.persist?'1':'0')+'&rows='+rows+'&cols='+cols;
  const path=tab.server
    ? '/ws/merge-terminal?server='+encodeURIComponent(tab.server)+'&'+qs.slice(1)
    : '/ws/terminal'+qs;
  const ws=new WebSocket(proto+'://'+location.host+BASE+path); ws.binaryType='arraybuffer'; tab.ws=ws;
  /* Every handler checks that it still owns the tab: a socket replaced by a
     Reconnect or a Close must never write, refit, or mark the tab connected. */
  ws.onopen=()=>{ if(tab.ws!==ws) return;
    if(tab._pendingClose){
      tab._pendingClose=false; termKillSocket(ws); return;
    }
    termSetStatus(tab,'connected','ok');
    /* The fit below can fire onResize, and a second view must not resize a
       shell another view is using. Suppress those, and send the explicit
       onopen size tagged initial so the server can ignore it when shared. */
    tab._suppressResize=true;
    try{ termFit(tab); } finally{ tab._suppressResize=false; }
    /* A manual Reconnect can be followed by typing straight away, so put the
       cursor back only when that replacement socket is really open. Auto and
       background reconnects never set the flag, so they do not steal focus. */
    if(tab._focusOnOpen){
      tab._focusOnOpen=false;
      if(tab.els&&tab.els.wrap.style.display!=='none'&&tab.term){
        try{ tab.term.focus(); }catch(e){}
      }
    }
    /* Fit before the socket opens cannot send anything: onResize fired while
       tab.ws was still null. A session that was already running keeps its old
       PTY size, and re-fitting now is a no-op, so the shell is never told the
       real grid. Send the current size explicitly on every open. */
    if(tab.term){ try{ ws.send(JSON.stringify({resize:[tab.term.rows,tab.term.cols],initial:true})); }catch(e){} }
    /* Stay was toggled while this socket was still connecting: localStorage
       says on, but the PTY was spawned with the query string's old value.
       Only a tab that actually toggled sends it, so a second window attaching
       with Stay off cannot silently turn off a session another window keeps. */
    if(tab._persistDirty){ tab._persistDirty=false; try{ ws.send(JSON.stringify({persist:!!tab.persist})); }catch(e){} }
    termDropRetiring(tab);
  };
  ws.onmessage=ev=>{ if(tab.ws!==ws||!tab.term) return;
    if(typeof ev.data==='string'){ try{ JSON.parse(ev.data); }catch(e){ tab.term.write(ev.data); } return; }
    tab.term.write(new Uint8Array(ev.data)); };
  ws.onclose=()=>{ if(tab.ws!==ws) return;
    tab.ws=null;
    tab._focusOnOpen=false;
    tab._needsReset=true;
    termSetStatus(tab,'disconnected','dead');
    if(tab.term) try{ tab.term.write('\r\n\x1b[90m[disconnected, press Reconnect]\x1b[0m\r\n'); }catch(e){}
    termDropRetiring(tab);
  };
  ws.onerror=()=>{ if(tab.ws!==ws) return; termSetStatus(tab,'error','dead'); };
}
function termTabReconnect(tab){
  if(!tab) return;
  const old=tab.ws;
  if(old) termDetachSocket(old);
  termDropRetiring(tab);
  tab.ws=null;
  tab._needsReset=false; tab._pendingClose=false;
  tab._focusOnOpen=false;
  if(tab.term) try{ tab.term.reset(); }catch(e){}
  termTabConnect(tab);
  /* Only remember the request when a replacement socket actually exists. */
  tab._focusOnOpen=!!tab.ws;
  if(!old) return;
  if(!tab.ws){ termCloseSocket(old); return; }
  /* Keep the old socket open until the replacement is actually connected.
     The server ends a Stay-off shell when its last subscriber goes away, and
     the replacement has not subscribed yet, so closing first would lose the
     shell in the gap. Its handlers are already detached, so it cannot write
     or refit the tab in the meantime. */
  tab._retiring=old;
}

/* A linked terminal is opened from the Server page. The browser still only
   talks to this panel; the local proxy holds the server key. */
async function openRemoteTerminal(id){
  if((window.MGMT_PERMS||{}).role!=='admin'){
    appToast('Only an admin can open a linked server terminal.','err'); return;
  }
  const sid=(id&&id!=='local')?id:_srvActive;
  if(!sid||sid==='local'){ switchSection('terminal'); return; }
  const s=remoteServer(sid);
  if(!s){ appToast('That server is no longer linked.','err'); return; }
  switchSection('terminal');
  try{ await ensureTermLib(); }catch(e){ appToast('Terminal library failed to load','err'); return; }
  const tab=termMakeTab('mr'+genSid(), s.name||s.host||'Linked server', false);
  tab.server=sid;
  if(!termViewReady){
    termTabs.unshift(tab);
    await initTerminal();
    if(termViewReady && termGetTab(tab.sid)) termActivate(tab.sid);
    return;
  }
  termTabs.push(tab);
  termRenderTabs(); termStoreSave(); termActivate(tab.sid);
}

/* Floating copy button that follows a terminal text selection (dash.css
   already ships .term-copy-btn; this just drives it). */
let _termCopyBtn=null;
function _termCopyBtnHost(){
  const fs=termFsElement();
  return fs&&fs.classList&&fs.classList.contains('term-wrap')?fs:document.body;
}
function _termCopyBtnEl(){
  if(_termCopyBtn){
    const host=_termCopyBtnHost();
    if(_termCopyBtn.parentElement!==host) host.appendChild(_termCopyBtn);
    return _termCopyBtn;
  }
  const btn=document.createElement('button'); btn.type='button'; btn.className='term-copy-btn';
  btn.innerHTML='<svg class="ic"><use href="#ic-copy"/></svg>Copy';
  _termCopyBtnHost().appendChild(btn);
  document.addEventListener('mousedown',(e)=>{ if(!btn.contains(e.target)) _hideTermCopyBtn(); });
  window.addEventListener('scroll',_hideTermCopyBtn,true);
  _termCopyBtn=btn; return btn;
}
function _hideTermCopyBtn(){ if(_termCopyBtn) _termCopyBtn.classList.remove('show'); }
function _copyTermText(text,term){
  text=String(text==null?'':text);
  if(!text) return false;
  const done=()=>{ appToast('Selection copied','ok'); if(term) try{ term.focus(); }catch(e){} };
  const fail=()=>{ if(term) term._lastCopiedText=''; appToast('Copy failed. Use Ctrl+Shift+C.','err'); if(term) try{ term.focus(); }catch(e){} };
  if(navigator.clipboard&&navigator.clipboard.writeText&&window.isSecureContext){
    navigator.clipboard.writeText(text).then(done,()=>_execCopy(text,done,fail));
  } else _execCopy(text,done,fail);
  return true;
}
function _copyTermSelection(term){
  const text=term&&term.getSelection?term.getSelection():'';
  if(!text) return false;
  if(term._lastCopiedText===text) return true;
  term._lastCopiedText=text;
  return _copyTermText(text,term);
}
function termCopySelection(tab){
  const term=tab&&tab.term;
  const text=(term&&term.getSelection?term.getSelection():'')||(term&&term._lastSelection)||'';
  if(!text){ appToast('Select text in the terminal first','err'); if(term) try{ term.focus(); }catch(e){} return; }
  if(term) term._lastCopiedText='';
  _copyTermText(text,term);
}
document.addEventListener('mouseup',(e)=>{
  const host=e.target&&e.target.closest?e.target.closest('.term-host'):null;
  if(!host) return;
  const wrap=host.closest('.term-wrap');
  const tab=termTabs.find(t=>t.els&&t.els.wrap===wrap);
  if(!tab||!tab.term) return;
  const text=tab.term.getSelection();
  if(!text) return;
  tab.term._lastSelection=text;
  _showTermCopyBtn(tab.term,e.clientX,e.clientY);
  _copyTermText(text,tab.term);
},true);
function _showTermCopyBtn(term,x,y){
  const btn=_termCopyBtnEl();
  btn.style.left=Math.max(8,x-30)+'px'; btn.style.top=Math.max(8,y-40)+'px';
  btn.onclick=(e)=>{
    e.stopPropagation();
    const tab=termTabs.find(t=>t.term===term);
    if(tab) termCopySelection(tab);
    else { term._lastCopiedText=''; _copyTermSelection(term); }
    _hideTermCopyBtn();
  };
  btn.classList.add('show');
}
document.addEventListener('keydown',(e)=>{
  if(!(e.ctrlKey||e.metaKey)||(e.key||'').toLowerCase()!=='c') return;
  const wrap=e.target&&e.target.closest?e.target.closest('.term-wrap'):null;
  if(!wrap) return;
  const tab=termTabs.find(t=>t.els&&t.els.wrap===wrap);
  if(!tab||!tab.term||!tab.term.hasSelection()) return;
  e.preventDefault(); e.stopPropagation();
  termCopySelection(tab);
},true);
window.addEventListener('resize',()=>{ if(CURRENT==='terminal'){ termRefreshDisplay(); termFitActive(); } });
window.addEventListener('orientationchange',()=>{ if(CURRENT==='terminal') setTimeout(()=>{ termRefreshDisplay(); termFitActive(); },60); });
/* iOS and Android behave differently with the soft keyboard. The page meta
   asks Android to overlay it instead of resizing the layout; these values
   then shift the terminal up by exactly the covered height, so the cursor and
   last line sit above the keyboard instead of the rows being squeezed. The
   key bar hides while the keyboard is open, because it is behind it anyway. */
let _termVVWidth=window.visualViewport?Math.round(window.visualViewport.width):window.innerWidth;
let _termVVBaseHeight=window.innerHeight;
let _termKbOpen=false;
function termViewportOverlap(){
  const vv=window.visualViewport;
  if(!vv) return 0;
  /* The base height is the pre-keyboard layout height. Some browsers shrink
     the layout, some overlay the keyboard and keep it; measuring against the
     base handles both without resizing the terminal rows. */
  return Math.max(0, Math.round(_termVVBaseHeight-(vv.height+(vv.offsetTop||0))));
}
function termSyncViewport(){
  const vv=window.visualViewport;
  if(vv){
    const h=vv.height;
    if(h>0) document.documentElement.style.setProperty('--term-vvh',Math.round(h)+'px');
  }
  if(!termIsMobile()){
    _termKbOpen=false;
    document.body.classList.remove('term-kb-open');
    document.body.style.setProperty('--term-kb','0px');
    _termVVBaseHeight=window.innerHeight;
    return;
  }
  const overlap=termViewportOverlap();
  const open=overlap>80;
  if(!open) _termVVBaseHeight=Math.max(window.innerHeight, document.documentElement.clientHeight||0);
  /* The variable lives on body, where the mobile rule defines it, so this
     inline value wins over that rule. Setting it on html was shadowed. */
  document.body.style.setProperty('--term-kb',(open?overlap:0)+'px');
  const width=vv?Math.round(vv.width):window.innerWidth;
  if(open!==_termKbOpen){
    _termKbOpen=open;
    document.body.classList.toggle('term-kb-open',open);
    if(open){
      const tab=termGetTab(activeSid);
      if(tab&&tab.term){ try{ tab.term.scrollToBottom(); }catch(e){} }
    }else{
      termFitSoon();
    }
  }
  if(width!==_termVVWidth){
    _termVVWidth=width;
    termFitSoon();
  }
}
if(window.visualViewport){
  window.visualViewport.addEventListener('resize',termSyncViewport);
}
window.addEventListener('resize',termSyncViewport);
termSyncViewport();
/* One close handler for every terminal menu: a click elsewhere, or Escape,
   returns the bar to its compact state. */
function termCloseMenus(){
  document.querySelectorAll('.term-menu.open').forEach((menu)=>{
    menu.classList.remove('open');
    const bar=menu.parentElement;
    const btn=bar&&bar.querySelector('.term-menu-btn');
    if(btn) btn.setAttribute('aria-expanded','false');
  });
}
document.addEventListener('click',(e)=>{
  if(e.target.closest&&(e.target.closest('.term-menu')||e.target.closest('.term-menu-btn'))) return;
  termCloseMenus();
});
document.addEventListener('keydown',(e)=>{ if(e.key==='Escape') termCloseMenus(); });

/* ================= boot ================= */
/* ================= TELEGRAM BOT =================
   Three things live on this page and they are deliberately in this order: the
   connection, who is allowed, and the log. The log is last because it is what
   you read to answer the middle one: a stranger's numeric ID only ever appears
   because they wrote in, so the Allow buttons sit on that row rather than
   asking anyone to copy a number into a form. */
let TG={};

async function loadTelegram(){
  if(!$('tg-state')) return;   /* the card is absent without the grant */
  try{
    const d=await getJSON('/api/config/telegram'); if(!d) return;
    TG=d;
    const dom=$('tg-domain'); if(dom && document.activeElement!==dom) dom.value=d.domain||'';
    const nt=$('tg-notify'); if(nt && document.activeElement!==nt) nt.value=d.notify_email||'';
    const hint=$('tg-token-hint');
    if(hint) hint.innerHTML = d.token_set
      ? `A token ending ${esc(d.token_hint)} is stored. Type a new one only to replace it.`
      : 'Stored in this panel’s settings and never shown again after saving.';
    tgRenderState(d);
    tgRenderUsers(d.users||[]);
    tgRenderPending(d.pending||[]);
    tgRenderLog(d.log||[]);
  }catch(e){ $('tg-state').textContent='Could not read the bot settings.'; }
}

function tgRenderState(d){
  const el=$('tg-state'); if(!el) return;
  const who=d.identity||{}, hook=d.webhook||{};
  if(!d.token_set){ el.innerHTML='No bot token yet. Paste one above to begin.'; return; }
  const bits=[];
  bits.push(who.ok ? `Connected to <b>@${esc(who.username)}</b>`
                   : `Telegram would not confirm the token: ${esc(who.detail||'')}`);
  if(d.enabled && hook.ok && hook.url) bits.push(`Delivering to <code>${esc(hook.url)}</code>`);
  else if(d.suggested_url) bits.push(`Not receiving anything yet. Connect it to deliver to <code>${esc(d.suggested_url)}</code>`);
  if(hook.pending) bits.push(`${hook.pending} update(s) waiting`);
  if(hook.last_error) bits.push(`Telegram’s last error: ${esc(hook.last_error)}`);
  el.innerHTML=bits.join('<br>');
}

function tgRenderUsers(rows){
  const el=$('tg-users'); if(!el) return;
  if(!rows.length){ el.innerHTML='<div class="empty-state">Nobody may use the bot yet. Anyone who writes to it shows up in the log below.</div>'; return; }
  el.innerHTML=rows.map(r=>{
    const name=r.tg_username?('@'+r.tg_username):(r.display_name||'unnamed');
    const bound=r.panel_user?` as ${esc(r.panel_user)}`:'';
    return `<div class="px-fw-rule">
      <div class="px-fw-rule-info">
        <div class="px-fw-rule-port">${esc(name)}</div>
        <div class="px-fw-rule-note">${r.telegram_id} &middot; ${esc(r.role)}${bound}${r.last_seen?' &middot; last seen '+esc(r.last_seen):''}</div>
      </div>
      <select class="field-input" style="max-width:130px;" onchange="setTelegramRole('${jsStr(r.telegram_id)}',this.value)">
        ${['admin','user','blocked'].map(x=>`<option value="${x}"${x===r.role?' selected':''}>${x}</option>`).join('')}
      </select>
      <button class="db-action-btn" style="color:var(--danger);" title="Remove from the bot"
              onclick="revokeTelegramId('${jsStr(r.telegram_id)}')">
        <svg class="ic"><use href="#ic-trash-2"/></svg></button>
    </div>`;
  }).join('');
}

function tgRenderPending(rows){
  const el=$('tg-pending'); if(!el) return;
  if(!rows.length){ el.innerHTML=''; return; }
  el.innerHTML='<div class="px-fw-legend">Waiting for a decision</div>'+rows.map(r=>{
    const name=r.tg_username?('@'+r.tg_username):(r.display_name||'unnamed');
    return `<div class="px-fw-rule">
      <div class="px-fw-rule-info">
        <div class="px-fw-rule-port">${esc(name)}</div>
        <div class="px-fw-rule-note">${r.telegram_id} &middot; ${r.messages} message(s) &middot; last ${esc(r.last_seen)}</div>
      </div>
      <button class="db-action-btn" onclick="setTelegramRole('${jsStr(r.telegram_id)}','user')">Allow as user</button>
      <button class="save-btn" onclick="setTelegramRole('${jsStr(r.telegram_id)}','admin')">Allow as admin</button>
      <button class="db-action-btn" onclick="setTelegramRole('${jsStr(r.telegram_id)}','blocked')">Block</button>
    </div>`;
  }).join('');
}

function tgRenderLog(rows){
  const el=$('tg-log'); if(!el) return;
  if(!rows.length){ el.innerHTML='<div class="empty-state">The bot has not been written to yet.</div>'; return; }
  el.innerHTML=rows.map(r=>{
    const name=r.tg_username?('@'+r.tg_username):(r.display_name||'unnamed');
    const dir=r.direction==='in'?'received':'sent';
    const allow=(r.direction==='in'&&!r.allowed)
      ? `<button class="db-action-btn" onclick="setTelegramRole('${jsStr(r.telegram_id)}','user')">Allow</button>
         <button class="save-btn" onclick="setTelegramRole('${jsStr(r.telegram_id)}','admin')">Allow as admin</button>` : '';
    return `<div class="px-fw-rule">
      <div class="px-fw-rule-info">
        <div class="px-fw-rule-note">${esc(r.ts)} &middot; ${dir} &middot; ${esc(name)} &middot; <code>${r.telegram_id}</code>${r.allowed?'':' &middot; not allowed'}</div>
        <div class="px-fw-rule-port" style="font-weight:400;white-space:pre-wrap;">${esc((r.text||'').slice(0,400))}</div>
      </div>
      ${allow}
    </div>`;
  }).join('');
}

async function saveTelegram(){
  const fb=$('tg-feedback'); fb.textContent='Saving…';
  const r=await api('/api/config/telegram',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({token:$('tg-token').value, domain:$('tg-domain').value, notify_email:$('tg-notify').value})});
  if(!r) return;
  const d=await r.json();
  fb.textContent=d.detail||''; fb.className='save-feedback '+(d.ok?'ok':'err');
  if(d.ok){ $('tg-token').value=''; loadTelegram(); }
}

async function connectTelegram(){
  const fb=$('tg-feedback'); fb.textContent='Telling Telegram where to deliver…';
  const r=await api('/api/config/telegram/connect',{method:'POST'}); if(!r) return;
  const d=await r.json();
  fb.textContent=d.detail||''; fb.className='save-feedback '+(d.ok?'ok':'err');
  loadTelegram();
}

async function disconnectTelegram(){
  if(!(await uiConfirm('Stop the bot?','The bot stops receiving anything until you connect it again.'))) return;
  const r=await api('/api/config/telegram/disconnect',{method:'POST'}); if(!r) return;
  const d=await r.json();
  const fb=$('tg-feedback'); fb.textContent=d.detail||''; fb.className='save-feedback '+(d.ok?'ok':'err');
  loadTelegram();
}

async function setTelegramRole(id, role, panelUser){
  const fb=$('tg-users-feedback');
  const r=await api('/api/config/telegram/allow',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({telegram_id:id, role:role, panel_user:panelUser||''})});
  if(!r) return;
  const d=await r.json();
  if(fb){ fb.textContent=d.detail||''; fb.className='save-feedback '+(d.ok?'ok':'err'); }
  loadTelegram();
}

async function allowTelegramId(){
  const id=$('tg-add-id').value.trim();
  if(!id){ appToast('Enter the Telegram ID','err'); return; }
  await setTelegramRole(id, $('tg-add-role').value, $('tg-add-user').value.trim());
  $('tg-add-id').value=''; $('tg-add-user').value='';
}

async function revokeTelegramId(id){
  if(!(await uiConfirm('Remove this Telegram ID?',id+' will no longer be able to use the bot.'))) return;
  const r=await api('/api/config/telegram/revoke',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({telegram_id:id})});
  if(!r) return;
  const d=await r.json();
  const fb=$('tg-users-feedback'); if(fb){ fb.textContent=d.detail||''; fb.className='save-feedback '+(d.ok?'ok':'err'); }
  loadTelegram();
}

async function clearTelegramLog(){
  if(!(await uiConfirm('Clear the conversation log?','Every stored message goes, and pending IDs disappear with it.'))) return;
  const r=await api('/api/config/telegram/log/clear',{method:'POST'}); if(!r) return;
  loadTelegram();
}


(function init(){
  /* The head bootstrap already applied both choices before paint. Reading them
     again here keeps the picker and the topbar icon honest even when that
     script was blocked, and every storage read is guarded for private mode. */
  let savedStyle='brown', savedMode='light';
  try{
    const s=localStorage.getItem('mgmt-style');
    if(THEME_STYLES.indexOf(s)>=0) savedStyle=s;
    if(localStorage.getItem('theme')==='dark') savedMode='dark';
  }catch(e){}
  applyStyle(savedStyle);
  applyTheme(savedMode==='dark');
  termEnsureCanvas();
  termInitGrip();
  termApplyView(false,false);
  document.querySelectorAll('[data-nav]').forEach(b=>b.addEventListener('click',()=>switchSection(b.dataset.nav)));
  const ss=$('svc-search'); if(ss) ss.addEventListener('input',renderServices);
  /* The Add proxy host button opens the form from an inline onclick. The
     delegated listener below is the same open through a second mechanism,
     so the button survives a click even when the attribute is lost,
     stripped, or never bound. */
  document.addEventListener('click', ev=>{
    const hit=ev.target && ev.target.closest ? ev.target.closest('#px-new') : null;
    if(hit) openProxyForm(null);
  });
  /* The proxy form reshapes itself around the chosen scheme, and HSTS
     subdomains only mean anything with HSTS on. Bound once here rather than
     inline so the markup stays readable. */
  document.querySelectorAll('input[name="px-listen"]')
    .forEach(r=>r.addEventListener('change', pxSyncScheme));
  /* The Logs time range re-queries rather than filtering what was already
     fetched, so the tiles show counts over the whole window, not over the last
     page of rows. */
  document.querySelectorAll('input[name="sec-range"]')
    .forEach(r=>r.addEventListener('change', loadSecurityLogs));
  const hstsBox=document.querySelector('[data-px="hsts"]');
  if(hstsBox) hstsBox.addEventListener('change', pxSyncHsts);
  /* Internal and external are not two ways of doing the same thing, so the
     hint under the recipient says which one is about to happen. */
  document.querySelectorAll('input[name="mail-route"]')
    .forEach(r=>r.addEventListener('change', mailSyncRouteHint));
  applyMetricPermissions();
  /* Put the stable network layout in place before the first stats poll, so an
     already-rendered older template does not reflow once when rates arrive. */
  const netNow=$('m-net-now');
  if(netNow){
    netNow.classList.add('net-now');
    const netHead=netNow.closest('.metric-head');
    if(netHead) netHead.classList.add('net-head');
  }
  startMailBadgePolling();
  switchSection('server');
})();
