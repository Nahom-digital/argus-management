/* Network detail window: a live socket table, a per socket Tap panel, a
 * details drawer and a right-click action menu.
 *
 * The table is built once and patched in place on every poll, exactly like the
 * old renderer, so row order, the closed row hold, text selection and scroll
 * position all survive a refresh. The process name is the readable anchor of a
 * row, rates are secondary and quiet.
 *
 * Registering here replaces renderNetDetail at dispatch time. That renderer
 * stays in management.js as the fallback the shell uses when this file is not
 * loaded.
 */
(function(){
  'use strict';
  if(!window.SrvDetail) return;

  const CLOSED_HOLD_MS = 6000;
  const FADE_MS = 400;
  const ROW_POLL_MS = 1000;
  const TAP_POLL_MS = 1000;

  /* Filter and the established filter survive closing and reopening the
     window for the same server, the way the old renderer kept them. */
  const REMEMBER = {};
  let S = null;

  /* ---- small helpers ---- */
  function el(id){ return document.getElementById(id); }
  function perms(){ return window.MGMT_PERMS || {}; }
  function canKill(){ return !!perms().proc_kill; }
  function canForward(){ return !!perms().net_proxy; }
  function canBlock(){ return !!perms().firewall_manage; }

  function viewKey(ctx){ return (ctx && ctx.server) || 'local'; }

  function actionUrl(ctx, leaf){
    const server = ctx && ctx.server;
    return server
      ? '/api/merge/server/' + encodeURIComponent(server) + '/connection/' + leaf
      : '/api/system/connection/' + leaf;
  }

  function connectionsUrl(ctx){
    const server = ctx && ctx.server;
    return server
      ? '/api/merge/server/' + encodeURIComponent(server) + '/connections'
      : '/api/system/connections';
  }

  function q(name, value){ return '?' + name + '=' + encodeURIComponent(value); }

  async function sendJSON(url, payload){
    return api(url, {method:'POST', headers:{'Content-Type':'application/json'},
                     body: JSON.stringify(payload)});
  }

  async function readJSON(response){
    if(!response) return null;
    try{ return await response.json(); }catch(e){ return null; }
  }

  function stamp(epoch){
    const ms = Number(epoch);
    if(!isFinite(ms) || !ms) return '-';
    return new Date(ms * 1000).toLocaleString();
  }

  function ageLabel(value){
    const total = Number(value);
    if(!isFinite(total) || total < 0) return '-';
    if(total < 60) return Math.round(total) + 's';
    if(total < 3600) return Math.floor(total / 60) + 'm';
    if(total < 86400){
      return Math.floor(total / 3600) + 'h ' + Math.floor((total % 3600) / 60) + 'm';
    }
    return Math.floor(total / 86400) + 'd ' + Math.floor((total % 86400) / 3600) + 'h';
  }

  function kv(label, value, mono){
    return {label: label, value: value, mono: !!mono};
  }

  function badge(kind, text, title){
    return '<span class="srvd-badge' + (kind ? ' ' + kind : '') + '"' +
      (title ? ' title="' + escAttr(title) + '"' : '') + '>' + esc(text) + '</span>';
  }

  function rateOrDash(conn, field){
    if(conn.status !== 'ESTABLISHED') return '-';
    if(conn[field] == null) return 'sampling';
    return fmtRate(conn[field]);
  }

  /* ---- per mount state ---- */
  function stopTimer(timer){
    if(timer){ clearInterval(timer); }
    return null;
  }

  function ensure(ctx){
    const key = viewKey(ctx);
    if(S && S.key === key) return S;
    if(S){
      S.rowTimer = stopTimer(S.rowTimer);
      S.tapTimer = stopTimer(S.tapTimer);
      if(S.filterTimer){ clearTimeout(S.filterTimer); }
    }
    const remembered = REMEMBER[key] || {};
    S = {
      key: key,
      table: false,
      order: [],
      rows: new Map(),
      closed: new Map(),
      seq: 0,
      paused: false,
      pausedAt: '',
      filter: remembered.filter || '',
      filterTimer: null,
      only: remembered.only !== false,
      rowTimer: null,
      tapTimer: null,
      tapKey: '',
      tapBusy: false,
      busy: false,
      forwards: null,
      forwardError: ''
    };
    return S;
  }

  function remember(s){
    REMEMBER[s.key] = {filter: s.filter, only: s.only};
  }

  /* ---- the shell of the view ---- */
  function build(s){
    s.table = false;
    s.order = [];
    s.rows.clear();
    s.closed.clear();
    s.seq = 0;
    s.rowTimer = stopTimer(s.rowTimer);
    s.tapTimer = stopTimer(s.tapTimer);
    s.tapKey = '';
    const only = s.only ? 'true' : 'false';
    SrvDetail.render(
      '<div class="srvd-toolbar net-tools">' +
        '<div class="srvd-toolbar-left net-tools-left">' +
          '<button class="srvd-btn" id="net-only" type="button" aria-pressed="' + only + '">' +
            '<svg class="ic"><use href="#ic-activity"/></svg> Established only</button>' +
          '<input class="srvd-search" id="net-search" type="search" autocomplete="off" ' +
            'placeholder="Filter address, port, process" aria-label="Filter connections">' +
        '</div>' +
        '<div class="srvd-toolbar-right net-tools-right">' +
          '<span class="srvd-muted" id="net-count"></span>' +
          '<span class="net-newchip" id="net-new" hidden></span>' +
          '<span class="net-paused-note" id="net-paused" hidden></span>' +
          '<button class="srvd-btn" id="net-pause" type="button" aria-pressed="false">' +
            '<svg class="ic"><use href="#ic-play"/></svg><span id="net-pause-label">Pause</span></button>' +
        '</div>' +
      '</div>' +
      '<div id="net-alerts"></div>' +
      '<div class="srvd-net-tap-slot" id="net-tap-slot" hidden></div>' +
      '<div class="srvd-table-wrap">' +
        '<table class="srvd-net-table" id="net-table" title="Right-click or tap a row for actions">' +
          '<thead><tr>' +
            '<th class="srvd-net-proto">Proto</th>' +
            '<th>Local</th>' +
            '<th>Remote</th>' +
            '<th class="srvd-net-rate-col" title="Live receive rate for this socket, sampled every second">In</th>' +
            '<th class="srvd-net-rate-col" title="Live send rate for this socket, sampled every second">Out</th>' +
            '<th>State</th>' +
            '<th>Process</th>' +
            '<th class="srvd-net-owner">Owner</th>' +
            '<th class="srvd-net-age" title="Time since this panel first noticed the socket">Age</th>' +
          '</tr></thead>' +
          '<tbody id="net-rows"></tbody>' +
        '</table>' +
      '</div>');
    s.table = true;
    bind(s);
    const search = el('net-search');
    if(search) search.value = s.filter;
    const body = el('net-rows');
    if(body){
      body.addEventListener('contextmenu', function(ev){ openMenu(ev, s); });
      if(window.matchMedia && window.matchMedia('(pointer: coarse)').matches){
        // A tap opens the same row menu as a right click, so Kill, Tap and
        // the forward actions are reachable on a phone.
        body.addEventListener('click', function(ev){ openMenu(ev, s); });
      }
      body.addEventListener('dblclick', function(ev){
        const tr = ev.target.closest('tr[data-net-key]');
        if(tr && tr._conn) showDetails(SrvDetail.ctx(), tr._conn);
      });
    }
  }

  function bind(s){
    const only = el('net-only');
    if(only) only.addEventListener('click', function(){
      s.only = !s.only;
      s.order = [];
      s.rows.clear();
      s.closed.clear();
      s.seq = 0;
      if(el('net-rows')) el('net-rows').innerHTML = '';
      remember(s);
      syncControls(s);
      pollRows(SrvDetail.ctx(), false);
    });
    const search = el('net-search');
    if(search) search.addEventListener('input', function(){
      s.filter = String(search.value || '');
      remember(s);
      if(s.filterTimer) clearTimeout(s.filterTimer);
      s.filterTimer = setTimeout(function(){ applyFilter(s); }, 120);
    });
    const pause = el('net-pause');
    if(pause) pause.addEventListener('click', function(){ togglePause(s); });
    const slot = el('net-tap-slot');
    if(slot) slot.addEventListener('click', function(ev){
      if(ev.target.closest('[data-tap-close]')) closeTap(s, false);
    });
  }

  function syncControls(s){
    const only = el('net-only');
    if(only) only.setAttribute('aria-pressed', s.only ? 'true' : 'false');
    const pause = el('net-pause');
    if(pause) pause.setAttribute('aria-pressed', s.paused ? 'true' : 'false');
    const label = el('net-pause-label');
    if(label) label.textContent = s.paused ? 'Resume' : 'Pause';
    const note = el('net-paused');
    if(note){
      note.hidden = !s.paused;
      note.textContent = s.paused ? ('Paused at ' + s.pausedAt) : '';
    }
  }

  function togglePause(s){
    s.paused = !s.paused;
    if(s.paused){
      s.pausedAt = new Date().toLocaleTimeString([], {hour:'2-digit',
        minute:'2-digit', second:'2-digit', hour12:false});
    }else{
      s.pausedAt = '';
      pollRows(SrvDetail.ctx(), true);
    }
    syncControls(s);
  }

  function setAlert(message){
    const box = el('net-alerts');
    if(!box) return;
    const text = message ? String(message) : '';
    if(box.dataset.msg === text) return;
    box.dataset.msg = text;
    box.innerHTML = text ? '<div class="srvd-note err">' + esc(text) + '</div>' : '';
  }

  /* ---- polling ---- */
  function startRows(s, ctx){
    s.rowTimer = stopTimer(s.rowTimer);
    s.rowTimer = setInterval(function(){ pollRows(ctx, true); }, ROW_POLL_MS);
  }

  async function pollRows(ctx, silent){
    const s = S;
    if(!s || s.key !== viewKey(ctx)) return;
    if(s.busy) return;
    if(silent && (s.paused || s.tapKey)) return;
    s.busy = true;
    try{
      const url = connectionsUrl(ctx) + (s.only ? '?established=1' : '');
      const response = await api(url);
      if(!response) return;
      const data = await readJSON(response);
      if(S !== s) return;
      if(!response.ok || !data || data.error){
        setAlert((data && data.error) || ('The connection list could not be read (' +
          response.status + ').'));
        return;
      }
      setAlert(data.rate_error || '');
      const anchor = captureAnchor(s);
      apply(s, ctx, data.connections || [], data.rate_error || '');
      restoreAnchor(s, anchor);
    }catch(e){
      setAlert('The connection list could not be read: ' + String(e));
    }finally{
      s.busy = false;
    }
  }

  /* ---- row identity ---- */
  function connKey(c){
    return c.key || (c.proto + '|' + c.laddr + '|' + c.raddr + '|' + c.pid);
  }

  /* A base key alone is not enough: a reconnect can reuse an fd, and a new
     socket must never inherit the row somebody is reading. A live row keeps
     its sequence number; a new socket can only be appended. */
  function assign(s, conns){
    const byBase = new Map();
    for(const c of conns){
      const base = connKey(c);
      if(!byBase.has(base)) byBase.set(base, []);
      byBase.get(base).push(c);
    }
    const out = [];
    for(const [base, list] of byBase){
      const previous = [];
      for(const key of s.order){
        const tr = s.rows.get(key);
        if(!tr || tr.dataset.base !== base || tr.dataset.closed === '1') continue;
        previous.push(Number(tr.dataset.seq) || 0);
      }
      list.forEach(function(c, index){
        const seq = previous[index] != null ? previous[index] : ++s.seq;
        out.push({key: base + '~' + seq, base: base, seq: seq, conn: c});
      });
    }
    return out;
  }

  function keepOrder(s, items){
    const byKey = new Map(items.map(function(item){ return [item.key, item]; }));
    const present = new Set(byKey.keys());
    s.order = s.order.filter(function(key){ return s.rows.has(key) || present.has(key); });
    const known = new Set(s.order);
    for(const item of items){
      if(known.has(item.key)) continue;
      s.order.push(item.key);
      known.add(item.key);
    }
    return s.order.map(function(key){ return byKey.get(key); }).filter(Boolean);
  }

  /* ---- cells ---- */
  function stateCell(c, closed){
    if(closed) return '<span class="srvd-badge bad net-closed">CLOSED</span>';
    const state = String(c.status || '');
    if(state === 'ESTABLISHED') return badge('ok', state);
    if(state === 'LISTEN') return badge('info', state);
    if(state === 'SYN_SENT' || state === 'SYN_RECV') return badge('warn', state);
    return badge('', state || '-');
  }

  function procCell(c){
    const name = String(c.process || '');
    if(!name) return '<span class="srvd-muted">no owner</span>';
    let html = '<span class="srvd-net-name">' + esc(name) + '</span>';
    if(name.indexOf('sshd-auth') >= 0){
      html += ' ' + badge('bad', 'pre-auth',
        'TCP connection accepted, but SSH authentication has not finished yet.');
    }else if(name.indexOf('sshd-session') >= 0){
      html += ' ' + badge('ok', 'authenticated',
        'SSH login finished, so this is an authenticated session.');
    }
    return html;
  }

  function cells(c, closed){
    return '<td class="srvd-net-proto">' + esc(c.proto) + '</td>' +
      '<td class="srvd-net-addr srvd-mono">' + esc(c.laddr || '-') + '</td>' +
      '<td class="srvd-net-addr srvd-mono">' + esc(c.raddr || '-') + '</td>' +
      '<td class="srvd-net-rate-col"><span class="net-rate" data-cell="in">-</span></td>' +
      '<td class="srvd-net-rate-col"><span class="net-rate" data-cell="out">-</span></td>' +
      '<td>' + stateCell(c, closed) + '</td>' +
      '<td class="srvd-net-proc">' + procCell(c) + '</td>' +
      '<td class="srvd-net-owner">' + esc(c.user || '-') + '</td>' +
      '<td class="srvd-net-age srvd-mono" data-cell="age">-</td>';
  }

  function setRate(tr, c, which, rateError){
    const cellEl = tr.querySelector('[data-cell="' + which + '"]');
    if(!cellEl) return;
    const field = which === 'in' ? 'rate_in' : 'rate_out';
    const bytes = which === 'in' ? 'bytes_in' : 'bytes_out';
    let text = '-';
    let title = '';
    if(c.status === 'ESTABLISHED'){
      if(c[field] == null){
        text = 'sampling';
        title = rateError ||
          (c[bytes] == null
            ? 'This socket has no byte counters.'
            : 'Waiting for the next counter sample.');
      }else{
        text = fmtRate(c[field]);
        title = (which === 'in' ? 'Received ' : 'Sent ') + fmtBytes(c[bytes]) +
          ' in total on this socket.';
      }
    }
    if(cellEl.textContent !== text) cellEl.textContent = text;
    if(cellEl.title !== title) cellEl.title = title;
    cellEl.classList.toggle('muted', text === '-');
    cellEl.classList.toggle('sampling', text === 'sampling');
  }

  function setAge(tr, c){
    const cellEl = tr.querySelector('[data-cell="age"]');
    if(!cellEl) return;
    const text = ageLabel(c.age_s);
    if(cellEl.textContent !== text) cellEl.textContent = text;
    const title = c.first_seen ? ('Seen since ' + stamp(c.first_seen)) : '';
    if(cellEl.title !== title) cellEl.title = title;
  }

  function paint(tr, c, rateError, closed){
    const sig = [c.proto, c.laddr, c.raddr, c.status, c.pid, c.process,
                 c.user, closed ? 'closed' : 'live'].join('|');
    tr._conn = c;
    if(tr.dataset.sig !== sig){
      tr.dataset.sig = sig;
      tr.innerHTML = cells(c, closed);
    }
    if(closed) return;
    setRate(tr, c, 'in', rateError);
    setRate(tr, c, 'out', rateError);
    setAge(tr, c);
  }

  /* ---- one poll applied to the table ---- */
  function apply(s, ctx, conns, rateError){
    const items = assign(s, conns);
    const ordered = keepOrder(s, items);
    const live = new Set(items.map(function(item){ return item.key; }));
    const now = Date.now();
    for(const entry of Array.from(s.rows)){
      const key = entry[0];
      const tr = entry[1];
      if(tr.dataset.closed === '1') continue;
      if(live.has(key)) continue;
      tr.dataset.closed = '1';
      tr.classList.add('net-row-closed');
      s.closed.set(key, now + CLOSED_HOLD_MS);
      paint(tr, tr._conn || {}, rateError, true);
    }
    if(!selectionActive()){
      for(const entry of Array.from(s.rows)){
        const key = entry[0];
        const tr = entry[1];
        if(tr.dataset.closed !== '1') continue;
        if(now < (s.closed.get(key) || 0)) continue;
        if(tr.dataset.fading !== '1'){
          tr.dataset.fading = '1';
          tr.classList.add('net-row-fade');
          s.closed.set(key, now + FADE_MS);
          continue;
        }
        tr.remove();
        s.rows.delete(key);
        s.closed.delete(key);
        s.order = s.order.filter(function(item){ return item !== key; });
      }
    }
    const body = el('net-rows');
    if(!body) return;
    for(const item of ordered){
      let tr = s.rows.get(item.key);
      if(!tr){
        tr = document.createElement('tr');
        tr.dataset.netKey = item.key;
        tr.dataset.base = item.base;
        tr.dataset.seq = String(item.seq);
        tr.className = 'net-row-new';
        s.rows.set(item.key, tr);
        body.appendChild(tr);
        setTimeout(function(){
          tr.classList.remove('net-row-new');
          updateChip(s);
        }, 4000);
      }
      if(tr.dataset.closed === '1') continue;
      paint(tr, item.conn, rateError, false);
    }
    let empty = body.querySelector('.srvd-net-empty');
    if(!ordered.length && !s.rows.size){
      if(!empty){
        empty = document.createElement('tr');
        empty.className = 'srvd-net-empty';
        empty.innerHTML = '<td colspan="9">' + esc(s.only
          ? 'No established connections.'
          : 'No connections.') + '</td>';
        body.appendChild(empty);
      }
    }else if(empty){
      empty.remove();
    }
    applyFilter(s);
    updateChip(s);
    updateCount(s);
  }

  function updateChip(s){
    const chip = el('net-new');
    if(!chip) return;
    const count = el('net-rows')
      ? el('net-rows').querySelectorAll('.net-row-new').length : 0;
    chip.hidden = !count;
    chip.textContent = count ? ('+' + count + ' new') : '';
  }

  function updateCount(s){
    const count = el('net-count');
    if(!count) return;
    const visible = Array.from(s.rows.values()).filter(function(tr){
      return !tr.hidden && tr.dataset.closed !== '1';
    }).length;
    count.textContent = visible === 0 ? '' : (visible + (visible === 1 ? ' socket' : ' sockets'));
  }

  function matches(c, needle){
    if(!needle) return true;
    return [c.proto, c.laddr, c.raddr, c.process, c.user, c.pid, c.status]
      .some(function(value){
        return String(value == null ? '' : value).toLowerCase().indexOf(needle) >= 0;
      });
  }

  function applyFilter(s){
    const needle = String(s.filter || '').toLowerCase();
    for(const tr of s.rows.values()){
      const show = tr.dataset.closed === '1' || matches(tr._conn || {}, needle);
      tr.hidden = !show;
    }
    updateCount(s);
  }

  /* ---- scroll anchor ---- */
  function captureAnchor(s){
    const box = el('srv-detail-body');
    if(!box) return null;
    const top = box.getBoundingClientRect().top;
    for(const key of s.order){
      const tr = s.rows.get(key);
      if(!tr || tr.hidden) continue;
      const rect = tr.getBoundingClientRect();
      if(rect.bottom > top){
        return {key: key, next: s.order[s.order.indexOf(key) + 1] || '',
                off: rect.top-top};
      }
    }
    return null;
  }

  function restoreAnchor(s, anchor){
    if(!anchor) return;
    const box = el('srv-detail-body');
    if(!box) return;
    let tr = s.rows.get(anchor.key);
    if(!tr || tr.hidden) tr = anchor.next ? s.rows.get(anchor.next) : null;
    if(!tr) return;
    const delta = tr.getBoundingClientRect().top-box.getBoundingClientRect().top-anchor.off;
    if(delta) box.scrollTop += delta;
  }

  function selectionActive(){
    const selection = window.getSelection && window.getSelection();
    const box = el('srv-detail-body');
    if(!selection || !selection.toString() || !box) return false;
    return box.contains(selection.anchorNode) || box.contains(selection.focusNode);
  }

  /* ---- forwarding inventory ---- */
  async function loadForwards(ctx, s){
    if(!s || !ctx || ctx.server) return;
    try{
      const response = await api('/api/system/forward/state');
      if(!response) return;
      const data = await readJSON(response);
      if(S !== s) return;
      if(!response.ok || !data){
        s.forwardError = (data && data.error) || 'The forwarding rules could not be read.';
        s.forwards = null;
        return;
      }
      s.forwardError = '';
      s.forwards = data;
    }catch(e){
      if(S === s) s.forwardError = 'The forwarding rules could not be read.';
    }
  }

  function nginxRuleFor(s, port){
    if(!s || !s.forwards || !s.forwards.nginx || !port) return null;
    const matches = s.forwards.nginx.filter(function(rule){
      return rule.can_toggle && (rule.ports || []).some(function(item){
        return Number(item.port) === Number(port);
      });
    });
    if(!matches.length) return null;
    const running = matches.filter(function(rule){ return rule.enabled; });
    return running.length ? running[0] : matches[0];
  }

  /* ---- actions ---- */
  function highlight(s, tr){
    for(const row of s.rows.values()) row.classList.remove('srvd-net-row-menu');
    tr.classList.add('srvd-net-row-menu');
    // The shell closes the menu itself, so the highlight is cleared by the
    // next click wherever it lands, including on a menu item.
    const clear = function(){
      for(const row of s.rows.values()) row.classList.remove('srvd-net-row-menu');
      document.removeEventListener('click', clear, true);
    };
    document.addEventListener('click', clear, true);
  }

  function openMenu(ev, s){
    const tr = ev.target.closest('tr[data-net-key]');
    if(!tr || !tr._conn) return;
    ev.preventDefault();
    ev.stopPropagation();
    highlight(s, tr);
    SrvDetail.menu(ev, menuItems(s, tr._conn));
  }

  function menuItems(s, c){
    const ctx = SrvDetail.ctx();
    const items = [];
    items.push({label:'Details', icon:'ic-info',
                action:function(){ showDetails(ctx, c); }});
    const pid = Number(c.pid) || 0;
    if(canKill()){
      items.push({label:'Kill process', icon:'ic-trash-2', danger:true,
                  disabled: !pid,
                  action:function(){ killSocket(ctx, c); }});
    }
    if(canForward() && !ctx.server){
      const rule = nginxRuleFor(s, c.lport);
      if(rule){
        items.push({
          label: (rule.enabled ? 'Stop forwarding ' : 'Start forwarding ') +
                 (rule.domain || rule.name),
          icon: rule.enabled ? 'ic-square' : 'ic-play',
          action:function(){ toggleForward(ctx, rule); }
        });
      }
    }
    items.push({label: s.tapKey === c.key ? 'Close Tap' : 'Tap', icon:'ic-activity',
                action:function(){ s.tapKey === c.key ? closeTap(s, false) : openTap(ctx, s, c); }});
    if(canBlock() && !ctx.server && blockablePeer(c.raddr)){
      items.push({label:'Block peer ' + peerIp(c.raddr), icon:'ic-shield-alert',
                  danger:true,
                  action:function(){ blockPeer(ctx, c); }});
    }
    return items;
  }

  function peerIp(raddr){
    const text = String(raddr || '');
    const cut = text.lastIndexOf(':');
    return cut > 0 ? text.slice(0, cut) : text;
  }

  /* A firewall block of loopback or a link local address is pointless at best
     and can break services on this machine at worst. The server refuses these
     too; hiding the item avoids offering an action that cannot work. */
  function blockablePeer(raddr){
    const ip = peerIp(raddr).toLowerCase();
    if(!ip || ip === '::1' || ip === '::' || ip === '0.0.0.0') return false;
    if(ip.indexOf('127.') === 0) return false;
    if(ip.indexOf('169.254.') === 0) return false;
    if(ip.indexOf('fe80:') === 0) return false;
    if(ip.indexOf('10.') === 0) return false;
    if(ip.indexOf('192.168.') === 0) return false;
    if(ip.indexOf('fc') === 0 || ip.indexOf('fd') === 0) return false;
    const priv = /^172\.(\d+)\./.exec(ip);
    if(priv){ const second = Number(priv[1]); if(second >= 16 && second <= 31) return false; }
    return true;
  }

  async function killSocket(ctx, c){
    const name = c.process || 'the owning process';
    const ok = await SrvDetail.confirm('Kill process',
      'Stop ' + name + ' (pid ' + c.pid + ')? Every connection it owns is closed, ' +
      'and unsaved work in it is lost.', {okText:'Kill process', danger:true});
    if(!ok) return;
    try{
      const response = await sendJSON(actionUrl(ctx, 'kill'), {key: c.key});
      if(!response) return;
      const data = await readJSON(response);
      if(!response.ok){
        SrvDetail.toast((data && data.error) || 'The process could not be stopped.', 'err');
        return;
      }
      SrvDetail.toast('Stopped ' + name + '.', 'ok');
      if(S && S.tapKey === c.key) closeTap(S, true);
      pollRows(ctx, true);
    }catch(e){
      SrvDetail.toast('The process could not be stopped: ' + String(e), 'err');
    }
  }

  async function toggleForward(ctx, rule){
    const action = rule.enabled ? 'stop' : 'start';
    const verb = action === 'stop' ? 'stop' : 'start';
    const ok = await SrvDetail.confirm(
      (action === 'stop' ? 'Stop forwarding ' : 'Start forwarding ') +
      (rule.domain || rule.name),
      (action === 'stop'
        ? 'Remove the enabled symlink so nginx stops forwarding to this port? '
        : 'Re-create the enabled symlink so nginx forwards to this port again? ') +
      'The rule file itself is kept, so this can be reversed here.',
      {okText: action === 'stop' ? 'Stop forwarding' : 'Start forwarding',
       danger: action === 'stop'});
    if(!ok) return;
    try{
      const response = await sendJSON(actionUrl(ctx, 'forward'),
        {kind:'nginx', name: rule.name, action: action});
      if(!response) return;
      const data = await readJSON(response);
      if(!response.ok){
        SrvDetail.toast((data && data.error) || ('The rule could not be changed to ' + verb + '.'), 'err');
        return;
      }
      SrvDetail.toast((data && data.message) || (action === 'stop'
        ? 'Forwarding stopped.' : 'Forwarding started.'), 'ok');
      await loadForwards(ctx, S);
      pollRows(ctx, true);
    }catch(e){
      SrvDetail.toast('The rule could not be changed: ' + String(e), 'err');
    }
  }

  async function blockPeer(ctx, c){
    const ip = peerIp(c.raddr);
    const ok = await SrvDetail.confirm('Block peer ' + ip,
      'Add ' + ip + ' to the firewall block list? New connections from it are ' +
      'refused. Connections that are already open may keep running, and only an ' +
      'admin can remove the block from the Security log.', {okText:'Block peer', danger:true});
    if(!ok) return;
    try{
      const response = await sendJSON(actionUrl(ctx, 'block'), {key: c.key});
      if(!response) return;
      const data = await readJSON(response);
      if(!response.ok){
        SrvDetail.toast((data && data.error) || 'The peer could not be blocked.', 'err');
        return;
      }
      if(data && data.applied === false){
        SrvDetail.toast((data.detail || 'The block was recorded, but the firewall did not apply it.'),
          'err');
        return;
      }
      SrvDetail.toast('Blocked ' + ip + '.', 'ok');
    }catch(e){
      SrvDetail.toast('The peer could not be blocked: ' + String(e), 'err');
    }
  }

  /* ---- details drawer ---- */
  function cwndText(c){
    if(c.cwnd == null) return '-';
    if(!c.mss) return c.cwnd + ' segments';
    return c.cwnd + ' segments, ' + fmtBytes(c.cwnd * c.mss);
  }

  function retransText(c){
    if(c.retrans_total == null && c.retrans == null) return '-';
    const now = c.retrans == null ? '?' : c.retrans;
    const total = c.retrans_total == null ? '?' : c.retrans_total;
    let text = now + ' now, ' + total + ' total';
    if(c.bytes_retrans != null) text += ', ' + fmtBytes(c.bytes_retrans) + ' resent';
    return text;
  }

  function rttText(c){
    if(c.rtt_ms == null) return '-';
    let text = Number(c.rtt_ms).toFixed(1) + ' ms';
    const extras = [];
    if(c.min_rtt_ms != null) extras.push('min ' + Number(c.min_rtt_ms).toFixed(1) + ' ms');
    if(c.rto_ms != null) extras.push('timeout ' + Number(c.rto_ms).toFixed(0) + ' ms');
    if(extras.length) text += ' (' + extras.join(', ') + ')';
    return text;
  }

  function forwardRows(forwards){
    if(!forwards || !forwards.length) return [kv('Forward rule', 'None uses this port')];
    return forwards.map(function(rule){
      const paths = (rule.matched || []).map(function(item){ return item.path; }).join(', ');
      const kind = rule.kind === 'tunnel' ? 'Cloudflare tunnel' : 'nginx';
      const state = rule.kind === 'tunnel' ? 'active'
        : (rule.enabled ? 'enabled' : 'stopped');
      let text = kind + ': ' + (rule.domain || rule.name) + ' (' + state + ')';
      if(rule.local_host) text = kind + ': ' + (rule.name || '') + ' to ' +
        rule.local_host + ':' + ((rule.ports || [{}])[0].port || '') + ' (' + state + ')';
      if(paths && paths !== '/') text += ', path ' + paths;
      return kv('Forward rule', text);
    });
  }

  async function showDetails(ctx, c){
    SrvDetail.propsHtml('Connection details',
      '<div class="srvd-muted">Reading the socket and its process...</div>');
    let data = null;
    try{
      const response = await api(actionUrl(ctx, 'detail') + q('key', c.key));
      if(!response) return;
      data = await readJSON(response);
      if(!response.ok || !data){
        SrvDetail.propsHtml('Connection details',
          '<div class="srvd-note err">' +
          esc((data && data.error) || 'This connection could not be read.') + '</div>');
        return;
      }
    }catch(e){
      SrvDetail.propsHtml('Connection details',
        '<div class="srvd-note err">' + esc('This connection could not be read: ' +
        String(e)) + '</div>');
      return;
    }
    const conn = data.connection || {};
    const proc = data.process || {};
    const rows = [
      kv('Protocol', conn.proto),
      kv('Local endpoint', conn.laddr || '-', true),
      kv('Remote endpoint', conn.raddr || '-', true),
      kv('State', conn.status || '-'),
      kv('PID', conn.pid === '' || conn.pid == null ? '-' : conn.pid, true),
      kv('Process', conn.process || '-'),
      kv('Owner', conn.user || '-'),
      kv('Executable path', proc.exe || '-', true),
      kv('Command line', proc.cmd || '-', true),
      kv('Process start', proc.started_h || '-'),
      kv('Seen since', conn.first_seen
        ? (stamp(conn.first_seen) + ' (' + ageLabel(conn.age_s) + ' ago)')
        : '-'),
      kv('Bytes in', conn.bytes_in == null ? '-' : fmtBytes(conn.bytes_in), true),
      kv('Bytes out', conn.bytes_out == null ? '-' : fmtBytes(conn.bytes_out), true),
      kv('Rate in', conn.rate_in == null ? 'sampling' : fmtRate(conn.rate_in), true),
      kv('Rate out', conn.rate_out == null ? 'sampling' : fmtRate(conn.rate_out), true),
      kv('Retransmits', retransText(conn)),
      kv('Round trip time', rttText(conn)),
      kv('Congestion window', cwndText(conn)),
      kv('Send window', conn.snd_wnd == null ? '-' : fmtBytes(conn.snd_wnd)),
      kv('Receive window', conn.rcv_wnd == null ? '-' : fmtBytes(conn.rcv_wnd)),
      kv('Segments out', conn.segs_out == null ? '-' : conn.segs_out, true),
      kv('Segments in', conn.segs_in == null ? '-' : conn.segs_in, true),
      kv('Delivery rate', conn.delivery_bps == null ? '-' : fmtRate(conn.delivery_bps), true)
    ];
    const forwardList = forwardRows(data.forwards);
    rows.push.apply(rows, forwardList);
    const notes = [
      'A socket has no creation time in the kernel. Seen since is when this panel first noticed it.',
      ((data.forwards || []).some(function(rule){ return rule.kind === 'tunnel'; })
        ? 'A Cloudflare tunnel route cannot be paused from here in this release.'
        : '')
    ];
    SrvDetail.props('Connection details', rows, notes);
  }

  /* ---- Tap panel ---- */
  function tapCell(label, text, title){
    return '<div class="srvd-tap-cell"' +
      (title ? ' title="' + escAttr(title) + '"' : '') + '>' +
      '<span>' + esc(label) + '</span><b>' + esc(text == null ? '-' : text) + '</b></div>';
  }

  function tapShell(c){
    return '<div class="srvd-tap" id="net-tap">' +
      '<div class="srvd-tap-head">' +
        '<div>' +
          '<div class="srvd-tap-title">Tap: ' + esc(c.process || 'socket') + '</div>' +
          '<div class="srvd-muted srvd-mono">' + esc(c.laddr || '-') + ' to ' +
            esc(c.raddr || '-') + '</div>' +
        '</div>' +
        '<button class="srvd-btn" type="button" data-tap-close="1">' +
          '<svg class="ic"><use href="#ic-x"/></svg> Close Tap</button>' +
      '</div>' +
      '<div class="srvd-tap-grid" id="net-tap-grid"></div>' +
      '<div class="srvd-muted" id="net-tap-note"></div>' +
    '</div>';
  }

  function tapNote(message){
    const note = el('net-tap-note');
    if(!note) return;
    const text = message ? String(message) : '';
    if(note.textContent === text) return;
    note.textContent = text;
    note.className = text ? 'srvd-note warn' : 'srvd-muted';
  }

  function renderTap(d){
    const grid = el('net-tap-grid');
    if(!grid) return;
    const c = d.connection || {};
    const proc = d.process || {};
    const parts = [];
    parts.push(tapCell('Rate in', rateOrDash(c, 'rate_in')));
    parts.push(tapCell('Rate out', rateOrDash(c, 'rate_out')));
    parts.push(tapCell('Received', c.bytes_in == null ? '-' : fmtBytes(c.bytes_in),
      'Cumulative bytes received on this socket.'));
    parts.push(tapCell('Sent', c.bytes_out == null ? '-' : fmtBytes(c.bytes_out),
      'Cumulative bytes sent on this socket.'));
    parts.push(tapCell('Retransmits', retransText(c)));
    parts.push(tapCell('Round trip', rttText(c)));
    parts.push(tapCell('Congestion window', cwndText(c)));
    parts.push(tapCell('Send window', c.snd_wnd == null ? '-' : fmtBytes(c.snd_wnd)));
    parts.push(tapCell('Receive window', c.rcv_wnd == null ? '-' : fmtBytes(c.rcv_wnd)));
    parts.push(tapCell('Segments out', c.segs_out == null ? '-' : c.segs_out));
    parts.push(tapCell('Segments in', c.segs_in == null ? '-' : c.segs_in));
    parts.push(tapCell('Delivery rate', c.delivery_bps == null ? '-' : fmtRate(c.delivery_bps)));
    parts.push(tapCell('Busy', c.busy_ms == null ? '-' : Number(c.busy_ms / 1000).toFixed(1) + ' s'));
    parts.push(tapCell('Process', (proc.name || c.process || 'unknown') +
      (c.pid === '' || c.pid == null ? '' : ' (' + c.pid + ')')));
    parts.push(tapCell('Seen since', c.first_seen
      ? (stamp(c.first_seen) + ', ' + ageLabel(c.age_s) + ' ago') : '-'));
    grid.innerHTML = parts.join('');
    tapNote(c.status === 'ESTABLISHED' ? ''
      : 'The kernel publishes these counters for established TCP sockets only.');
  }

  function openTap(ctx, s, c){
    s.tapKey = c.key;
    s.tapConn = c;
    const slot = el('net-tap-slot');
    if(!slot) return;
    slot.hidden = false;
    slot.innerHTML = tapShell(c);
    s.rowTimer = stopTimer(s.rowTimer);
    s.tapTimer = stopTimer(s.tapTimer);
    tapTick(ctx);
    s.tapTimer = setInterval(function(){ tapTick(ctx); }, TAP_POLL_MS);
  }

  function closeTap(s, silent){
    if(!s) return;
    s.tapTimer = stopTimer(s.tapTimer);
    s.tapKey = '';
    s.tapConn = null;
    const slot = el('net-tap-slot');
    if(slot){
      slot.hidden = true;
      slot.innerHTML = '';
    }
    if(!silent) setAlert('');
    const ctx = SrvDetail.ctx();
    if(!s.paused){
      pollRows(ctx, true);
      if(!s.rowTimer) startRows(s, ctx);
    }
  }

  async function tapTick(ctx){
    const s = S;
    if(!s || !s.tapKey || s.tapBusy) return;
    s.tapBusy = true;
    try{
      const response = await api(actionUrl(ctx, 'tap') + q('key', s.tapKey));
      if(!response) return;
      const data = await readJSON(response);
      if(S !== s) return;
      if(!response.ok){
        tapNote((data && data.error) || 'This socket could not be read.');
        if(response.status === 404){
          s.tapTimer = stopTimer(s.tapTimer);
          setTimeout(function(){ if(S === s) closeTap(s, true); }, 1200);
        }
        return;
      }
      renderTap(data);
      updateRowFromTap(s, data.connection);
    }catch(e){
      tapNote('This socket could not be read: ' + String(e));
    }finally{
      s.tapBusy = false;
    }
  }

  function updateRowFromTap(s, conn){
    if(!conn) return;
    for(const tr of s.rows.values()){
      if(!tr._conn || tr._conn.key !== conn.key) continue;
      tr._conn = conn;
      setRate(tr, conn, 'in', '');
      setRate(tr, conn, 'out', '');
      setAge(tr, conn);
      return;
    }
  }

  /* ---- shell contract ---- */
  function render(ctx){
    const s = ensure(ctx);
    if(!s.table || !el('net-rows')) build(s);
    syncControls(s);
    loadForwards(ctx, s);
    pollRows(ctx, false);
    startRows(s, ctx);
  }

  function unmount(){
    if(S){
      S.rowTimer = stopTimer(S.rowTimer);
      S.tapTimer = stopTimer(S.tapTimer);
      if(S.filterTimer){ clearTimeout(S.filterTimer); S.filterTimer = null; }
    }
    S = null;
  }

  SrvDetail.register('net', {render: render, unmount: unmount});
})();
