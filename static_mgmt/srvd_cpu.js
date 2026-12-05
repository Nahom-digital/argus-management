/* CPU drill-down: sortable process table, right-click actions and a details
 * drawer. The shell owns the graph and the poll for stats; this file owns the
 * table, the two second process poll, and the kill and priority calls.
 *
 * Permissions are enforced by the server. The checks here only decide whether
 * a menu item looks available, and every call still answers with a clear
 * message when it is refused.
 */
(function(){
  'use strict';

  const POLL_MS = 2000;
  const LEVELS = [
    ['high', 'High priority', 'High'],
    ['mid', 'Normal priority', 'Normal'],
    ['low', 'Low priority', 'Low']
  ];
  const state = {
    rows: [],
    view: [],
    query: '',
    sortKey: 'cpu',
    sortDir: -1,
    actions: null,
    actionNote: '',
    timer: null,
    mounted: false,
    marked: null,
    note: '',
    loaded: false,
    serverKey: ''
  };

  function perms(){ return window.MGMT_PERMS || {}; }
  function canKill(){ return !!perms().proc_kill; }
  function canPriority(){ return !!perms().proc_priority; }
  function isRemote(){ return !!SrvDetail.server(); }

  function base(){
    const server = SrvDetail.server();
    return server
      ? '/api/merge/server/' + encodeURIComponent(server) + '/process'
      : '/api/system/process';
  }
  function listUrl(){
    const server = SrvDetail.server();
    return server
      ? '/api/merge/server/' + encodeURIComponent(server) + '/processes?by=cpu'
      : '/api/system/processes?by=cpu';
  }
  function jsonOpts(method, body){
    return {method: method, headers: {'Content-Type': 'application/json'},
            body: JSON.stringify(body || {})};
  }

  function readJSON(r){
    return r.json().catch(function(){ return {}; });
  }

  /* One place for the "this panel is older" answer: 501 from the proxy, or an
     unsupported flag in the body. Never let it read as a network failure. */
  async function callJSON(url, opts){
    let r;
    try{
      r = await api(url, opts);
    }catch(e){
      return {ok: false, status: 0, error: 'The panel could not be reached.'};
    }
    if(!r) return {ok: false, status: 401, error: 'You are not signed in.'};
    const data = await readJSON(r);
    if(r.status === 501 || (data && data.unsupported)){
      return {ok: false, status: r.status, unsupported: true,
              error: (data && data.error) || 'That panel does not support this action yet.'};
    }
    if(!r.ok){
      return {ok: false, status: r.status,
              error: (data && (data.error || data.detail)) ||
                     ('The request failed (' + r.status + ').')};
    }
    return {ok: true, status: r.status, data: data || {}};
  }

  function num(value){
    // Number(null) is 0, which would paint an unreadable metric as a real
    // zero. Missing data must stay missing.
    if(value === null || value === undefined || value === '') return null;
    const n = Number(value);
    return isNaN(n) ? null : n;
  }
  function levelOf(nice){
    const n = num(nice);
    if(n == null) return 'mid';
    if(n <= -5) return 'high';
    if(n >= 5) return 'low';
    return 'mid';
  }
  function levelLabel(level){
    for(const row of LEVELS){ if(row[0] === level) return row[2]; }
    return 'Normal';
  }
  function ruleFor(exe){
    if(!exe || !state.actions || !Array.isArray(state.actions.rules)) return null;
    for(const rule of state.actions.rules){
      if(rule && rule.match_exe === exe) return rule;
    }
    return null;
  }
  function protectedPid(pid){
    if(pid == null) return true;
    if(Number(pid) <= 1) return true;
    const list = (state.actions && state.actions.protected) || [];
    return list.indexOf(Number(pid)) >= 0;
  }

  function rowSort(a, b){
    const key = state.sortKey;
    let left, right;
    if(key === 'name' || key === 'user'){
      left = String(a[key] || '').toLowerCase();
      right = String(b[key] || '').toLowerCase();
      return left.localeCompare(right) * state.sortDir;
    }
    left = num(a[key]);
    right = num(b[key]);
    if(left == null && right == null) return 0;
    if(left == null) return 1;
    if(right == null) return -1;
    return (left-right) * state.sortDir;
  }

  function filtered(){
    const q = state.query.trim().toLowerCase();
    let list = state.rows.slice();
    if(q){
      list = list.filter(function(p){
        return String(p.name || '').toLowerCase().indexOf(q) >= 0 ||
               String(p.user || '').toLowerCase().indexOf(q) >= 0 ||
               String(p.cmd || '').toLowerCase().indexOf(q) >= 0 ||
               String(p.exe || '').toLowerCase().indexOf(q) >= 0 ||
               String(p.pid) === q;
      });
    }
    list.sort(rowSort);
    return list;
  }

  function sortIndicator(){
    const heads = document.querySelectorAll('#srvd-content .cpu-table th[data-sort]');
    heads.forEach(function(th){
      const active = th.dataset.sort === state.sortKey;
      if(!active){
        th.removeAttribute('aria-sort');
        return;
      }
      th.setAttribute('aria-sort', state.sortDir > 0 ? 'ascending' : 'descending');
    });
  }

  function priorityCell(p){
    const level = levelOf(p.nice);
    const nice = p.nice == null ? 'nice -' : 'nice ' + p.nice;
    const saved = ruleFor(p.exe);
    return '<div class="cpu-prio">' +
      '<span class="srvd-pill ' + level + '">' + esc(levelLabel(level)) + '</span>' +
      '<span class="cpu-prio-sub">' + esc(nice) +
        (saved ? '<span class="srvd-badge info" title="A saved rule keeps this level after the program restarts">saved</span>' : '') +
      '</span></div>';
  }

  function rowHtml(p, index){
    const cpu = num(p.cpu);
    const mem = num(p.mem);
    const cmd = p.cmd || p.exe || '';
    return '<tr data-idx="' + index + '" data-pid="' + escAttr(p.pid) + '" tabindex="0">' +
      '<td class="cpu-cell-name"><span class="cpu-name">' + esc(p.name || '-') + '</span>' +
        '<span class="cpu-sub"><span class="cpu-sub-user">' + esc(p.user || '') + ' </span>' +
        esc(cmd) + '</span></td>' +
      '<td class="cpu-col-user">' + esc(p.user || '-') + '</td>' +
      '<td class="cpu-num srvd-mono">' + (cpu == null ? '-' : cpu.toFixed(1) + '%') + '</td>' +
      '<td class="cpu-num srvd-mono">' + (mem == null ? '-' : mem.toFixed(1) + '%') + '</td>' +
      '<td class="cpu-col-prio">' + priorityCell(p) + '</td>' +
      '<td class="cpu-num srvd-mono cpu-col-pid">' + esc(String(p.pid == null ? '-' : p.pid)) + '</td>' +
    '</tr>';
  }

  function paint(){
    if(!state.mounted) return;
    if(state.marked){ state.marked.classList.remove('menu'); state.marked = null; }
    state.view = filtered();
    const body = $('cpu-rows');
    if(body){
      body.innerHTML = state.view.length
        ? state.view.map(rowHtml).join('')
        : '<tr><td class="cpu-empty" colspan="6">' +
          esc(state.rows.length || state.loaded
            ? (state.query ? 'No process matches that search.' : 'No process data was returned.')
            : 'Loading processes...') +
          '</td></tr>';
    }
    const count = $('cpu-count');
    if(count){
      count.textContent = state.query
        ? state.view.length + ' of ' + state.rows.length + ' shown'
        : state.rows.length + ' processes';
    }
    sortIndicator();
    noteText(state.note, false);
  }

  function noteText(text, isError){
    const el = $('cpu-note');
    if(!el) return;
    el.textContent = text || '';
    el.className = 'srvd-note' + (text ? (isError ? ' err' : ' warn') : '');
    el.hidden = !text;
  }

  function actionNote(){
    if(!state.actions && (canKill() || canPriority())){
      return state.actionNote || 'Process actions are not available for this server.';
    }
    return '';
  }

  function paintActionNote(){
    // A failed list read is the more useful message, so it wins.
    if(state.note){
      noteText(state.note, true);
      return;
    }
    const warn = actionNote();
    if(warn){
      noteText(warn, true);
      return;
    }
    noteText('', false);
  }

  function renderShell(){
    SrvDetail.render(
      '<div class="srvd-toolbar">' +
        '<div class="srvd-toolbar-left">' +
          '<input class="srvd-search" id="cpu-search" type="search" autocomplete="off" ' +
            'placeholder="Search process, user, command or pid" ' +
            'aria-label="Search processes">' +
        '</div>' +
        '<div class="srvd-toolbar-right">' +
          '<span class="srvd-muted" id="cpu-count"></span>' +
          '<button class="srvd-btn" id="cpu-refresh" type="button">' +
            '<svg class="ic" aria-hidden="true"><use href="#ic-refresh-cw"/></svg><span>Refresh</span>' +
          '</button>' +
        '</div>' +
      '</div>' +
      '<div class="srvd-table-wrap">' +
        '<table class="cpu-table">' +
          '<thead><tr>' +
            '<th scope="col" data-sort="name">Process</th>' +
            '<th scope="col" data-sort="user" class="cpu-col-user">User</th>' +
            '<th scope="col" data-sort="cpu" class="cpu-num">CPU</th>' +
            '<th scope="col" data-sort="mem" class="cpu-num">Memory</th>' +
            '<th scope="col" data-sort="nice" class="cpu-col-prio">Priority</th>' +
            '<th scope="col" data-sort="pid" class="cpu-num cpu-col-pid">PID</th>' +
          '</tr></thead>' +
          '<tbody id="cpu-rows"></tbody>' +
        '</table>' +
      '</div>' +
      '<div class="srvd-note" id="cpu-note" hidden></div>' +
      '<p class="srvd-muted cpu-hint">Right-click or tap a process for details, kill and priority. ' +
        'The panel lists the 25 busiest processes. CPU and memory are a share of the whole machine.</p>'
    );
  }

  function bindShell(){
    const search = $('cpu-search');
    if(search){
      search.value = state.query;
      search.addEventListener('input', function(){
        state.query = search.value || '';
        paint();
      });
    }
    const refresh = $('cpu-refresh');
    if(refresh) refresh.addEventListener('click', function(){ refreshTable(); });
    const table = document.querySelector('#srvd-content .cpu-table');
    if(!table) return;
    const head = table.querySelector('thead');
    if(head){
      head.addEventListener('click', function(ev){
        const th = ev.target.closest('th[data-sort]');
        if(!th) return;
        const key = th.dataset.sort;
        if(state.sortKey === key){
          state.sortDir = -state.sortDir;
        }else{
          state.sortKey = key;
          // CPU and memory read best with the busiest first. Name, user, pid
          // and nice read best ascending, because a lower nice is a higher
          // priority and that is the order people expect to see.
          state.sortDir = (key === 'cpu' || key === 'mem') ? -1 : 1;
        }
        paint();
      });
    }
    const body = table.querySelector('tbody');
    if(!body) return;
    body.addEventListener('contextmenu', function(ev){
      const tr = ev.target.closest('tr[data-idx]');
      if(!tr) return;
      ev.preventDefault();
      ev.stopPropagation();
      const row = state.view[Number(tr.dataset.idx)];
      if(row) openRowMenu(ev.clientX, ev.clientY, row, tr);
    });
    if(window.matchMedia && window.matchMedia('(pointer: coarse)').matches){
      // A phone or tablet has no right mouse button. A tap opens the same menu
      // at the tap point instead of leaving Details and actions unreachable.
      body.addEventListener('click', function(ev){
        if(ev.target.closest('button,a,input,select,textarea')) return;
        const tr = ev.target.closest('tr[data-idx]');
        if(!tr) return;
        const row = state.view[Number(tr.dataset.idx)];
        if(row) openRowMenu(ev.clientX, ev.clientY, row, tr);
      });
    }
    body.addEventListener('keydown', function(ev){
      const tr = ev.target.closest('tr[data-idx]');
      if(!tr) return;
      const row = state.view[Number(tr.dataset.idx)];
      if(!row) return;
      if(ev.key === 'Enter'){
        ev.preventDefault();
        showDetails(row);
      }else if(ev.key === 'ContextMenu' || (ev.key === 'F10' && ev.shiftKey)){
        ev.preventDefault();
        const rect = tr.getBoundingClientRect();
        openRowMenu(rect.left + 24, rect.top + rect.height, row, tr);
      }
    });
  }

  async function refreshTable(){
    if(!state.mounted) return;
    try{
      const r = await api(listUrl());
      if(!r) return;
      const d = await readJSON(r);
      if(!state.mounted) return;
      if(!r.ok){
        state.note = d.error || d.detail || 'The process list could not be read.';
        noteText(state.note, true);
        return;
      }
      state.rows = Array.isArray(d.processes) ? d.processes : [];
      state.loaded = true;
      state.note = '';
      paint();
      paintActionNote();
    }catch(e){
      if(!state.mounted) return;
      state.note = 'The process list could not be read.';
      noteText(state.note, true);
    }
  }

  async function loadActions(){
    const res = await callJSON(base() + '/priority', {method: 'GET'});
    if(!state.mounted) return;
    if(!res.ok){
      state.actions = null;
      state.actionNote = res.unsupported
        ? res.error
        : 'Process actions are not available' + (isRemote() ? ' on that server.' : '.');
    }else{
      const d = res.data || {};
      state.actions = {
        rules: Array.isArray(d.rules) ? d.rules : [],
        protected: Array.isArray(d.protected) ? d.protected : [],
        levels: d.levels || {}
      };
      state.actionNote = '';
    }
    paint();
    paintActionNote();
  }

  function startPoll(){
    stopPoll();
    state.timer = setInterval(refreshTable, POLL_MS);
  }
  function stopPoll(){
    if(state.timer){ clearInterval(state.timer); state.timer = null; }
  }

  async function openRowMenu(x, y, row, tr){
    if(state.marked) state.marked.classList.remove('menu');
    state.marked = tr || null;
    if(state.marked) state.marked.classList.add('menu');
    // The list row carries the executable path, but the saved rule is keyed on
    // the realpath the server resolved. When the cheap exact match misses, ask
    // for this one pid so the rule state and the current nice are exact.
    let live = null;
    if(!ruleFor(row.exe) && row.pid != null){
      const res = await callJSON(
        base() + '/priority?pid=' + encodeURIComponent(row.pid), {method: 'GET'});
      if(res.ok) live = res.data || {};
    }
    const saved = ruleFor(row.exe) ||
      (live && Array.isArray(live.rules) && live.rules.length ? live.rules[0] : null);
    const level = levelOf(live && live.nice != null ? live.nice : row.nice);
    const ready = !!state.actions;
    const items = [
      {label: 'Details', icon: 'ic-info', action: function(){ showDetails(row); }},
      {sep: true},
      {
        label: protectedPid(row.pid) ? 'Kill process (protected)' : 'Kill process',
        icon: 'ic-x',
        danger: true,
        disabled: !canKill() || !ready || protectedPid(row.pid),
        action: function(){ killProcess(row); }
      },
      {sep: true}
    ];
    LEVELS.forEach(function(entry){
      items.push({
        label: entry[1] + (level === entry[0] ? ' (current)' : ''),
        icon: 'ic-gauge',
        disabled: !canPriority() || !ready || protectedPid(row.pid),
        action: function(){ setPriority(row, entry[0]); }
      });
    });
    if(saved){
      items.push({sep: true});
      items.push({
        label: 'Remove saved priority',
        icon: 'ic-trash-2',
        danger: true,
        disabled: !canPriority(),
        action: function(){ removeRule(saved, row); }
      });
    }
    SrvDetail.menu({
      clientX: x, clientY: y,
      preventDefault: function(){}, stopPropagation: function(){}
    }, items);
  }

  async function killProcess(row){
    const name = row.name || 'that process';
    const user = row.user || 'an unknown user';
    const ok = await SrvDetail.confirm(
      'Kill process',
      'Stop ' + name + ' (pid ' + row.pid + ') owned by ' + user + '? ' +
      'It gets SIGTERM, then SIGKILL after 3 seconds if it is still running. ' +
      'Unsaved work in that program is lost.',
      {okText: 'Kill process', danger: true});
    if(!ok) return;
    const res = await callJSON(base() + '/kill', jsonOpts('POST',
      {pid: row.pid, confirm: name, start: row.start}));
    if(!res.ok){
      SrvDetail.toast(res.error, 'err');
      return;
    }
    const forced = (res.data && res.data.forced) || [];
    SrvDetail.toast('Stopped ' + name + ' (pid ' + row.pid + ')' +
      (forced.length ? ' with SIGKILL.' : '.'), 'ok');
    refreshTable();
  }

  async function setPriority(row, level){
    const res = await callJSON(base() + '/priority', jsonOpts('POST',
      {pid: row.pid, level: level, persist: true}));
    if(!res.ok){
      SrvDetail.toast(res.error, 'err');
      return;
    }
    const d = res.data || {};
    if(d.warning){
      SrvDetail.toast(d.warning, 'info');
    }else{
      SrvDetail.toast(levelLabel(level) + ' priority for ' + (row.name || 'pid ' + row.pid) +
        ' (pid ' + row.pid + '), nice ' + d.nice + '. Saved for restarts.', 'ok');
    }
    await loadActions();
    refreshTable();
  }

  async function removeRule(rule, row){
    const res = await callJSON(base() + '/priority/' + encodeURIComponent(rule.id),
      {method: 'DELETE'});
    if(!res.ok){
      SrvDetail.toast(res.error, 'err');
      return;
    }
    SrvDetail.toast('Saved priority removed. ' + (row.name || 'The process') +
      ' keeps its current nice until it restarts.', 'info');
    await loadActions();
    refreshTable();
  }

  function fmtShare(value){
    const n = num(value);
    return n == null ? '-' : n.toFixed(1) + '%';
  }
  function connectionsHtml(d){
    if(d.connections_visible === false){
      return esc('Not shown: reading sockets needs the network permission.');
    }
    if(d.connections_error){
      return esc('The socket table could not be read: ' + d.connections_error);
    }
    const list = Array.isArray(d.connections) ? d.connections : [];
    if(!list.length) return esc('No sockets are owned by this process.');
    return '<span class="cpu-conns">' + list.map(function(c){
      const bytes = (c.bytes_in != null || c.bytes_out != null)
        ? ' in ' + fmtBytes(c.bytes_in) + ' out ' + fmtBytes(c.bytes_out)
        : '';
      return '<span class="cpu-conn">' +
        '<span class="srvd-mono">' + esc(c.proto || '-') + '</span> ' +
        '<span class="srvd-mono">' + esc(c.laddr || '-') + '</span> to ' +
        '<span class="srvd-mono">' + esc(c.raddr || '*') + '</span> ' +
        '<span class="srvd-badge">' + esc(c.status || '-') + '</span>' +
        (bytes ? '<span class="srvd-muted">' + esc(bytes) + '</span>' : '') +
        '</span>';
    }).join('') + '</span>';
  }

  function powerRows(d){
    const power = d.power || {};
    const watts = num(power.package_watts);
    const estimate = num(power.estimate_watts);
    const rows = [];
    rows.push(['Package power', watts == null
      ? 'No package reading available'
      : watts.toFixed(2) + ' W measured' + (power.source ? ' (' + power.source + ')' : '')]);
    rows.push(['This process', estimate == null
      ? 'No estimate available'
      : 'about ' + estimate.toFixed(2) + ' W, estimated from its CPU share']);
    return rows;
  }

  async function showDetails(row){
    SrvDetail.props('Process details', [['Reading', 'One moment...']]);
    const res = await callJSON(base() + '/detail?pid=' + encodeURIComponent(row.pid),
      {method: 'GET'});
    if(!res.ok){
      SrvDetail.props('Process details', [['Could not read that process', res.error]]);
      return;
    }
    const d = res.data || {};
    const title = (d.name || row.name || 'Process') + ' (pid ' + (d.pid == null ? row.pid : d.pid) + ')';
    const saved = (d.rules && d.rules.length)
      ? d.rules.map(function(rule){
          return levelLabel(rule.level) + ' (nice ' + rule.nice + ', rule ' + rule.id + ')';
        }).join(', ')
      : 'None';
    const power = powerRows(d);
    const rows = [
      ['Name', d.name || '-'],
      ['PID', d.pid == null ? '-' : d.pid, {mono: true}],
      ['User', d.user || '-'],
      ['Executable', d.exe || '-', {mono: true}],
      ['Command line', d.cmd || '-', {mono: true}],
      ['Parent PID', d.ppid == null ? '-' : d.ppid, {mono: true}],
      ['State', d.state || '-'],
      ['Threads', d.threads == null ? '-' : d.threads],
      ['Started', d.started_h || '-'],
      ['CPU share', num(d.cpu_machine) == null ? '-'
        : fmtShare(d.cpu_machine) + ' of the whole machine'],
      ['Memory share', fmtShare(d.mem)],
      ['Resident (RSS)', d.rss == null ? '-' : fmtBytes(d.rss)],
      ['Proportional (PSS)', d.pss == null ? '-' : fmtBytes(d.pss)],
      ['Priority', (d.nice == null ? 'nice -' : 'nice ' + d.nice) + ', ' +
        levelLabel(d.nice_level || levelOf(d.nice))],
      ['Saved rule', saved],
      // The value is plain text or pre-escaped html. props() escapes a plain
      // value itself, so only the socket list is escaped here.
      ['Network connections', d.connections_visible === false
        ? 'Not shown: reading sockets needs the network permission.'
        : d.connections_error
          ? 'The socket table could not be read: ' + d.connections_error
          : {html: connectionsHtml(d)}],
      [power[0][0], power[0][1]],
      [power[1][0], power[1][1]]
    ].map(function(entry){
      const value = entry[1];
      if(value && typeof value === 'object' && value.html != null){
        return {label: entry[0], html: value.html};
      }
      return {label: entry[0], value: value, mono: !!(entry[2] && entry[2].mono)};
    });
    const notes = [
      'Power: the package value, when present, is measured from the CPU energy counter (RAPL). ' +
      'Linux does not expose watts per process, so the per process number is an estimate: ' +
      'package watts times this process CPU share of the whole machine.'
    ];
    SrvDetail.props(title, rows, notes);
  }

  function render(){
    // The query and the sort belong to one server. Opening another server must
    // not filter its process list with the previous search.
    const key = SrvDetail.server() || 'local';
    if(state.serverKey !== key){
      state.serverKey = key;
      state.query = '';
      state.rows = [];
      state.view = [];
      state.loaded = false;
      state.sortKey = 'cpu';
      state.sortDir = -1;
    }
    state.mounted = true;
    renderShell();
    bindShell();
    paint();
    refreshTable();
    loadActions();
    startPoll();
  }

  function unmount(){
    state.mounted = false;
    stopPoll();
    state.marked = null;
    state.rows = [];
    state.view = [];
    state.loaded = false;
    state.actions = null;
    state.note = '';
    state.actionNote = '';
  }

  SrvDetail.register('cpu', {render: render, unmount: unmount});
})();
