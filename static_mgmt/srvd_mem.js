/* Memory detail: the process table, its right-click actions and the memory map
 * drawer. The shared shell owns the graph header, the menu and the drawer, so
 * this file only builds the body and keeps it fresh.
 *
 * The table polls every two seconds, because the process list costs a full
 * enumeration on the server. The timer is cleared in unmount so a closed
 * window cannot keep asking.
 */
(function(){
  if(!window.SrvDetail) return;

  const POLL_MS = 2000;
  const CACHE_MS = 15000;
  const MAX_DRAWER_PATHS = 40;
  const MAX_DRAWER_REGIONS = 40;
  const state = {rows: [], sort: 'mem', dir: -1, query: '', loaded: false, failed: false};
  const mapCache = new Map();
  let timer = null;
  let generation = 0;
  let busy = false;
  let lastSignature = '';

  function shell(){ return window.SrvDetail; }
  function isOpen(){
    const c = shell().ctx();
    return !!c && c.kind === 'mem';
  }
  function serverId(){ return shell().server(); }
  function serverKey(){ return serverId() || 'local'; }

  function num(value){
    if(value == null || value === '') return null;
    const n = Number(value);
    return isFinite(n) ? n : null;
  }
  function bytes(value){
    const n = num(value);
    return n == null ? '-' : fmtBytes(n);
  }
  function kbBytes(value){
    const n = num(value);
    return n == null ? '-' : fmtBytes(n * 1024);
  }

  function listUrl(){
    const srv = serverId();
    return srv
      ? '/api/merge/server/' + encodeURIComponent(srv) + '/processes?by=mem'
      : '/api/system/processes?by=mem';
  }
  function mapsUrl(pid){
    const srv = serverId();
    const query = '?pid=' + encodeURIComponent(pid);
    return srv
      ? '/api/merge/server/' + encodeURIComponent(srv) + '/process/maps' + query
      : '/api/system/process/maps' + query;
  }
  function killUrl(){
    const srv = serverId();
    return srv
      ? '/api/merge/server/' + encodeURIComponent(srv) + '/process/kill-tree'
      : '/api/system/process/kill-tree';
  }

  /* ---- the panel skeleton ---- */
  function panelHtml(){
    return '' +
      '<div class="srvd-toolbar mem-toolbar">' +
        '<div class="srvd-toolbar-left">' +
          '<input class="srvd-search" id="mem-search" type="search" autocomplete="off" ' +
            'placeholder="Search process, user, command" aria-label="Search processes">' +
          '<span class="srvd-muted mem-count" id="mem-count">Sampling...</span>' +
        '</div>' +
        '<div class="srvd-toolbar-right">' +
          '<span class="srvd-muted mem-hint">Right-click or tap a process for actions</span>' +
        '</div>' +
      '</div>' +
      '<div class="srvd-table-wrap">' +
        '<table class="mem-table">' +
          '<thead><tr>' +
            '<th scope="col" tabindex="0" data-mem-sort="name">Process</th>' +
            '<th scope="col" tabindex="0" data-mem-sort="user">User</th>' +
            '<th scope="col" tabindex="0" data-mem-sort="mem" class="mem-num">Memory</th>' +
            '<th scope="col" tabindex="0" data-mem-sort="cpu" class="mem-num">CPU</th>' +
            '<th scope="col" tabindex="0" data-mem-sort="pid" class="mem-num">PID</th>' +
            '<th scope="col" tabindex="0" data-mem-sort="nice" class="mem-num">Priority</th>' +
          '</tr></thead>' +
          '<tbody id="mem-rows">' +
            '<tr><td colspan="6" class="mem-empty">Sampling processes...</td></tr>' +
          '</tbody>' +
        '</table>' +
      '</div>' +
      '<div class="srvd-note err" id="mem-note" hidden></div>';
  }

  /* Returns true when the skeleton had to be built, which means this is a new
     window (or a new server) and the view state starts clean. */
  function ensurePanel(){
    const el = shell().content();
    if(!el) return false;
    if(el.querySelector('#mem-rows')) return false;
    shell().render(panelHtml());
    state.rows = [];
    state.query = '';
    state.sort = 'mem';
    state.dir = -1;
    state.loaded = false;
    state.failed = false;
    lastSignature = '';
    mapCache.clear();
    return true;
  }

  function bind(el){
    if(!el) return;
    if(!el._memBound){
      el._memBound = true;
      el.addEventListener('input', onInput);
      el.addEventListener('click', onClick);
      el.addEventListener('contextmenu', onContextMenu);
      if(window.matchMedia && window.matchMedia('(pointer: coarse)').matches){
        // A tap on a row opens the same action menu as a right click.
        el.addEventListener('click', onContextMenu);
      }
      el.addEventListener('keydown', onKeyDown);
    }
    syncSortHeaders();
  }

  function syncSortHeaders(){
    const el = shell().content();
    if(!el) return;
    Array.prototype.forEach.call(el.querySelectorAll('th[data-mem-sort]'), function(th){
      const active = th.getAttribute('data-mem-sort') === state.sort;
      th.setAttribute('aria-sort',
        active ? (state.dir > 0 ? 'ascending' : 'descending') : 'none');
    });
  }

  function onInput(ev){
    const target = ev.target;
    if(!target || target.id !== 'mem-search') return;
    state.query = target.value || '';
    renderRows();
  }

  function onClick(ev){
    const node = ev.target instanceof Element ? ev.target : null;
    if(!node) return;
    const th = node.closest('th[data-mem-sort]');
    if(!th) return;
    applySort(th.getAttribute('data-mem-sort'));
  }

  function onKeyDown(ev){
    if(ev.key !== 'Enter' && ev.key !== ' ') return;
    const node = ev.target instanceof Element ? ev.target : null;
    if(!node) return;
    const th = node.closest('th[data-mem-sort]');
    if(!th) return;
    ev.preventDefault();
    applySort(th.getAttribute('data-mem-sort'));
  }

  function applySort(key){
    if(key === state.sort){
      state.dir = state.dir > 0 ? -1 : 1;
    }else{
      state.sort = key;
      state.dir = (key === 'name' || key === 'user') ? 1 : -1;
    }
    syncSortHeaders();
    renderRows();
  }

  /* ---- rows ---- */
  function sortValue(row, key){
    if(key === 'name' || key === 'user'){
      return String(row[key] || '').toLowerCase();
    }
    const n = num(row[key]);
    return n == null ? null : n;
  }

  function compare(a, b){
    const left = sortValue(a, state.sort);
    const right = sortValue(b, state.sort);
    const leftEmpty = left === null || left === '';
    const rightEmpty = right === null || right === '';
    // A missing value sorts last in both directions: an unknown priority is
    // not the highest one.
    if(leftEmpty !== rightEmpty) return leftEmpty ? 1 : -1;
    if(leftEmpty) return 0;
    if(left < right) return -1 * state.dir;
    if(left > right) return 1 * state.dir;
    return 0;
  }

  function visibleRows(){
    const query = state.query.trim().toLowerCase();
    let rows = Array.isArray(state.rows) ? state.rows : [];
    if(query){
      rows = rows.filter(function(row){
        const hay = [row.name, row.user, row.cmd, row.pid].join(' ').toLowerCase();
        return hay.indexOf(query) >= 0;
      });
    }
    return rows.slice().sort(compare);
  }

  function priorityHtml(value){
    const nice = num(value);
    if(nice == null) return '<span class="mem-none">-</span>';
    const level = nice <= -5 ? 'high' : (nice >= 5 ? 'low' : 'mid');
    const label = {high:'High', mid:'Normal', low:'Low'}[level];
    return '<span class="srvd-pill ' + level + '" title="nice ' +
      escAttr(nice) + '">' + label + '</span>';
  }

  function rowHtml(row){
    const name = row.name || '(unknown)';
    const cmd = String(row.cmd || '');
    const mem = num(row.mem);
    const cpu = num(row.cpu);
    const rss = num(row.rss);
    const memCell = mem == null
      ? '<span class="mem-none">-</span>'
      : '<b>' + mem.toFixed(1) + '%</b>';
    const memSub = rss == null ? '' :
      '<span class="mem-sub">' + esc(fmtBytes(rss)) + '</span>';
    const cmdHtml = cmd
      ? '<span class="mem-cmd" title="' + escAttr(cmd) + '">' + esc(cmd) + '</span>'
      : '';
    return '<tr data-pid="' + escAttr(row.pid) + '">' +
      '<td class="mem-proc">' +
        '<span class="mem-name">' + esc(name) + '</span>' + cmdHtml +
      '</td>' +
      '<td class="mem-user">' + esc(row.user || '-') + '</td>' +
      '<td class="mem-num mem-mem">' + memCell + memSub + '</td>' +
      '<td class="mem-num mem-cpu">' +
        (cpu == null ? '<span class="mem-none">-</span>' : cpu.toFixed(1) + '%') +
      '</td>' +
      '<td class="mem-num mem-pid srvd-mono">' + esc(row.pid) + '</td>' +
      '<td class="mem-num mem-priority">' + priorityHtml(row.nice) + '</td>' +
    '</tr>';
  }

  function renderRows(){
    const body = document.getElementById('mem-rows');
    if(!body) return;
    const rows = visibleRows();
    const count = document.getElementById('mem-count');
    if(count){
      const total = Array.isArray(state.rows) ? state.rows.length : 0;
      count.textContent = state.query.trim()
        ? rows.length + ' of ' + total + ' processes'
        : total + (total === 1 ? ' process' : ' processes');
    }
    if(!rows.length){
      let text = 'No processes reported.';
      if(!state.loaded) text = 'Sampling processes...';
      else if(state.failed) text = 'The process list is not available.';
      else if(state.query.trim()) text = 'No process matches that search.';
      const placeholder = '<tr><td colspan="6" class="mem-empty">' +
        esc(text) + '</td></tr>';
      if(placeholder !== lastSignature){
        lastSignature = placeholder;
        body.innerHTML = placeholder;
      }
      return;
    }
    const html = rows.map(rowHtml).join('');
    // Repaint only when something actually changed, so a poll cannot wipe a
    // selection or flicker a stable table.
    if(html === lastSignature) return;
    lastSignature = html;
    body.innerHTML = html;
  }

  function showNote(text){
    const el = document.getElementById('mem-note');
    if(!el) return;
    el.textContent = text || '';
    el.hidden = !text;
  }

  async function loadRows(){
    if(busy) return;
    busy = true;
    const mine = generation;
    try{
      const r = await api(listUrl());
      if(!r) return;
      let data = {};
      try{ data = await r.json(); }catch(e){ data = {}; }
      if(mine !== generation || !isOpen()) return;
      state.loaded = true;
      if(!r.ok){
        // Keep the last good rows: a short network failure must not blank a
        // table somebody is reading. The note says what happened.
        state.failed = true;
        renderRows();
        showNote(data.error || data.detail || 'The process list could not be read.');
        return;
      }
      state.failed = false;
      showNote('');
      state.rows = Array.isArray(data.processes) ? data.processes : [];
      renderRows();
    }catch(e){
      if(mine !== generation) return;
      state.loaded = true;
      state.failed = true;
      renderRows();
      showNote('The process list could not be read.');
    }finally{
      busy = false;
    }
  }

  function stopTimer(){
    if(timer){ clearInterval(timer); timer = null; }
  }
  function startTimer(){
    stopTimer();
    timer = setInterval(function(){
      if(!isOpen()){ stopTimer(); return; }
      loadRows();
    }, POLL_MS);
  }

  /* ---- right-click menu ---- */
  function canKill(){
    return !!(window.MGMT_PERMS && window.MGMT_PERMS.proc_kill);
  }

  function onContextMenu(ev){
    if(!isOpen()) return;
    const node = ev.target instanceof Element ? ev.target : null;
    if(!node) return;
    const tr = node.closest('tr[data-pid]');
    if(!tr) return;
    const pid = tr.getAttribute('data-pid');
    const proc = (state.rows || []).find(function(row){
      return String(row.pid) === pid;
    });
    if(!proc) return;
    ev.preventDefault();
    ev.stopPropagation();
    const allowed = canKill();
    shell().menu(ev, [
      {label:'Details', icon:'ic-info', action:function(){ openDetails(proc); }},
      {sep:true},
      {
        label: allowed ? 'Kill the whole software'
                       : 'Kill the whole software (permission needed)',
        icon:'ic-trash-2',
        danger:true,
        disabled:!allowed,
        action:function(){ killTree(proc); }
      }
    ]);
  }

  /* ---- memory map, cached briefly so the drawer and the kill dialog share
     one read ---- */
  async function fetchMaps(pid){
    const key = serverKey() + ':' + String(pid);
    const hit = mapCache.get(key);
    if(hit && (Date.now() - hit.at) < CACHE_MS) return {ok:true, data:hit.data};
    try{
      const r = await api(mapsUrl(pid));
      if(!r) return {ok:false, error:'Not signed in.'};
      let data = {};
      try{ data = await r.json(); }catch(e){ data = {}; }
      if(!r.ok){
        const gone = r.status === 404 ||
          /no longer running/i.test(String(data.error || ''));
        return {
          ok:false,
          gone:gone,
          error:data.error || (gone ? 'That process is no longer running.'
                                    : 'The memory map could not be read.')
        };
      }
      mapCache.set(key, {at:Date.now(), data:data});
      return {ok:true, data:data};
    }catch(e){
      return {ok:false, error:'The memory map could not be read.'};
    }
  }

  function propRow(label, value, mono){
    const shown = value == null || value === '' ? '-' : String(value);
    return '<div class="fb-props-row"><span>' + esc(label) + '</span>' +
      '<b' + (mono ? ' class="srvd-mono"' : '') + '>' + esc(shown) + '</b></div>';
  }

  function totalsHtml(data){
    const pss = num(data.pss);
    const rss = num(data.rss);
    const uss = num(data.uss);
    const swap = num(data.swap);
    return '<div class="mem-headline">' +
      '<span class="mem-head-label">Total memory used (PSS)</span>' +
      '<b class="mem-head-value">' + esc(pss == null ? '-' : fmtBytes(pss)) + '</b>' +
      '<div class="mem-totals">' +
        '<div class="mem-total"><span>Resident (RSS)</span><b>' + esc(bytes(rss)) + '</b></div>' +
        '<div class="mem-total"><span>Unique (USS)</span><b>' + esc(bytes(uss)) + '</b></div>' +
        '<div class="mem-total"><span>Swap</span><b>' + esc(bytes(swap)) + '</b></div>' +
      '</div>' +
    '</div>';
  }

  function mapsTableHtml(data){
    const rows = Array.isArray(data.by_path) ? data.by_path : [];
    if(!rows.length){
      return '<div class="srvd-muted">The memory map for this process is not readable.</div>';
    }
    const shown = rows.slice(0, MAX_DRAWER_PATHS);
    const body = shown.map(function(row){
      const path = String(row.path || '');
      return '<tr>' +
        '<td class="mem-maps-path" title="' + escAttr(path) + '">' + esc(path) + '</td>' +
        '<td class="mem-num">' + esc(row.regions == null ? '-' : row.regions) + '</td>' +
        '<td class="mem-num">' + esc(kbBytes(row.kb)) + '</td>' +
        '<td class="mem-num">' + esc(kbBytes(row.private_kb)) + '</td>' +
      '</tr>';
    }).join('');
    return '<div class="mem-maps-wrap">' +
      '<table class="mem-maps">' +
        '<thead><tr>' +
          '<th scope="col">Mapping</th>' +
          '<th scope="col" class="mem-num">Regions</th>' +
          '<th scope="col" class="mem-num">Size</th>' +
          '<th scope="col" class="mem-num">Private</th>' +
        '</tr></thead>' +
        '<tbody>' + body + '</tbody>' +
      '</table>' +
    '</div>' +
    '<div class="srvd-muted mem-source">Private is the part of a mapping that is ' +
      'not shared with another process.</div>';
  }

  function regionsTableHtml(data){
    const rows = Array.isArray(data.regions) ? data.regions : [];
    if(!rows.length) return '';
    const shown = rows.slice(0, MAX_DRAWER_REGIONS);
    const body = shown.map(function(row){
      const path = String(row.path || '');
      return '<tr>' +
        '<td class="srvd-mono">' + esc(row.range || '') + '</td>' +
        '<td class="srvd-mono">' + esc(row.perms || '') + '</td>' +
        '<td class="mem-maps-path" title="' + escAttr(path) + '">' + esc(path) + '</td>' +
        '<td class="mem-num">' + esc(kbBytes(row.kb)) + '</td>' +
      '</tr>';
    }).join('');
    const total = data.region_count == null ? shown.length : data.region_count;
    return '<div class="mem-maps-wrap">' +
      '<table class="mem-maps mem-regions">' +
        '<thead><tr>' +
          '<th scope="col">Address range</th>' +
          '<th scope="col">Perm</th>' +
          '<th scope="col">Mapping</th>' +
          '<th scope="col" class="mem-num">Size</th>' +
        '</tr></thead>' +
        '<tbody>' + body + '</tbody>' +
      '</table>' +
    '</div>' +
    '<div class="srvd-muted mem-source">Showing the first ' + shown.length + ' of ' +
      esc(total) + ' mapped regions. The totals above cover every region.</div>';
  }

  function detailsHtml(data){
    const children = num(data.children);
    const source = data.totals_source === 'smaps_rollup'
      ? 'Totals come from the kernel rollup file (smaps_rollup). PSS charges a shared page only once per process.'
      : 'The kernel rollup file could not be read, so these totals come from psutil.';
    const regionCount = num(data.region_count);
    return totalsHtml(data) +
      '<div class="srvd-section-title">Process</div>' +
      '<div class="fb-props-table">' +
        propRow('PID', data.pid, true) +
        propRow('Name', data.name) +
        propRow('User', data.user) +
        propRow('Start time', data.started_h, true) +
        propRow('Executable', data.exe, true) +
        propRow('Command line', data.cmd, true) +
        propRow('Child processes', children == null ? 'unknown' : children) +
      '</div>' +
      '<div class="srvd-section-title">Memory regions' +
        (regionCount == null ? '' : ' (' + esc(regionCount) + ')') +
      '</div>' +
      mapsTableHtml(data) +
      '<div class="srvd-section-title">Address ranges</div>' +
      regionsTableHtml(data) +
      '<div class="srvd-muted mem-source">' + esc(source) + '</div>';
  }

  function drawerNotes(data){
    const notes = [];
    const regions = Array.isArray(data.regions) ? data.regions.length : 0;
    const total = num(data.region_count);
    if(data.truncated && total != null){
      notes.push('Listing the first ' + regions + ' of ' + total +
        ' mapped regions. The totals and the per-path sizes still cover all of them.');
    }
    if(data.path_count != null){
      const sent = Array.isArray(data.by_path) ? data.by_path.length : 0;
      const shown = Math.min(sent, MAX_DRAWER_PATHS);
      if(shown < data.path_count){
        notes.push('Showing the ' + shown + ' largest of ' + data.path_count +
          ' mapped paths.');
      }
    }
    return notes;
  }

  async function openDetails(proc){
    const title = 'Properties: ' + String(proc.name || ('pid ' + proc.pid)).slice(0, 80);
    shell().propsHtml(title,
      '<div class="srvd-muted">Reading the memory map...</div>');
    const result = await fetchMaps(proc.pid);
    if(!isOpen()){ shell().closeProps(); return; }
    if(!result.ok){
      shell().propsHtml(title,
        '<div class="srvd-note err">' + esc(result.error) + '</div>');
      if(result.gone) loadRows();
      return;
    }
    shell().propsHtml(title, detailsHtml(result.data), drawerNotes(result.data));
  }

  /* ---- tree kill ---- */
  function confirmMessage(proc, children){
    const name = String(proc.name || 'process').slice(0, 80);
    const user = String(proc.user || 'unknown').slice(0, 60);
    const kids = children == null
      ? 'Child processes: could not be counted.'
      : 'Child processes: ' + children + '.';
    return 'Stop "' + name + '" (pid ' + proc.pid + ', user ' + user +
      ') and the whole tree under it?\n\n' + kids +
      '\nSIGTERM is sent first, then SIGKILL after 3 seconds. Unsaved work is lost.';
  }

  async function killTree(proc){
    if(!canKill()){
      shell().toast('Killing processes needs the "Kill processes" permission.', 'err');
      return;
    }
    let children = null;
    const result = await fetchMaps(proc.pid);
    if(!isOpen()) return;
    if(result.ok) children = num(result.data.children);
    const confirmed = await shell().confirm('Kill the whole software',
      confirmMessage(proc, children),
      {danger:true, okText:'Kill tree', cancelText:'Cancel'});
    if(!confirmed) return;
    try{
      const r = await api(killUrl(), {
        method:'POST',
        headers:{'Content-Type':'application/json'},
        body:JSON.stringify({pid:proc.pid, confirm:proc.pid, start:proc.start})
      });
      if(!r) return;
      let data = {};
      try{ data = await r.json(); }catch(e){ data = {}; }
      if(!r.ok){
        shell().toast(data.error || 'That process could not be stopped.', 'err');
        loadRows();
        return;
      }
      const name = data.name || proc.name || 'process';
      shell().toast('Stopped ' + name + ' (pid ' + proc.pid + ')', 'ok');
      loadRows();
    }catch(e){
      shell().toast('That process could not be stopped.', 'err');
      loadRows();
    }
  }

  /* ---- lifecycle ---- */
  function render(){
    generation++;
    busy = false;
    const fresh = ensurePanel();
    const el = shell().content();
    if(!el) return;
    bind(el);
    if(fresh && state.loaded === false) renderRows();
    syncSortHeaders();
    loadRows();
    startTimer();
  }

  function unmount(){
    generation++;
    stopTimer();
    busy = false;
    state.rows = [];
    state.loaded = false;
    state.failed = false;
    state.query = '';
    lastSignature = '';
    mapCache.clear();
  }

  shell().register('mem', {render:render, unmount:unmount});
})();
