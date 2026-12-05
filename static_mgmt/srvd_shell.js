/* Shared shell for the four Server detail windows.
 *
 * Each feature registers a renderer with SrvDetail.register(kind, impl). The
 * shell owns the parts every window has in common: the live graph at the top,
 * the context menu, the properties drawer, polling and teardown. Feature files
 * only build the body, so CPU, Memory, Network and Disk cannot drift apart.
 *
 * Contract (keep this stable, the feature files are loaded after this one):
 *   register(kind, {render(ctx), unmount()?})
 *   dispatch(kind) -> true when a registered renderer painted the body
 *   mount(kind) / unmount()
 *   content() / render(html) / target()
 *   menu(event, items)
 *   props(title, rows, notes) / propsHtml(title, html) / closeProps()
 *   confirm(title, msg, opts) / toast(msg, type)
 *   ctx() -> {kind, server, remote}
 *
 * Optional additions, safe to ignore:
 *   loading(text), error(text, retry), menuOpen(), propsOpen()
 *   props(..., opts) and propsHtml(..., opts) accept opts.sub for a subtitle.
 *   A properties row may be {divider: "Section"} or carry copy:true.
 */
window.SrvDetail = (function(){
  const HIST = (typeof HIST_LEN !== 'undefined' ? HIST_LEN : 40);
  const LABELS = {cpu:'CPU', mem:'Memory', net:'Network', disk:'Disk'};
  const IMPLS = {};
  const SERIES = {cpu:[], mem:[], netIn:[], netOut:[], disk:[]};
  let kind = null, impl = null, timer = null, busy = false, gen = 0;
  let menuEl = null, menuReturn = null;
  let propsEl = null, propsReturn = null;

  function serverId(){
    try { return _srvDetailServer || null; } catch(e){ return null; }
  }
  function ctx(){
    const server = serverId();
    return {kind:kind, server:server, remote:!!server};
  }
  function register(k, implementation){ IMPLS[k] = implementation || {}; }
  function handles(k){ return !!IMPLS[k]; }
  function content(){ return $('srvd-content'); }
  function target(){ return content() || $('srv-detail-body'); }
  function render(html){ const el = target(); if(el) el.innerHTML = html; }

  function focusable(node){
    return node && node !== document.body && node.isConnected &&
      typeof node.focus === 'function' && node.getClientRects().length > 0;
  }
  function restoreFocus(node){
    if(!focusable(node)) return;
    try{ node.focus(); }catch(e){}
  }

  /* ---- loading, empty and error states ---- */
  function stateHtml(extra, text){
    return '<div class="empty-state srvd-state' + (extra ? ' ' + extra : '') + '">' + esc(text) + '</div>';
  }
  function empty(text){ render(stateHtml('', text || 'Nothing to show yet.')); }
  function loading(text){ render(stateHtml('', text || 'Loading...')); }
  function error(text, retry){
    const box = target();
    if(!box) return;
    box.innerHTML = '<div class="srvd-state err">' +
      '<div class="empty-state">' + esc(text || 'Something went wrong.') + '</div>' +
      (typeof retry === 'function'
        ? '<button class="srvd-btn" type="button" data-srvd-retry="1">Try again</button>'
        : '') +
      '</div>';
    const btn = box.querySelector('[data-srvd-retry]');
    if(btn) btn.addEventListener('click', function(){ try{ retry(); }catch(e){} });
  }

  /* ---- graph ---- */
  function push(arr, value){
    if(value == null || isNaN(value)) return;
    value = Number(value);
    if(!arr.length){ for(let i = 0; i < HIST; i++) arr.push(value); return; }
    arr.push(value);
    if(arr.length > HIST) arr.shift();
  }

  function seed(name, source){
    let values = null;
    try{ values = source ? Array.prototype.slice.call(source, -HIST) : null; }catch(e){ return; }
    if(!values || !values.length) return;
    const clean = values.map(Number).filter(function(v){ return !isNaN(v); });
    if(!clean.length) return;
    const series = SERIES[name];
    series.length = 0;
    while(series.length < HIST-clean.length) series.push(clean[0]);
    clean.forEach(function(v){ series.push(v); });
  }

  function seedSeries(){
    if(serverId()) return;
    if(typeof cpuHist !== 'undefined') seed('cpu', cpuHist);
    if(typeof ramHist !== 'undefined') seed('mem', ramHist);
    if(typeof netInHist !== 'undefined') seed('netIn', netInHist);
    if(typeof netOutHist !== 'undefined') seed('netOut', netOutHist);
  }

  function graphSpec(){
    const s = SERIES;
    if(kind === 'cpu') return {series:[s.cpu], max:100, colors:['--black']};
    if(kind === 'mem') return {series:[s.mem], max:100, colors:['--black']};
    if(kind === 'disk') return {series:[s.disk], max:100, colors:['--black']};
    if(kind === 'net'){
      const max = Math.max(1, ...s.netIn, ...s.netOut);
      return {series:[s.netIn, s.netOut], max:max, colors:['--success', '--warn']};
    }
    return {series:[], max:100, colors:['--black']};
  }

  function graphKey(){
    const keyEl = $('srvd-graph-key');
    if(!keyEl) return;
    if(kind === 'net'){
      keyEl.innerHTML = '<span class="srvd-badge ok">In</span><span class="srvd-badge warn">Out</span>';
      keyEl.hidden = false;
    }else{
      keyEl.textContent = '';
      keyEl.hidden = true;
    }
  }

  function graphTitle(){
    const titleEl = $('srvd-graph-title');
    if(titleEl) titleEl.textContent = (LABELS[kind] || 'Live') + ', last ' + HIST + ' s';
  }

  function graphLabel(data){
    const nowEl = $('srvd-graph-now');
    if(!nowEl) return;
    let text = '';
    if(kind === 'cpu' && data){
      const cpu = data.cpu_percent == null ? NaN : Number(data.cpu_percent);
      text = isFinite(cpu) ? cpu.toFixed(0) + '%' : '-';
      const watts = data.power && data.power.watts;
      if(watts != null) text += ', ' + Number(watts).toFixed(1) + ' W';
    }else if(kind === 'mem' && data && data.ram){
      const mem = data.ram.percent == null ? NaN : Number(data.ram.percent);
      text = isFinite(mem) ? mem.toFixed(0) + '% used' : '';
    }else if(kind === 'net' && data && data.net && typeof fmtRate === 'function'){
      text = 'in ' + fmtRate(data.net.rate_in) + ', out ' + fmtRate(data.net.rate_out);
    }else if(kind === 'disk' && data && data.disk){
      const disk = data.disk.percent == null ? NaN : Number(data.disk.percent);
      text = isFinite(disk) ? disk.toFixed(0) + '% used' : '';
    }
    nowEl.textContent = text;
  }

  function drawGraph(){
    const canvas = $('srv-detail-graph');
    if(!canvas || typeof drawLineChart !== 'function') return;
    const spec = graphSpec();
    drawLineChart('srv-detail-graph', spec.series, spec.max, spec.colors);
  }

  function graphNote(text){
    const note = $('srvd-graph-note');
    if(note) note.textContent = text || '';
  }

  function statsUrl(){
    const server = serverId();
    return server
      ? '/api/merge/server/' + encodeURIComponent(server) + '/stats'
      : '/api/system/stats';
  }

  async function sample(){
    if(!kind || !impl || busy) return;
    const run = gen;
    busy = true;
    try{
      const r = await api(statsUrl());
      if(!r || run !== gen) return;
      const d = await r.json();
      if(run !== gen || !kind) return;
      if(!r.ok){
        graphNote(d.error || d.detail || 'Live graph unavailable for this server.');
        return;
      }
      push(SERIES.cpu, d.cpu_percent);
      if(d.ram) push(SERIES.mem, d.ram.percent);
      if(d.net){
        push(SERIES.netIn, d.net.rate_in);
        push(SERIES.netOut, d.net.rate_out);
      }
      if(d.disk) push(SERIES.disk, d.disk.percent);
      graphNote('');
      graphLabel(d);
      drawGraph();
      if(impl && impl.stats) impl.stats(d);
    }catch(e){
      if(run === gen) graphNote('Live graph unavailable.');
    }finally{
      busy = false;
    }
  }

  function startPoll(){
    stopPoll();
    sample();
    timer = setInterval(sample, 1000);
  }
  function stopPoll(){
    if(timer){ clearInterval(timer); timer = null; }
  }

  function mount(k){
    closeMenu(false);
    if(typeof fbCloseMenu === 'function') fbCloseMenu(false);
    closeProps(false);
    stopPoll();
    if(impl && impl.unmount){ try{ impl.unmount(); }catch(e){} }
    gen++;
    busy = false;
    kind = k || null;
    impl = IMPLS[kind] || null;
    if(!impl) return false;
    const body = $('srv-detail-body');
    if(!body) return false;
    ['cpu','mem','netIn','netOut','disk'].forEach(function(name){ SERIES[name].length = 0; });
    seedSeries();
    body.innerHTML =
      '<div class="srvd-graph" id="srvd-graph-wrap">' +
        '<div class="srvd-graph-head">' +
          '<span class="srvd-graph-title" id="srvd-graph-title">Live</span>' +
          '<span class="srvd-graph-key" id="srvd-graph-key" hidden></span>' +
          '<span class="srvd-graph-now" id="srvd-graph-now">Sampling...</span>' +
        '</div>' +
        '<canvas id="srv-detail-graph" class="srvd-graph-canvas" height="70" role="img" aria-label="Live graph"></canvas>' +
        '<div class="srvd-graph-note" id="srvd-graph-note" role="status"></div>' +
      '</div>' +
      '<div class="srvd-content" id="srvd-content"></div>';
    graphTitle();
    graphKey();
    drawGraph();
    startPoll();
    return true;
  }

  function dispatch(k){
    if(!impl || !kind) return false;
    k = k || kind;
    if(k !== kind) return false;
    closeMenu(false);
    if(typeof fbCloseMenu === 'function') fbCloseMenu(false);
    try{
      impl.render(ctx());
    }catch(e){
      error('This view could not be drawn: ' + String(e));
    }
    return true;
  }

  function unmount(){
    closeMenu(false);
    if(typeof fbCloseMenu === 'function') fbCloseMenu(false);
    closeProps(false);
    stopPoll();
    gen++;
    busy = false;
    if(impl && impl.unmount){ try{ impl.unmount(); }catch(e){} }
    kind = null;
    impl = null;
  }

  function refresh(){ if(kind && impl) dispatch(kind); }

  /* ---- context menu ---- */
  function ensureMenu(){
    if(menuEl && document.body.contains(menuEl)) return menuEl;
    menuEl = document.createElement('div');
    menuEl.id = 'srvd-menu';
    menuEl.className = 'fb-menu srvd-menu';
    menuEl.setAttribute('role', 'menu');
    menuEl.hidden = true;
    menuEl.addEventListener('click', function(ev){
      const btn = ev.target.closest('[data-idx]');
      if(!btn || btn.disabled) return;
      ev.preventDefault();
      ev.stopPropagation();
      const item = (menuEl._items || [])[Number(btn.dataset.idx)];
      closeMenu(false);
      if(item && typeof item.action === 'function'){
        try{ item.action(); }catch(e){ toast('That action failed.', 'err'); }
      }
    });
    menuEl.addEventListener('keydown', function(ev){
      const items = Array.prototype.slice.call(menuEl.querySelectorAll('.fb-menu-item:not([disabled])'));
      if(!items.length) return;
      const at = items.indexOf(document.activeElement);
      const idx = at < 0 ? 0 : at;
      if(ev.key === 'ArrowDown'){
        ev.preventDefault();
        items[(idx+1) % items.length].focus();
      }else if(ev.key === 'ArrowUp'){
        ev.preventDefault();
        items[idx === 0 ? items.length-1 : idx-1].focus();
      }else if(ev.key === 'Home'){
        ev.preventDefault();
        items[0].focus();
      }else if(ev.key === 'End'){
        ev.preventDefault();
        items[items.length-1].focus();
      }else if(ev.key === 'Tab'){
        const back = menuReturn;
        closeMenu(false);
        restoreFocus(back);
      }
    });
    document.body.appendChild(menuEl);
    return menuEl;
  }

  function menu(ev, items){
    const opener = document.activeElement;
    if(ev){
      if(ev.preventDefault) ev.preventDefault();
      if(ev.stopPropagation) ev.stopPropagation();
    }
    closeMenu(false);
    if(typeof fbCloseMenu === 'function') fbCloseMenu(false);
    if(!items || !items.length) return;
    const el = ensureMenu();
    let html = '';
    items.forEach(function(item, index){
      if(item.sep){ html += '<div class="fb-menu-sep"></div>'; return; }
      const icon = item.icon || 'ic-circle';
      html += '<button class="fb-menu-item' + (item.danger ? ' danger' : '') + '"' +
        ' type="button" role="menuitem" data-idx="' + index + '"' +
        (item.disabled ? ' disabled' : '') + '>' +
        '<svg class="ic" aria-hidden="true"><use href="#' + escAttr(icon) + '"/></svg>' +
        '<span>' + esc(item.label || '') + '</span></button>';
    });
    el.innerHTML = html;
    el._items = items;
    el.hidden = false;
    el.scrollTop = 0;
    el.style.left = '0px';
    el.style.top = '0px';
    const x = ev && ev.clientX != null ? ev.clientX : 12;
    const y = ev && ev.clientY != null ? ev.clientY : 12;
    const rect = el.getBoundingClientRect();
    el.style.left = Math.max(8, Math.min(x, window.innerWidth-rect.width-8)) + 'px';
    el.style.top = Math.max(8, Math.min(y, window.innerHeight-rect.height-8)) + 'px';
    menuReturn = opener && !el.contains(opener) ? opener : null;
    const first = el.querySelector('.fb-menu-item:not([disabled])');
    if(first) first.focus();
  }

  function closeMenu(restore){
    if(menuEl){
      menuEl.hidden = true;
      menuEl._items = null;
    }
    const back = menuReturn;
    menuReturn = null;
    if(restore !== false) restoreFocus(back);
  }

  function menuOpen(){ return !!(menuEl && !menuEl.hidden); }

  document.addEventListener('click', function(ev){
    if(menuEl && !menuEl.hidden && !ev.target.closest('#srvd-menu')) closeMenu(false);
  });
  document.addEventListener('scroll', function(){
    if(menuEl && !menuEl.hidden) closeMenu(false);
  }, true);

  /* ---- properties drawer ---- */
  function ensureProps(){
    if(propsEl && document.body.contains(propsEl)) return propsEl;
    propsEl = document.createElement('div');
    propsEl.id = 'srvd-props-overlay';
    propsEl.className = 'app-modal-overlay';
    propsEl.setAttribute('aria-hidden', 'true');
    propsEl.innerHTML =
      '<div class="app-modal fb-props-modal srvd-props-modal" role="dialog" aria-modal="true" aria-labelledby="srvd-props-title">' +
        '<div class="app-modal-title" id="srvd-props-title">Properties</div>' +
        '<div class="srvd-props-sub" id="srvd-props-sub" hidden></div>' +
        '<div class="fb-props-body" id="srvd-props-body"></div>' +
        '<div class="app-modal-btns"><button class="app-modal-btn primary" id="srvd-props-close" type="button">Close</button></div>' +
      '</div>';
    propsEl.addEventListener('click', function(ev){ if(ev.target === propsEl) closeProps(); });
    propsEl.querySelector('#srvd-props-close').addEventListener('click', function(){ closeProps(); });
    propsEl.addEventListener('keydown', function(ev){
      if(ev.key !== 'Tab') return;
      const items = Array.prototype.slice.call(propsEl.querySelectorAll('button:not([disabled])'))
        .filter(function(node){ return node.getClientRects().length; });
      if(!items.length) return;
      const first = items[0], last = items[items.length-1];
      if(ev.shiftKey && document.activeElement === first){ ev.preventDefault(); last.focus(); }
      else if(!ev.shiftKey && document.activeElement === last){ ev.preventDefault(); first.focus(); }
    });
    document.body.appendChild(propsEl);
    return propsEl;
  }

  function propsHtml(title, html, notes, opts){
    opts = opts || {};
    const el = ensureProps();
    const wasOpen = el.classList.contains('open');
    if(!wasOpen) propsReturn = document.activeElement;
    $('srvd-props-title').textContent = title || 'Properties';
    const sub = $('srvd-props-sub');
    if(sub){
      sub.textContent = opts.sub ? String(opts.sub) : '';
      sub.hidden = !opts.sub;
    }
    let body = html || '';
    (notes || []).forEach(function(note){
      if(note) body += '<div class="fb-props-note">' + esc(note) + '</div>';
    });
    $('srvd-props-body').innerHTML = body;
    el.classList.add('open');
    el.setAttribute('aria-hidden', 'false');
    if(!wasOpen){
      setTimeout(function(){ const btn = $('srvd-props-close'); if(btn) btn.focus(); }, 0);
    }
  }

  function copyButton(label, value){
    const safe = escAttr(String(value == null ? '' : value));
    const name = escAttr(label == null ? 'Value' : label);
    return '<button class="srvd-copy" type="button" data-copy="' + safe + '" data-copy-label="' + name + '"' +
      ' title="Copy ' + name + '" aria-label="Copy ' + name + '">' +
      '<svg class="ic" aria-hidden="true"><use href="#ic-copy"/></svg></button>';
  }

  function props(title, rows, notes, opts){
    let html = '<div class="fb-props-table">';
    (rows || []).forEach(function(row){
      if(!row) return;
      if(!Array.isArray(row) && row.divider){
        html += '<div class="srvd-section-title">' + esc(row.divider) + '</div>';
        return;
      }
      const label = Array.isArray(row) ? row[0] : row.label;
      const value = Array.isArray(row) ? row[1] : row.value;
      const isObject = !Array.isArray(row);
      const raw = isObject ? row.html : null;
      const mono = isObject ? row.mono : false;
      const copy = isObject ? (row.copy === true || (row.copy !== false && mono)) : false;
      const plain = value == null || value === '' ? '-' : String(value);
      const shown = raw != null ? raw : esc(plain);
      const valueNode = '<b' + (mono ? ' class="srvd-mono"' : '') + '>' + shown + '</b>';
      html += '<div class="fb-props-row"><span>' + esc(label) + '</span>';
      if(copy && plain !== '-'){
        html += '<div class="srvd-props-val">' + valueNode + copyButton(label, plain) + '</div>';
      }else{
        html += valueNode;
      }
      html += '</div>';
    });
    html += '</div>';
    propsHtml(title, html, notes, opts);
  }

  function closeProps(restore){
    if(!propsEl) return;
    const wasOpen = propsEl.classList.contains('open');
    propsEl.classList.remove('open');
    propsEl.setAttribute('aria-hidden', 'true');
    const back = propsReturn;
    propsReturn = null;
    if(restore !== false && wasOpen) restoreFocus(back);
  }

  function propsOpen(){ return !!(propsEl && propsEl.classList.contains('open')); }

  /* One copy handler for both drawers: any button carrying data-copy works,
     and the value travels as a plain attribute, never as markup. */
  document.addEventListener('click', function(ev){
    if(!ev.target || !ev.target.closest) return;
    const btn = ev.target.closest('[data-copy]');
    if(!btn) return;
    ev.preventDefault();
    ev.stopPropagation();
    if(typeof copyVal === 'function') copyVal(btn.getAttribute('data-copy'), btn.getAttribute('data-copy-label') || 'Value');
  });

  function confirm(title, msg, opts){ return uiConfirm(title, msg, opts); }
  function toast(msg, type){ return appToast(msg, type); }

  if(typeof MutationObserver !== 'undefined'){
    try{
      new MutationObserver(function(){ if(kind) drawGraph(); })
        .observe(document.documentElement, {attributes:true, attributeFilter:['data-theme']});
    }catch(e){}
  }
  window.addEventListener('resize', function(){ if(kind) drawGraph(); });

  /* Disk keeps its existing file browser. Registering it here gives it the
     same live graph header as the other three with no rewrite. */
  if(typeof browseDir === 'function'){
    register('disk', {
      render: function(){ browseDir(typeof _fbPath === 'undefined' ? '' : _fbPath); }
    });
  }

  return {
    register: register,
    handles: handles,
    mount: mount,
    dispatch: dispatch,
    unmount: unmount,
    refresh: refresh,
    content: content,
    target: target,
    render: render,
    empty: empty,
    loading: loading,
    error: error,
    menu: menu,
    closeMenu: closeMenu,
    menuOpen: menuOpen,
    props: props,
    propsHtml: propsHtml,
    closeProps: closeProps,
    propsOpen: propsOpen,
    confirm: confirm,
    toast: toast,
    ctx: ctx,
    server: serverId,
    chart: drawGraph
  };
})();
