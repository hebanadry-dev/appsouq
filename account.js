/* AppSouq accounts, ratings and download counts. */
(function(){
  const CFG = window.APPSOUQ || {name:'AppSouq', api:''};
  const API = (CFG.api || '').replace(/\/$/, '');
  let TOKEN = localStorage.getItem('appsouq_token') || '';
  let ME = null;
  let STATS = null;      // { slug: {downloads, rating:{count,average}} }
  let MINE = {};         // slug -> my stars

  function esc(s){ return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
  function toast(m){ if(window.__toast) return window.__toast(m); }

  async function api(path, opts){
    opts = opts || {};
    opts.headers = Object.assign({'Content-Type':'application/json'}, opts.headers || {});
    if(TOKEN) opts.headers['Authorization'] = 'Bearer ' + TOKEN;
    const ms = opts.timeout || 12000;
    delete opts.timeout;
    const ctl = (typeof AbortController !== 'undefined') ? new AbortController() : null;
    if(ctl) opts.signal = ctl.signal;
    const timer = setTimeout(()=>{ try{ if(ctl) ctl.abort(); }catch(e){} }, ms);
    let r;
    try{ r = await fetch(API + path, opts); }
    catch(err){
      clearTimeout(timer);
      throw new Error('The store server is not answering yet. Try again in a moment.');
    }
    clearTimeout(timer);
    let j = {};
    try { j = await r.json(); } catch(e){}
    if(!r.ok) throw new Error(j.error || ('Request failed (' + r.status + ')'));
    return j;
  }

  async function loadMe(){
    if(!TOKEN){ ME = null; return null; }
    try{
      const j = await api('/api/auth/me');
      ME = j.account;
    }catch(e){
      if(/401|Sign in/i.test(e.message)) { TOKEN=''; localStorage.removeItem('appsouq_token'); }
      ME = null;
    }
    return ME;
  }

  let STATS_FETCH = null;
  async function ensureStats(force){
    if(STATS && !force) return STATS;
    if(STATS_FETCH) return STATS_FETCH;
    STATS_FETCH = (async function(){
      try{
        const j = await api('/api/stats', {timeout: 12000});
        STATS = j.apps || {};
        MINE = j.mine || {};
      }catch(e){
        STATS = STATS || {};
      }finally{
        STATS_FETCH = null;
      }
      return STATS;
    })();
    return STATS_FETCH;
  }

  function stars(n, cls){
    const full = Math.round(n || 0);
    let out = '';
    for(let i=1;i<=5;i++) out += `<span class="${cls||'star'} ${i<=full?'on':''}">★</span>`;
    return out;
  }

  function cardMeta(a){
    const s = (STATS||{})[a.slug];
    if(!s) return '';
    const r = s.rating || {};
    /* Ratings only. Download numbers are the owner's, never a visitor's. */
    if(!r.count) return '<div class="cardmeta"><span class="muted">No ratings yet</span></div>';
    return `<div class="cardmeta"><span class="rate-mini">${stars(r.average,'star sm')} <b>${r.average.toFixed(1)}</b> <span class="muted">(${r.count})</span></span></div>`;
  }

  function detailBlock(a){
    const s = (STATS||{})[a.slug] || {rating:{count:0,average:null}};
    const r = s.rating || {};
    const mine = MINE[a.slug];
    const starRow = [1,2,3,4,5].map(i =>
      `<button class="ratebtn ${mine && i<=mine ? 'on' : ''}" data-stars="${i}" aria-label="${i} stars">★</button>`).join('');
    return `
      <div class="statrow">
        <div><b>${r.count ? r.average.toFixed(1) : '—'}</b><span>Rating</span></div>
        <div><b>${r.count || 0}</b><span>Ratings</span></div>
      </div>
      <div class="ratebox">
        <div class="ratebox-line">${stars(r.average || 0)} ${r.count ? `<b>${r.average.toFixed(1)}</b> <span class="muted">from ${r.count} ${r.count===1?'rating':'ratings'}</span>` : '<span class="muted">No ratings yet</span>'}</div>
        <div class="ratebox-line" id="myRate">
          ${ME ? `<span class="muted">${mine ? 'Your rating:' : 'Rate this app:'}</span> ${starRow}`
               : `<span class="muted"><a href="#/signin">Sign in</a> to rate this app</span>`}
        </div>
      </div>`;
  }

  function wireDetail(a){
    const box = document.getElementById('myRate');
    if(!box) return;
    box.querySelectorAll('.ratebtn').forEach(btn=>{
      btn.onclick = async ()=>{
        const stars = parseInt(btn.dataset.stars,10);
        try{
          const j = await api('/api/apps/' + encodeURIComponent(a.slug) + '/rate', {method:'POST', body: JSON.stringify({stars})});
          MINE[a.slug] = j.mine;
          STATS = STATS || {};
          STATS[a.slug] = Object.assign({}, STATS[a.slug], {rating: j.rating});
          toast('Thanks — your rating is saved');
          location.hash = '#/app/' + encodeURIComponent(a.slug);
        }catch(e){ toast(e.message); }
      };
    });
  }

  async function download(a){
    try{
      const j = await api('/api/apps/' + encodeURIComponent(a.slug) + '/download', {method:'POST', body: '{}'});
      window.location.href = (window.__assetUrl ? window.__assetUrl(j.url || a.apk) : (j.url || a.apk));
    }catch(e){
      window.location.href = (window.__assetUrl ? window.__assetUrl(a.apk) : a.apk);
    }
  }

  function accountButton(){
    const el = document.getElementById('acctBtn');
    if(!el) return;
    if(ME){
      el.innerHTML = `<span class="acct-name">${esc(ME.username)}</span>`;
      el.onclick = ()=>{ location.hash = '#/dashboard'; };
      el.style.display = 'inline-flex';
    } else {
      el.innerHTML = 'Sign in';
      el.onclick = ()=>{ location.hash = '#/signin'; };
      el.style.display = 'inline-flex';
    }
  }

  function page(which){
    const view = document.getElementById('view');
    document.getElementById('searchBox').style.display = 'none';
    if(which === 'signin') return authPage(view, 'signin');
    if(which === 'signup') return authPage(view, 'signup');
    if(which === 'dashboard') return dashboardPage(view);
  }

  function authPage(view, mode){
    const isUp = mode === 'signup';
    view.innerHTML = `
      <a class="back" href="#/">← Store</a>
      <div class="card-box" style="max-width:460px;margin:16px auto">
        <h2 style="margin:0 0 4px">${isUp ? 'Create your account' : 'Sign in'}</h2>
        <p class="muted" style="margin:0 0 14px">${isUp ? 'Free. You need it to submit apps, see your dashboard and rate apps.' : 'Welcome back.'}</p>
        <form class="stack" id="authForm">
          ${isUp ? `<label class="f">Username<small>3–24 characters, letters and numbers</small><input type="text" name="username" required maxlength="24" autocomplete="username"></label>` : ''}
          ${isUp ? `<label class="f">Email<input type="email" name="email" required autocomplete="email"></label>` : ''}
          ${!isUp ? `<label class="f">Username or email<input type="text" name="username" required autocomplete="username"></label>` : ''}
          <label class="f">Password<small>${isUp ? 'At least 8 characters' : ''}</small><input type="password" name="password" required minlength="${isUp?8:1}" autocomplete="${isUp?'new-password':'current-password'}"></label>
          <button class="btn wide" type="submit">${isUp ? 'Create account' : 'Sign in'}</button>
        </form>
        <p class="muted" style="margin-top:12px">${isUp ? 'Already have an account? <a href="#/signin">Sign in</a>' : 'New here? <a href="#/signup">Create an account</a>'}</p>
      </div>`;
    const form = document.getElementById('authForm');
    form.onsubmit = async (e)=>{
      e.preventDefault();
      const fd = new FormData(form);
      const body = Object.fromEntries(fd.entries());
      const btn = form.querySelector('button');
      btn.disabled = true;
      try{
        const j = await api(isUp ? '/api/auth/signup' : '/api/auth/login', {method:'POST', body: JSON.stringify(body)});
        TOKEN = j.token; localStorage.setItem('appsouq_token', TOKEN);
        ME = j.account;
        accountButton();
        toast(isUp ? 'Account created' : 'Signed in');
        location.hash = '#/dashboard';
      }catch(err){
        toast(err.message);
        btn.disabled = false;
      }
    };
  }

  async function dashboardPage(view){
    view.innerHTML = `<div class="spin"></div>`;
    await loadMe();
    if(!ME){
      view.innerHTML = `<div class="empty"><h2>Sign in to see your dashboard</h2><p>Your submissions, downloads and ratings live here.</p><a class="btn" href="#/signin">Sign in</a></div>`;
      return;
    }
    let j;
    try{ j = await api('/api/me/submissions'); }
    catch(e){ view.innerHTML = `<div class="empty"><h2>Could not load your dashboard</h2><p>${esc(e.message)}</p></div>`; return; }
    const subs = j.submissions || [];
    const rows = subs.map(s=>`
      <div class="dashrow">
        <div class="dashmain">
          <div class="dashtitle">${esc(s.app_name)} <span class="status-chip s-${esc(s.status)}">${esc(s.status.replace('_',' '))}</span></div>
          <div class="muted" style="font-size:13px">${s.version? 'v'+esc(s.version)+' · ':''}${esc(String(s.updated_at||s.created_at).replace('T',' ').slice(0,16))}</div>
          ${(s.review_notes||[]).length? `<div class="dashnote">Reviewer: ${esc(s.review_notes[s.review_notes.length-1].text)}</div>` : ''}
        </div>
        <div class="dashnums">
          <div><b>${s.downloads||0}</b><span>downloads</span></div>
          <div><b>${s.rating && s.rating.count ? s.rating.average.toFixed(1) : '—'}</b><span>${s.rating && s.rating.count ? s.rating.count + ' ratings' : 'no ratings'}</span></div>
        </div>
        <div class="dashlinks">
          ${s.url? `<a href="${esc(s.url)}">View listing</a>` : ''}
          <a href="#/status?id=${encodeURIComponent(s.id)}">Submission</a>
        </div>
      </div>`).join('');
    view.innerHTML = `
      <div class="dashhead">
        <div>
          <h2 style="margin:0">Your dashboard</h2>
          <div class="muted">Signed in as ${esc(ME.username)} · ${esc(ME.email)}</div>
        </div>
        <button class="btn ghost" id="signOut">Sign out</button>
      </div>
      <div class="card-box">
        <h4 class="sect" style="margin-top:0">Your apps</h4>
        ${subs.length ? rows : `<p class="muted">You have not submitted an app yet.</p>`}
        <a class="btn" href="#/submit" style="margin-top:12px">Submit a new app</a>
      </div>`;
    document.getElementById('signOut').onclick = ()=>{
      TOKEN=''; ME=null; localStorage.removeItem('appsouq_token');
      accountButton(); location.hash = '#/';
    };
  }

  /* One visit per browser session: a refresh is the same visit. */
  function visitPing(){
    try{
      let sid = sessionStorage.getItem('appsouq_sid');
      if(!sid){
        sid = Math.random().toString(36).slice(2) + Date.now().toString(36);
        sessionStorage.setItem('appsouq_sid', sid);
      }
      api('/api/visit', {method: 'POST', body: JSON.stringify({sid: sid}), timeout: 8000}).catch(function(){});
    }catch(e){}
  }

  async function init(){
    visitPing();
    accountButton();                 // show "Sign in" before the API answers
    await loadMe();
    accountButton();
    try{ await ensureStats(); }catch(e){}
    return ME;
  }
  let READY = null;
  function ready(){ if(!READY) READY = init(); return READY; }

  window.ACCT = {init, ready, ensureStats, cardMeta, detailBlock, wireDetail, download, page, ME: ()=>ME, TOKEN: ()=>TOKEN};
})();
