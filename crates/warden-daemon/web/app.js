'use strict';
const $ = id => document.getElementById(id);
const enc = encodeURIComponent;
const prefix = location.pathname.match(/^\/projects\/[a-f0-9]+(?=\/console$)/)?.[0] || '';
let passkeys = false;
const decode64 = str => Uint8Array.from(atob(str.replaceAll('-', '+').replaceAll('_','/')),c=>c.charCodeAt(0));
const encode64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
const liveStates = ['active', 'verifying', 'pending_human', 'suspended_spin_loop'];
const labels = {
  blocked: '未就绪', ready: '就绪', active: '施工中', verifying: '验真中', verified: '已签收',
  pending_human: '契约阻断', suspended_spin_loop: '空转熔断', waiting: '等待', dispatched: '已调度',
  started: '执行中', finished: '已通过', failed: '失败', cancelled: '已取消', rejected: '已拒绝', approved: '已批准'
};
let selectedAttestation, leaseAdvice, detailKey;
let data, selectedTarget, selectedGate, zoom = 1, stream, receipt, receiptRequest = 0;
let refreshTask, again = false, timer, pulseTimer;
const history = [];
const submitting = new Set();
const node = (tag, text, cls) => {
  const el = document.createElement(tag);
  if (text != null) el.textContent = text;
  if (cls) el.className = cls;
  return el;
};
const svg = (tag, attrs = {}, text) => {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k,v] of Object.entries(attrs)) el.setAttribute(k, v);
  if (text != null) el.textContent = text;
  return el;
};
function button(label, run, cls = '', disabled = false) {
  const el = node('button', label, cls);
  el.disabled = disabled;
  el.onclick = async () => {
    el.disabled = true;
    try { await run(); } catch (err) { message(err.message, true); }
    finally { el.disabled = disabled; }
  };
  return el;
}
function message(text, error = false) {
  const out = $('modal').open ? $('modalNote') : $('notice');
  out.hidden = !text;
  out.classList.toggle('error', error);
  out.textContent = text;
}
async function api(path, body) {
  const options = body === undefined ? {} : {
    method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(body)
  };
  const res = await fetch(prefix+path, options);
  if (!res.ok) {
    const text = await res.text();
    let reason = text;
    try { reason = JSON.parse(text).error || text; } catch { /* Plain HTTP rejection. */ }
    throw Error(reason || res.statusText);
  }
  return res.json();
}
function badge(state) {
  const el = node('span', null, 'badge');
  el.dataset.state = state;
  el.append(node('i'), labels[state] || state);
  return el;
}
const activeLease = id => data.leases.find(l => l.target_id === id && liveStates.includes(l.status));
const latestLease = id => data.leases.find(l => l.target_id === id);
const latestReceipt = id => data.attestations.find(r => r.target_id === id);
const viewedReceipt = () => selectedAttestation
  ? data.attestations.find(r => r.attestation_id === selectedAttestation) : latestReceipt(selectedTarget);
const signed = id => data.attestations.some(r => r.target_id === id && r.valid);
const current = () => data?.targets.find(t => t.id === selectedTarget);
function targetState(t) {
  const lease = activeLease(t.id);
  if (lease) return submitting.has(lease.lease_id) && lease.status === 'active' ? 'verifying' : lease.status;
  if (signed(t.id)) return 'verified';
  return (t.depends_on || []).every(signed) ? 'ready' : 'blocked';
}
function gateState(id) {
  const lease = latestLease(selectedTarget);
  return data.gate_states.find(g => g.lease_id === lease?.lease_id && g.gate_id === id);
}
function ms(us) {
  return us == null ? '—' : (us / 1000).toLocaleString('zh-CN', {maximumFractionDigits:3}) + ' ms';
}
function select(target, gate = null, attestation = null) {
  selectedAttestation = attestation;
  detailKey = null;
  selectedTarget = target;
  selectedGate = gate;
  draw();
  if (gate !== null) loadReceipt(true);
  if (matchMedia('(max-width:700px)').matches) $('detail').scrollIntoView({block:'nearest'});
}

// Kahn layers use both ordering and artifact edges. Rows center shorter columns.
function positions(items, deps, w, h) {
  const levels = new Map(), columns = [];
  for (let pending = items.slice(); pending.length;) {
    const layer = pending.filter(n => deps(n).every(id => levels.has(id)));
    if (!layer.length) throw Error('依赖图包含环路或缺失节点');
    for (const n of layer) levels.set(n.id, columns.length);
    columns.push(layer);
    pending = pending.filter(n => !levels.has(n.id));
  }
  const gapX = 60, gapY = 17, pad = 23;
  const rows = Math.max(1, ...columns.map(c => c.length));
  const height = rows * (h + gapY) - gapY + pad * 2;
  const coords = new Map();
  columns.forEach((col, i) => col.forEach((item,j) => coords.set(item.id, {
    x: pad + i*(w+gapX), y: pad + (rows-col.length)*(h+gapY)/2 + j*(h+gapY)
  })));
  return {coords, width:columns.length*(w+gapX)-gapX+pad*2, height};
}
function graph(hostId, items, options) {
  const host = $(hostId);
  if (!items.length) {
    host.replaceChildren(node('p', options.empty, 'empty'));
    return;
  }
  const w = options.gates ? 219 : 199, h = options.gates ? 88 : 74;
  const {coords, width, height} = positions(items, options.deps, w, h);
  const minHeight = options.gates ? 182 : 207;
  const available = Math.max(240, host.clientWidth);
  const readable = Math.min(1.16, available/width, 360/height) * zoom;
  const view = svg('svg', {
    width: Math.max(available, width * readable), height: Math.max(minHeight, height * readable),
    role:'group', 'aria-label':options.title
  });
  // Center a single small graph without stretching its cards to fill the panel.
  const layout = svg('svg', {width:width * readable, height:height * readable,
    viewBox:'0 0 '+width+' '+height, overflow:'visible'});
  layout.setAttribute('x', (Number(view.getAttribute('width'))-width*readable)/2);
  layout.setAttribute('y', (Number(view.getAttribute('height'))-height*readable)/2);
  view.append(layout);
  const markerId = hostId+'-arrow';
  const defs = svg('defs'), marker = svg('marker', {id:markerId,viewBox:'0 0 10 10',refX:9,refY:5,
    markerWidth:6,markerHeight:6,orient:'auto-start-reverse'});
  marker.append(svg('path', {d:'M0 0L10 5L0 10z',fill:'var(--muted)'}));
  defs.append(marker); layout.append(defs);
  for (const item of items) {
    const end = coords.get(item.id);
    for (const id of options.deps(item)) {
      const start = coords.get(id), x = start.x+w, y = start.y+h/2, mid = (x+end.x)/2;
      layout.append(svg('path', {d:'M'+x+' '+y+' C'+mid+' '+y+' '+mid+' '+(end.y+h/2)+' '+(end.x-4)+' '+(end.y+h/2),
        class:'edge','marker-end':'url(#'+markerId+')'}));
    }
  }
  for (const item of items) {
    const {x,y} = coords.get(item.id), info = options.info(item);
    const chosen = options.selected === item.id;
    const g = svg('g', {transform:'translate('+x+' '+y+')',class:'node'+(chosen?' selected':''),
      tabindex:0,role:'button','aria-pressed':chosen,'aria-label':item.id+' · '+info.lines.join(' · '),
      'data-state':info.state});
    const display = (s, limit) => Array.from(s).length > limit ? Array.from(s).slice(0,limit-1).join('')+'…' : s;
    g.append(svg('title', {}, [item.id,item.title,...info.lines].filter(Boolean).join(' · ')),
      svg('rect',{class:'card',width:w,height:h,rx:10}),svg('circle',{class:'state-dot',cx:17,cy:22,r:4}),
      svg('text',{x:29,y:27},display(item.id,18)));
    info.lines.forEach((line,i) => {
      let left = 13;
      line.split(' · ').forEach((label,j) => {
        const len = Array.from(label).reduce((sum,ch) => sum + (ch.codePointAt(0)>255?10.5:6.5), 13);
        const chip = svg('g',{class:'chip'+(!i && !j?' status-chip':'')});
        chip.append(svg('rect',{x:left,y:35+i*23,width:len,height:19,rx:5}),
          svg('text',{x:left+6,y:48+i*23},label));
        g.append(chip); left += len + 5;
      });
    });
    const choose = () => options.choose(item.id);
    g.onclick = choose;
    g.onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); choose(); } };
    layout.append(g);
  }
  host.replaceChildren(view);
}
function graphs() {
  if (!data) return;
  const t = current(), gates = t?.gates || [];
  $('targetMeta').textContent = data.targets.length+' 个目标';
  $('gateMeta').textContent = t ? t.id+' / '+gates.length+' 道门禁' : '未选择目标';
  graph('targetGraph', data.targets, {
    title:'目标依赖图', empty:data.plan_error || '蓝图中还没有目标，可在“编辑蓝图”中添加。',
    deps:t => t.depends_on || [], selected:selectedTarget, choose:id => select(id),
    info:t => {
      const state = targetState(t), lease = activeLease(t.id);
      return {state,lines:[labels[state]+' · '+(lease?'租约 '+lease.lease_id.slice(0,6):t.gates.length+' 道门禁')]};
    }
  });
  graph('gateGraph', gates, {
    gates:true, title:'门禁并行图', empty:'选择目标以查看门禁依赖。',
    deps:g => [...new Set([...(g.depends_on || []), ...(g.inputs_from || [])])],
    selected:selectedGate, choose:g => select(t.id,g),
    info:g => {
      const run = gateState(g.id), state = run?.state || 'waiting';
      const network = g.network ? '允许联网' : run?.isolation_level === 'kernel_strict' ||
        (run?.isolation_level === 'os_profile' && !run.isolation_reason) ? '断网隔离' : '要求断网';
      const runtime = run?.runtime_mode || (g.runtime === 'chromium-pool' ? 'chromium-pool' : '');
      return {state, lines:[labels[state]+(run?.cache_hit?' · CAS 命中 '+ms(run.cache_lookup_us):''),
        [network,runtime === 'chromium-pool'?'Chromium 池':runtime === 'self_start'?'独立启动':''].filter(Boolean).join(' · ')]};
    }
  });
}
function row(key, value) {
  const r = node('div',null,'data-row');
  r.append(node('span',key),node('code',value ?? '—'));
  return r;
}
function drawer(label, content) {
  const d = node('details',null,'drawer');
  d.append(node('summary',label),content);
  return d;
}
function list(values, empty = '无') {
  if (!values?.length) return node('p',empty,'meta');
  const ul = node('ul');
  values.forEach(v => ul.append(node('li',v)));
  return ul;
}
function hashes(values) {
  const box = node('div');
  for (const [path,hash] of Object.entries(values || {})) box.append(row(path,hash));
  if (!box.childElementCount) box.append(node('p','无记录','meta'));
  return box;
}
function modal(title) {
  $('modalTitle').textContent = title;
  $('modalBody').replaceChildren();
  $('modalNote').textContent = '';
  $('modalNote').hidden = false;
  if (!$('modal').open) $('modal').showModal();
  return $('modalBody');
}
async function operate(path, body, note) {
  const result = await api(path,body);
  $('modal').close();
  message(note);
  await refresh();
  return result;
}
function releaseDialog(l) {
  const body = modal('释放租约 · '+l.target_id), field = node('label',null,'block');
  const keep = node('input'); keep.type = 'checkbox'; keep.checked = true;
  field.append(keep,' 保留 Worktree 及其中的未提交文件');
  body.append(row('Worktree',l.worktree_path),field,node('p','取消勾选会删除此 Worktree 及其中的未提交文件。','meta'),
    button('确认释放租约',() => operate('/api/leases/'+enc(l.lease_id)+'/release',{keep_worktree:keep.checked},'租约已释放'),'danger'));
}
function rollbackDialog(t) {
  const body = modal('回退节点 · '+t.id);
  body.append(node('p','此操作会回退已签收的改动，使该目标及其下游的证明和活跃租约失效。'),
    button('确认回退节点',()=>operate('/api/targets/'+enc(t.id)+'/rollback',{},'回退已完成'),'danger'));
}
function targetDetails(t, box) {
  const state = targetState(t), l = activeLease(t.id), recent = l || latestLease(t.id);
  const head = node('div',null,'itemtitle');
  head.append(node('h3',t.id),badge(state));
  box.append(head);
  if (t.title) box.append(node('p',t.title));
  const controls = node('div',null,'actions details-actions');
  controls.append(button('领取租约',()=>operate('/api/targets/'+enc(t.id)+'/lease',{},'已领取租约'),'primary',!['ready','verified'].includes(state)),
    button('立即验真',async () => {
      submitting.add(l.lease_id);
      try { await operate('/api/leases/'+enc(l.lease_id)+'/verify',{},'已提交验真，门禁进度将通过事件流更新。'); }
      catch (e) { submitting.delete(l.lease_id); throw e; }
    },'',state !== 'active'),
    button('释放租约',()=>releaseDialog(l),'',!['active','suspended_spin_loop'].includes(state)),
    button('回退节点',()=>rollbackDialog(t),'danger',!signed(t.id) && !l));
  if (state === 'suspended_spin_loop') controls.append(button('恢复租约',()=>operate('/api/leases/'+enc(l.lease_id)+'/release',
    {resume:true,keep_worktree:true},'租约已恢复'),'primary'));
  if (state === 'pending_human') controls.append(button('打开契约审批',openContracts,'primary'));
  box.append(controls,row('前置目标',(t.depends_on || []).join('、') || '无'),
    row('写入范围',t.scope.write.join('\n')), row('租约 ID',recent?.lease_id),row('Worktree',recent?.worktree_path),
    row('空转计数',recent?.spin_count ?? 0));
  const r = latestReceipt(t.id);
  if (r) box.append(button('查看最新签收证明'+(r.valid?'':'（已失效）'),() => select(t.id,receiptView),'signed'));
  const older = data.attestations.filter(a => a.target_id === t.id && a.attestation_id !== r?.attestation_id);
  if (older.length) {
    const entries = node('div');
    older.forEach(a => entries.append(button((a.valid?'有效':'已失效')+' · '+a.attestation_id,
      () => select(t.id,receiptView,a.attestation_id),'block')));
    box.append(drawer('历史签收证明 · '+older.length,entries));
  }
}
function logDrawer(title,url,recorded) {
  const pre = node('pre',recorded?'加载中…':'该历史证明未记录输出');
  const d = drawer(title,pre);
  let loaded = false;
  d.ontoggle = async () => {
    if (!d.open || loaded || !recorded) return;
    loaded = true;
    try {
      const res = await fetch(prefix+url);
      if (!res.ok) throw Error('读取输出失败 · HTTP '+res.status);
      pre.textContent = (await res.text()) || '（空输出）';
    } catch(e) { pre.textContent = e.message; loaded = false; }
  };
  return d;
}
function proofDetails(box,r,p,index) {
  const base = '/api/attestations/'+enc(r.attestation_id)+'/logs/'+index+'/';
  box.append(row('门禁',p.gate_id),row('执行命令',p.cmd),row('耗时',p.duration_ms+' ms'),
    row('CAS',p.cache_hit?'命中 · '+ms(p.cache_lookup_us):'未命中'),row('隔离级别',p.isolation_level),
    row('读集模式',p.readset_mode),row('运行时',p.runtime_mode),row('退出码',p.exit_code));
  if (p.isolation_reason) box.append(row('隔离说明',p.isolation_reason));
  box.append(drawer('读集文件 · '+Object.keys(p.read_set || {}).length,hashes(p.read_set)),
    drawer('ArtifactHash · 门禁产物',hashes(p.artifact_hashes)),row('stdout 哈希',p.stdout_hash),
    logDrawer('标准输出 stdout',base+'stdout',p.stderr_hash), logDrawer('标准错误 stderr',base+'stderr',p.stderr_hash));
}
function adviceCard(box, entries, title) {
  box.append(node('h4',title));
  if (!entries?.length) box.append(node('p','尚无建议记录','meta'));
  for (const a of entries || []) box.append(row(new Date(a.ts_ms).toLocaleTimeString(),a.text));
}
function evidence(box, t) {
  const isReceipt = selectedGate === receiptView;
  const g = t.gates.find(g => g.id === selectedGate), run = gateState(selectedGate);
  box.append(button('← '+t.id,()=>select(t.id)),node('h3',isReceipt?'签收证明':selectedGate,'signed'));
  if (g) {
    box.append(badge(run?.state || 'waiting'),row('蓝图命令',g.cmd));
    if (run) {
      if (run.elapsed_us != null) box.append(row('本次耗时',ms(run.elapsed_us)));
      if (run.cache_hit) box.append(row('CAS 命中',ms(run.cache_lookup_us)));
      if (run.isolation_level) box.append(row('本次隔离',run.isolation_level));
      if (run.error) box.append(node('pre',run.error,'codebox'));
      if (run.stderr_hash && run.lease_id !== viewedReceipt()?.lease_id) {
        const path = '/api/events/'+run.event_id+'/logs/';
        box.append(logDrawer('本次 stdout',path+'stdout',true),logDrawer('本次 stderr',path+'stderr',true));
      }
    }
    const l = activeLease(t.id);
    if (l) adviceCard(box,leaseAdvice?.id === l.lease_id ? leaseAdvice.entries : [],'当前租约 · 异步 L2 建议');
  }
  const latest = viewedReceipt();
  if (!latest) { box.append(node('p','该目标尚无签收证明。','empty')); return; }
  const r = receipt;
  if (!r || r.attestation_id !== latest.attestation_id) { box.append(node('p','正在读取证明…','empty')); return; }
  box.append(node('h4',r.valid?'最近一次有效签收':'历史签收 · 已失效'), row('签收 ID',r.attestation_id),
    row('来源租约',r.lease_id),row('SourceTreeHash',r.source_tree_hash),row('契约账本哈希',r.contract_lock_hash),
    row('Git commit',r.commit),row('隔离级别',r.isolation_level),drawer('ArtifactHash · 目标产物',hashes(r.artifact_hashes)));
  r.gate_proofs.forEach((p,i) => {
    if (isReceipt) {
      const inner = node('div'); proofDetails(inner,r,p,i); box.append(drawer(p.gate_id,inner));
    } else if (p.gate_id === selectedGate) proofDetails(box,r,p,i);
  });
  adviceCard(box,r.advisories,'签收证明 · 异步 L2 建议');
}
function renderDetail() {
  const box = $('detail'), t = current();
  const key = JSON.stringify([selectedTarget, String(selectedGate), selectedAttestation, t, t && targetState(t),
    latestLease(selectedTarget), data.attestations.filter(r => r.target_id === selectedTarget),
    gateState(selectedGate), receiptRequest, leaseAdvice]);
  if (detailKey === key) return;
  detailKey = key;
  box.replaceChildren();
  $('kind').textContent = selectedGate === null ? 'TARGET' : 'EVIDENCE';
  if (!t) box.append(node('p','等待蓝图目标','empty'));
  else if (selectedGate === null) targetDetails(t,box);
  else evidence(box,t);
}
async function loadReceipt(notify) {
  const r = viewedReceipt(), l = activeLease(selectedTarget), token = ++receiptRequest;
  if (selectedGate === null) return;
  try {
    const [result, entries] = await Promise.all([
      r ? api('/api/attestations/'+enc(r.attestation_id)+'?notify='+notify) : null,
      l && selectedGate !== receiptView ? api('/api/leases/'+enc(l.lease_id)+'/advisories') : []
    ]);
    if (token === receiptRequest && selectedGate !== null && viewedReceipt()?.attestation_id === r?.attestation_id) {
      receipt = result;
      leaseAdvice = {id:l?.lease_id,entries};
      detailKey = null; renderDetail();
    }
  } catch(e) { message(e.message,true); }
}
function field(label, input) {
  const el = node('label',label,'block');
  el.append(input);
  return el;
}
async function editPlan() {
  const plan = await api('/api/plan'), body = modal('编辑蓝图'), editor = node('textarea');
  editor.id = 'yaml'; editor.spellcheck = false; editor.value = plan.yaml;
  const validate = () => api('/api/plan',{yaml:editor.value,dry_run:true});
  body.append(field('.warden/plan.yaml',editor),node('p','修改蓝图后需重新领取租约；旧 Worktree 会保留。更改门禁或依赖的目标及其下游需重新签收。','meta'));
  const actions = node('div',null,'actions');
  actions.append(button('校验蓝图',async () => {
    const result = await validate();
    message('校验通过 · '+result.targets+' 个目标，目标与门禁依赖均无环路。');
  }),button(prefix?'提交人工审批':'保存并应用',async () => {
    const result=await api('/api/plan',{yaml:editor.value,revision:plan.revision});
    await refresh();
    if(result.status==='pending_human'){await openContracts(result.proposal_id);}
    else { $('modal').close(); message('蓝图已保存，依赖拓扑已更新。'); }
  },'primary'));
  editor.oninput = () => message('');
  body.append(actions);
}
function tagDialog() {
  const body = modal('打版本 Tag'), input = node('input');
  input.type = 'text'; input.placeholder = 'v1.0.0';
  body.append(node('p','所有目标签收后，Tag 会记录当前提交及契约账本哈希。'),field('Git Tag 名称',input),
    button('创建 Tag',async () => {
      const name = input.value.trim();
      if (!name) throw Error('请输入 Tag 名称');
      await operate('/api/tags',{name},'已创建 Tag · '+name);
    },'primary'));
  input.focus();
}
function signCommand(p, decision) {
  // Quote the exact challenge bytes as one POSIX shell word (no newline).
  const quoted = "'"+p.challenge.replaceAll("'","'\"'\"'")+"'";
  return 'printf %s '+quoted+' | ssh-keygen -Y sign -n warden-'+decision+' -f "$HOME/.ssh/id_ed25519"';
}
function proposal(p) {
  const card = node('article',null,'ledger-card'), head = node('div',null,'itemtitle');
  card.id='proposal-'+p.proposal_id;
  head.append(node('h3',p.proposal_type==='plan'?'蓝图提案':p.target_id),badge(p.status));
  card.append(head);
  if(p.proposal_type==='plan')card.append(row('提案说明',p.rationale),row('BLAKE3',p.yaml_blake3));
  const targets=p.proposal_type==='plan'?p.targets:data.targets.filter(t=>t.id===p.target_id);
  for(const t of targets || []){
    card.append(node('h4',t.title || t.id),row('写范围',t.scope.write.join('、') || '无'));
    for(const g of t.gates)card.append(row(g.id,g.cmd),row('执行条件',(g.network?'允许联网':'断网')+' · '+(g.deterministic?'确定性':'非确定性')));
  }
  if(p.proposal_type!=='plan'){
    card.append(row('受影响契约',p.impacted_contracts.join('、') || '目标要求人工审批'),row('候选提交',p.review_commit),
    node('h4','AST 导出符号变更'));
  if (!p.symbol_diff.length) card.append(node('p','无符号变更','meta'));
  for (const d of p.symbol_diff) {
    card.append(row(d.path,d.name));
    if (d.before != null) card.append(node('code','− '+d.before,'block diff-old'));
    if (d.after != null) card.append(node('code','+ '+d.after,'block diff-new'));
  }
  card.append(node('h4','强制回归命令'));
  const commands = p.required_regressions.flatMap(([id,gates]) => gates.map(g => id+' / '+g.id+' · '+g.cmd));
  card.append(list(commands,'无额外回归命令'));
  }
  if (p.status === 'pending_human') {
    const decision = node('select');
    for (const [value,title] of [['approve','批准签名'],['reject','拒绝签名']]) {
      const opt = node('option',title); opt.value = value; decision.append(opt);
    }
    const cmd = node('pre',signCommand(p,'approve'),'codebox');
    const signature = node('textarea'); signature.rows = 4; signature.spellcheck = false;
    signature.placeholder = '-----BEGIN SSH SIGNATURE-----';
    const file = node('input'); file.type = 'file'; file.accept = '.sig,text/plain';
    file.onchange = async () => {
      try { if (file.files[0]) signature.value = await file.files[0].text(); }
      catch(e) { message(e.message,true); }
    };
    const actions = node('div',null,'actions');
    const send = async choice => {
      if (!signature.value.trim()) throw Error('请粘贴对应操作的 OpenSSH 分离签名');
      const result = await api('/api/proposals/'+enc(p.proposal_id)+'/'+choice,{signature:signature.value});
      await refresh(); await openContracts();
      message(choice === 'approve'?'签名验证成功 · '+(labels[result.status] || result.status):'提案已拒绝');
    };
    const approve = button('验证签名并执行回归签收',()=>send('approve'),'primary');
    const reject = button('拒绝提案',()=>send('reject'),'danger');
    actions.append(approve,reject);
    decision.onchange = () => { cmd.textContent = signCommand(p,decision.value); signature.value = ''; };
    if(passkeys){
      for(const [choice,label] of [['approve','批准'],['reject','拒绝']]){
        card.append(button('使用 Touch ID / Passkey '+label,async()=>{
          const path='/api/proposals/'+enc(p.proposal_id)+'/'+choice;
          const options=await api(path+'/challenge',{});
          const challenge=options.challenge;
          options.challenge=decode64(challenge);
          options.allowCredentials=options.allowCredentials.map(c=>({...c,id:decode64(c.id)}));
          const c=await navigator.credentials.get({publicKey:options});
          await api(path+'/assertion',{credentialId:encode64(c.rawId),challenge,
            authenticatorData:encode64(c.response.authenticatorData),clientDataJSON:encode64(c.response.clientDataJSON),
            signature:encode64(c.response.signature),userHandle:c.response.userHandle?encode64(c.response.userHandle):null});
          await refresh();await openContracts(p.proposal_id);message('提案已'+label);
        },choice==='approve'?'primary':'danger'));
      }
    }
    const ssh=node('div');
    ssh.append(node('h4','人工签名'),node('p','使用 allowed_signers 中 warden-human 对应的私钥。可将命令中的默认私钥路径替换为实际路径。','meta'),
      field('签名用途',decision),cmd,button('复制签名命令',async () => {
        await navigator.clipboard.writeText(cmd.textContent); message('已复制签名命令');
      }),field('从 .sig 文件导入',file),field('OpenSSH 分离签名',signature),actions);
    card.append(passkeys?drawer('改用 OpenSSH 命令行签名',ssh):ssh);
  }
  card.append(drawer('查看原始载荷',node('pre',JSON.stringify(p,null,2))));
  return card;
}
async function openContracts(proposalId) {
  passkeys=Boolean(prefix && window.PublicKeyCredential && (await api('/api/passkeys')).configured);
  const ledger = await api('/api/contracts'), body = modal('契约账本');
  body.append(node('h3','契约审批 · '+data.proposals.length));
  const proposals = data.proposals.slice().reverse().sort((a,b) =>
    Number(b.status === 'pending_human')-Number(a.status === 'pending_human'));
  proposals.forEach(p => body.append(proposal(p)));
  if(proposalId)requestAnimationFrame(()=>{
    const card=$('proposal-'+proposalId);
    if(card){card.tabIndex=-1;card.focus();card.scrollIntoView({block:'start'});}
    else message('找不到此提案。',true);
  });
  if (!proposals.length) body.append(node('p','暂无跨轮契约提案','empty'));
  body.append(node('h3','已登记契约 · '+ledger.contracts.length));
  if (!ledger.contracts.length) body.append(node('p','目标签收后会在此登记契约。','empty'));
  for (const c of ledger.contracts) {
    const el = node('article',null,'ledger-card');
    el.append(node('h3',c.id+' · v'+c.version),row('来源目标',c.source_target),row('状态',c.active?'生效中':'已停用'),
      drawer('保护文件',list(c.protected_files)),drawer('保护符号',list(c.protected_symbols)),
      drawer('回归命令',list(c.regression_gates.map(g => typeof g === 'string'?g:g.cmd))));
    body.append(el);
  }
}
function draw() {
  if (!data) return;
  const done = data.targets.filter(t => signed(t.id)).length;
  $('project').textContent = data.project;
  $('progress').textContent = done+' / '+data.targets.length;
  $('meter').max = data.targets.length || 1; $('meter').value = done;
  $('leaseCount').textContent = data.leases.filter(l => liveStates.includes(l.status)).length;
  $('pendingCount').textContent = data.proposals.filter(p => p.status === 'pending_human').length;
  $('isolation').textContent = data.status.isolation_level || '待取证';
  $('isolation').title = data.status.isolation_reason || '';
  graphs(); renderDetail();
}
async function refresh() {
  if (refreshTask) { again = true; return refreshTask; }
  refreshTask = (async () => {
    do {
      again = false;
      const [next,status] = await Promise.all([api('/api/dashboard'),api('/api/status')]);
      data = {...next,status};
      if (!current()) { selectedTarget = data.targets[0]?.id; selectedGate = null; selectedAttestation = null; }
      if (selectedGate !== null && selectedGate !== receiptView && !current()?.gates.some(g => g.id === selectedGate)) selectedGate = null;
      draw();
      const r = viewedReceipt();
      if (selectedGate !== null && r && (r.attestation_id !== receipt?.attestation_id || r.valid !== receipt?.valid)) await loadReceipt(false);
    } while (again);
  })();
  try { await refreshTask; } finally { refreshTask = null; }
}
function scheduleRefresh() {
  if (timer) return;
  timer = setTimeout(() => { timer = null; refresh().catch(e=>message(e.message,true)); },130);
}
function eventRows() {
  const filter = $('filter').value;
  const rows = history.filter(e => !filter || (filter === 'cache' ? e.event_type === 'gate.finished' && e.payload.cache_hit :
    e.event_type.split('.')[0] === filter));
  $('eventCount').textContent = rows.length;
  const nodes = rows.map(e => {
    const line = node('div',null,'event-row'), p = e.payload;
    const details = [e.target_id, p.gate_id, p.cache_hit?'CAS 命中 '+ms(p.cache_lookup_us):'',
      p.status, p.error, p.message, p.text, p.lease_id?.slice?.(0,8),p.proposal_id?.slice?.(0,8)]
      .filter(Boolean).join(' · ') || e.actor;
    line.append(node('time',new Date(e.ts_ms).toLocaleTimeString('zh-CN',{hour12:false})),
      node('span',e.event_type,'event-kind'),node('span',details));
    return line;
  });
  $('events').replaceChildren(...(nodes.length?nodes:[node('p','等待匹配的事件…','empty')]));
  if ($('follow').checked) $('events').scrollTop = $('events').scrollHeight;
}
function connection(live,text) {
  $('connection').classList.toggle('live',live);
  $('connection').lastElementChild.textContent = text;
}
function pulse() {
  connection(true,'守护进程在线');
  clearTimeout(pulseTimer);
  pulseTimer = setTimeout(()=>connection(false,'等待心跳'),35000);
}
function connect() {
  if (stream) return;
  stream = new EventSource(prefix+'/api/events?after='+Math.max(0,data.cursor-60));
  stream.onopen = () => { pulse(); scheduleRefresh(); };
  stream.addEventListener('heartbeat',pulse);
  let frame;
  stream.onmessage = ({data:raw}) => {
    pulse();
    const e = JSON.parse(raw);
    history.push(e);
    if (history.length > 250) history.shift();
    if (!frame) frame = requestAnimationFrame(()=>{ frame = null; eventRows(); });
    if (e.event_type === 'verify.completed' && submitting.delete(e.payload.lease_id)) {
      const p = e.payload;
      const text = p.target_id+' · '+(p.error || labels[p.status] || p.status);
      $('notice').textContent = text;
      $('notice').hidden = false;
      $('notice').classList.toggle('error',p.status === 'failed');
    }
    if (e.event_type.startsWith('advisory.')) {
      if (selectedGate !== null) loadReceipt(false);
    } else if (e.event_type !== 'hook' && e.id > data.cursor) scheduleRefresh();
  };
  stream.onerror = () => { clearTimeout(pulseTimer); connection(false,'连接中断 · 重连中'); };
}
async function start() {
  try { await refresh(); connect(); } catch (e) { connection(false,'连接失败'); message(e.message,true); }
}
const receiptView = Symbol('attestation');
$('close').onclick = () => $('modal').close();
$('edit').onclick = () => editPlan().catch(e=>message(e.message,true));
$('contracts').onclick = () => openContracts().catch(e=>message(e.message,true));
$('refresh').onclick = start;
$('tag').onclick = tagDialog;
$('filter').onchange = eventRows;
for (const [id,factor] of [['smaller',.8],['fit',0],['larger',1.25]]) {
  $(id).onclick = () => { zoom = factor?Math.max(.4,Math.min(3,zoom*factor)):1; graphs(); };
}
const theme = localStorage.getItem('warden-theme') || (matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');
document.documentElement.dataset.theme = theme;
$('theme').onclick = () => {
  const next = document.documentElement.dataset.theme === 'dark'?'light':'dark';
  document.documentElement.dataset.theme = next; localStorage.setItem('warden-theme',next);
};
for (const state of ['blocked','ready','active','verifying','verified','pending_human','suspended_spin_loop']) {
  const item = node('span'); item.dataset.state = state;
  item.append(node('i'),labels[state]); $('legend').append(item);
}
let graphWidth;
new ResizeObserver(entries => {
  const width = entries[0].contentRect.width;
  if (width !== graphWidth) { graphWidth = width; graphs(); }
}).observe($('targetGraph'));
start().then(()=>{const id=new URLSearchParams(location.search).get('proposal');if(data && id)openContracts(id).catch(e=>message(e.message,true));});
