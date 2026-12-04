'use strict';
const byId = id => document.getElementById(id);
const nav = byId('projects'), frame = byId('console'), panel = byId('empty');
const wake = byId('wake'), remove = byId('remove'), feedback = byId('hub-feedback');
const labels = {online: '在线', offline: '离线', missing: '路径失效'};
const query = new URLSearchParams(location.search);
let active = query.get('repo'), proposal = query.get('proposal');
let projects = [], snapshot, generation = 0, hadSelection = false;

function select(id, approval = null) {
  active = id;
  proposal = approval;
  const params = new URLSearchParams();
  if (id) params.set('repo', id);
  if (approval) params.set('proposal', approval);
  history.replaceState(null, '', id ? '/?' + params : '/');
  feedback.hidden = true;
  render();
}

function render() {
  const project = projects.find(p => p.repo_id === active);
  for (const button of nav.children) {
    button.setAttribute('aria-current', String(button.dataset.id === active));
  }
  if (project) hadSelection = true;
  const online = project?.status === 'online';
  panel.hidden = online;
  frame.hidden = !online;
  wake.parentElement.hidden = project?.status !== 'offline';
  remove.parentElement.hidden = !project || online;
  if (online) {
    const src = '/projects/' + encodeURIComponent(active) + '/console' +
      (proposal ? '?proposal=' + encodeURIComponent(proposal) : '');
    if (frame.getAttribute('src') !== src) frame.src = src;
    return;
  }
  if (frame.hasAttribute('src')) frame.removeAttribute('src');
  let text;
  if (project?.status === 'missing') {
    text = '项目路径已缺失或已不再是有效仓库：' + project.root_path + '。请恢复原路径，或从 Hub 移除登记。';
  } else if (project) {
    text = '项目离线：' + project.root_path + '。可点击“唤醒项目”，或在项目目录运行 warden daemon。';
  } else if (active) {
    text = '此链接对应的项目尚未登记。';
  } else if (projects.length) {
    text = '暂无可用项目。请选择路径失效的标签管理登记。';
  } else {
    text = '在 Codex 中打开 Git 仓库后，项目会出现在这里。';
  }
  byId('project-status').textContent = text;
}

function tab(project) {
  const button = document.createElement('button');
  button.dataset.id = project.repo_id;
  button.textContent = project.root_path.split(/[\\/]/).pop() + ' · ' + labels[project.status];
  button.title = project.root_path;
  if (project.pending_count) {
    const count = document.createElement('span');
    count.className = 'pending';
    count.textContent = project.pending_count;
    count.title = '待审批';
    button.append(count);
  }
  button.onclick = () => select(project.repo_id);
  return button;
}

async function update() {
  const request = ++generation;
  const response = await fetch('/api/hub/projects');
  if (!response.ok) throw Error('读取项目失败 · HTTP ' + response.status);
  const data = await response.json();
  if (request !== generation) return;
  if (feedback.dataset.source === 'list') feedback.hidden = true;
  projects = data.projects;
  const key = JSON.stringify(projects.map(p => [p.repo_id, p.root_path, p.status, p.pending_count]));
  if (key !== snapshot) {
    nav.replaceChildren(...projects.map(tab));
    snapshot = key;
  }
  if (!active || (hadSelection && !projects.some(p => p.repo_id === active))) {
    const next = projects.find(p => p.status === 'online') || projects.find(p => p.status === 'offline');
    if (next || active) return select(next?.repo_id || null);
  }
  render();
}

function report(message, source) {
  feedback.dataset.source = source;
  feedback.textContent = message;
  feedback.hidden = false;
}

async function act(removing) {
  const project = projects.find(p => p.repo_id === active);
  if (!project) return;
  if (removing && !confirm('从 Hub 移除 ' + project.root_path + '？仅移除登记记录，不删除本地目录或文件。')) return;
  wake.disabled = remove.disabled = true;
  feedback.hidden = true;
  const id = encodeURIComponent(project.repo_id);
  try {
    const response = removing
      ? await fetch('/api/hub/projects/' + id, {method: 'DELETE'})
      : await fetch('/projects/' + id + '/api/status');
    if (!response.ok && !(removing && response.status === 404)) {
      const detail = await response.json().catch(() => ({}));
      if (active === project.repo_id) report(detail.error || '项目操作失败，请刷新后重试。', 'action');
      return;
    }
    await update();
  } catch {
    if (active === project.repo_id) report('无法与 Hub 通信，请刷新项目列表后重试。', 'action');
  } finally {
    wake.disabled = remove.disabled = false;
  }
}
wake.onclick = () => act(false);
remove.onclick = () => act(true);
async function poll() {
  try { await update(); } catch { report('读取 Hub 项目列表失败，正在重试。', 'list'); }
  setTimeout(poll, 4000);
}
poll();
