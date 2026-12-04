import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {runInNewContext} from 'node:vm';

const asset = file => readFileSync(new URL('../crates/warden-cli/web/' + file, import.meta.url), 'utf8');
const script = asset('hub.js');
const html = asset('hub.html');

class Element {
  children = [];
  dataset = {};
  attributes = new Map();
  parentElement = {hidden: true};
  setAttribute(name, value) { this.attributes.set(name, value); }
  getAttribute(name) { return this.attributes.get(name); }
  hasAttribute(name) { return this.attributes.has(name); }
  removeAttribute(name) { this.attributes.delete(name); }
  set src(value) { this.setAttribute('src', value); }
  append(child) { this.children.push(child); }
  replaceChildren(...children) { this.children = children; }
}

function project(repo_id, status) {
  return {repo_id, status, root_path: '/work/' + repo_id, pending_count: 0};
}

async function hub(rows, search) {
  const dom = Object.fromEntries(Array.from(html.matchAll(/ id="([^"]+)"/g), m => [m[1], new Element()]));
  const state = {rows, confirmed: false, calls: [], prompts: []};
  let poll;
  const fetch = async (url, options) => {
    const method = options?.method || 'GET';
    state.calls.push([method, url]);
    if (url === '/api/hub/projects') {
      return {ok: true, json: async () => ({projects: structuredClone(state.rows)})};
    }
    if (method === 'DELETE') {
      if (state.conflict) return {ok: false, status: 409, json: async () => ({error: '守护进程仍在运行'})};
      state.rows = state.rows.filter(row => !url.endsWith('/' + row.repo_id));
    } else {
      const row = state.rows.find(row => url === '/projects/' + row.repo_id + '/api/status');
      assert.ok(row, url);
      row.status = 'online';
    }
    return {ok: true};
  };
  runInNewContext(script, {
    document: {getElementById: id => dom[id], createElement: () => new Element()},
    location: {search}, history: {replaceState: (_state, _title, url) => { state.url = url; }},
    confirm: msg => { state.prompts.push(msg); return state.confirmed; },
    URLSearchParams, fetch, setTimeout: fn => { poll = fn; }
  });
  await new Promise(resolve => setImmediate(resolve));
  return {dom, state, poll: () => poll()};
}

test('missing selection confirms removal, refreshes and switches to the online console', async () => {
  const {dom, state} = await hub([
    project('old', 'missing'), project('asleep', 'offline'), project('live', 'online')
  ], '?repo=old&proposal=old-proposal');
  assert.equal(dom.console.hidden, true);
  assert.equal(dom.remove.parentElement.hidden, false);
  assert.equal(dom.wake.parentElement.hidden, true);
  assert.match(dom['project-status'].textContent, /路径已缺失.*\/work\/old/);
  await dom.remove.onclick();
  assert.match(state.prompts[0], /仅移除登记记录，不删除本地目录或文件/);
  assert.deepEqual(state.calls, [['GET', '/api/hub/projects']]);
  state.confirmed = true;
  await dom.remove.onclick();
  assert.deepEqual(state.calls.slice(-2), [['DELETE', '/api/hub/projects/old'], ['GET', '/api/hub/projects']]);
  assert.deepEqual(dom.projects.children.map(e => e.dataset.id), ['asleep', 'live']);
  assert.equal(dom.console.getAttribute('src'), '/projects/live/console');
  assert.equal(state.url, '/?repo=live');
});

test('offline deep link waits for explicit wake and preserves the approval link', async () => {
  const {dom, state, poll} = await hub([project('sleeping', 'offline')], '?repo=sleeping&proposal=abc');
  assert.match(dom['project-status'].textContent, /离线.*唤醒项目/);
  assert.equal(dom.wake.parentElement.hidden, false);
  assert.equal(dom.console.hasAttribute('src'), false);
  await poll();
  assert.ok(state.calls.every(([, url]) => url === '/api/hub/projects'));
  await dom.wake.onclick();
  assert.equal(dom.console.getAttribute('src'), '/projects/sleeping/console?proposal=abc');
  state.rows[0].status = 'missing';
  await poll();
  assert.equal(dom.console.hasAttribute('src'), false);
  assert.equal(dom.remove.parentElement.hidden, false);
  state.confirmed = true;
  await dom.remove.onclick();
  assert.equal(dom.console.hidden, true);
  assert.equal(dom.remove.parentElement.hidden, true);
  assert.equal(dom.projects.children.length, 0);
  assert.match(dom['project-status'].textContent, /打开 Git 仓库/);
  assert.equal(state.url, '/');
});

test('a refused removal keeps the tab and displays the server explanation', async () => {
  const {dom, state} = await hub([project('busy', 'offline')], '?repo=busy');
  state.conflict = state.confirmed = true;
  await dom.remove.onclick();
  assert.equal(dom.projects.children.length, 1);
  assert.equal(dom['hub-feedback'].hidden, false);
  assert.match(dom['hub-feedback'].textContent, /守护进程仍在运行/);
  assert.equal(dom.remove.disabled, false);
});
