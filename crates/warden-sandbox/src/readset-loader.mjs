// Preloaded in Node, test-runner children and workers via NODE_OPTIONS.
import fs from 'node:fs';
import childProcess from 'node:child_process';
import path from 'node:path';
import Module, { register, syncBuiltinESMExports } from 'node:module';
import { fileURLToPath } from 'node:url';

const root = fs.realpathSync(process.env.WARDEN_READSET_ROOT);
const packages = process.env.WARDEN_PACKAGES;
function logical(absolute) {
  if (packages && absolute.startsWith(packages + path.sep)) {
    return 'node_modules/' + path.relative(packages, absolute).split(path.sep).join('/');
  }
  if (absolute.startsWith(root + path.sep)) return path.relative(root, absolute).split(path.sep).join('/');
}
const fd = fs.openSync(process.env.WARDEN_READSET_OUT, 'a');
const write = fs.writeSync.bind(fs);
const stat = fs.statSync.bind(fs);
const real = fs.realpathSync.native;
const seen = new Set();
function record(value) {
  if (value instanceof URL) {
    if (value.protocol !== 'file:') return;
    value = fileURLToPath(value);
  }
  if (Buffer.isBuffer(value)) value = value.toString();
  if (typeof value !== 'string') return;
  try {
    const absolute = real(value);
    const rel = logical(absolute);
    if (!rel || rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel) || seen.has(rel)) return;
    if (!stat(absolute).isFile()) return;
    seen.add(rel);
    write(fd, JSON.stringify(rel.split(path.sep).join('/')) + '\n');
  } catch { /* A failed lookup has no file contents to bind. */ }
}
function moduleFile(name) {
  if (typeof name !== 'string' || !path.isAbsolute(name)) return;
  record(name);
  for (let dir = path.dirname(name); dir === root || logical(dir); dir = path.dirname(dir)) {
    record(path.join(dir, 'package.json'));
  }
}
function observe(object, name, isRead = () => true) {
  const original = object[name];
  if (typeof original !== 'function') return;
  object[name] = function(...args) {
    if (isRead(args[1])) record(args[0]);
    return Reflect.apply(original, this, args);
  };
}
for (const name of ['readFile','readFileSync','createReadStream','copyFile','copyFileSync','openAsBlob']) observe(fs,name);
for (const name of ['readFile','copyFile']) observe(fs.promises,name);
const readable = flags => typeof flags === 'number' ? (flags & 3) !== 1 : !flags || flags.startsWith('r') || flags.includes('+');
observe(fs,'open',readable);
observe(fs,'openSync',readable);
observe(fs.promises,'open',readable);
const resolve = Module._resolveFilename;
Module._resolveFilename = function(...args) {
  const result = Reflect.apply(resolve, this, args);
  moduleFile(result);
  return result;
};
// Native extensions and non-Node subprocesses can read without going through
// these JS APIs. Signal conservative evidence coverage for the whole gate.
const partial = () => write(fd, '{"partial":true}\n');
for (const name of ['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork']) {
  const fn = childProcess[name];
  childProcess[name] = function(command,...args) {
    const opts = args.find(v => v && typeof v === 'object' && !Array.isArray(v));
    const node = name === 'fork' || [process.execPath,'node','node.exe'].includes(command);
    if (!node || opts?.shell || (opts?.env && opts.env.NODE_OPTIONS !== process.env.NODE_OPTIONS)) partial();
    return Reflect.apply(fn,this,[command,...args]);
  };
}
const dlopen = process.dlopen;
process.dlopen = function(...args) {
  partial();
  return Reflect.apply(dlopen, this, args);
};
syncBuiltinESMExports();
if (typeof Module.registerHooks === 'function') {
  Module.registerHooks({load(url, ctx, next) {
    const result = next(url,ctx);
    if (url.startsWith('file:')) moduleFile(fileURLToPath(url));
    return result;
  }});
} else {
  register(new URL('./readset-hooks.mjs', import.meta.url));
}
if (process.argv[1]) moduleFile(path.resolve(process.argv[1]));
write(fd, JSON.stringify({node_version:process.version})+'\nnull\n');
