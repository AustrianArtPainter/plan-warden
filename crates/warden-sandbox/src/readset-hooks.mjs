// Node 18.19/20 loaders run in a distinct worker with its own builtin modules.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const root = fs.realpathSync(process.env.WARDEN_READSET_ROOT);
export async function load(url, context, next) {
  const result = await next(url, context);
  if (url.startsWith('file:')) {
    const absolute = fs.realpathSync(fileURLToPath(url));
    const pkg = process.env.WARDEN_PACKAGES;
    const volume = pkg && absolute.startsWith(pkg + path.sep) ? pkg : root;
    if (absolute.startsWith(volume + path.sep)) {
      const files = [absolute];
      for (let dir = path.dirname(absolute); dir === volume || dir.startsWith(volume + path.sep); dir = path.dirname(dir)) {
        const pkg = path.join(dir, 'package.json');
        if (fs.existsSync(pkg)) files.push(pkg);
      }
      for (const file of files) fs.appendFileSync(process.env.WARDEN_READSET_OUT, JSON.stringify((volume === root ? '' : 'node_modules/') + path.relative(volume,file).split(path.sep).join('/'))+'\n');
    }
  }
  return result;
}
