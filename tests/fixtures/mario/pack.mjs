import fs from 'node:fs';
const game = fs.readFileSync('world.mjs', 'utf8').replace('export function', 'function');
const audio = fs.readFileSync('audio.mjs', 'utf8').replace('export function', 'function');
fs.writeFileSync('World-1-1.html', '<title>World 1-1</title><main>World 1-1</main><script>' + game + audio + '</script>');
