import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const src = path.join(here, 'src');
const read = (f) => fs.readFileSync(path.join(src, f), 'utf8');

const tpl = read('index.template.html');
const css = read('styles.css');
const jsParts = ['app-core.js', 'app-ops.js', 'app-more.js', 'app-network.js', 'app-ai.js'];
const js = jsParts.map(f => `\n/* ---- ${f} ---- */\n` + read(f)).join('\n');

let html = tpl.replace('/*__CSS__*/', () => css).replace('/*__JS__*/', () => js);
const out = path.join(here, 'micromanagement-demo.html');
fs.writeFileSync(out, html, 'utf8');
// Also extract the combined script to check syntax with node --check if wanted.
fs.writeFileSync(path.join(here, '.combined-check.js'), js, 'utf8');
console.log('built', out, 'bytes=', Buffer.byteLength(html, 'utf8'), 'features=', (js.match(/phase: 'M/g) || []).length);
