import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const here = path.dirname(fileURLToPath(import.meta.url));
const htmlPath = path.join(here, 'micromanagement-demo.html');
const fileUrl = 'file:///' + htmlPath.replace(/\\/g, '/') + '#map';
const port = 9334;
const profile = path.join(process.env.TEMP || 'C:/Windows/Temp', 'mmr-mobile-' + Date.now());
const chrome = spawn('C:/Program Files/Google/Chrome/Application/chrome.exe', ['--headless=new', '--disable-gpu', '--no-first-run', '--hide-scrollbars', `--remote-debugging-port=${port}`, '--window-size=400,844', `--user-data-dir=${profile}`, fileUrl], { stdio: 'ignore' });
const sleep = ms => new Promise(r => setTimeout(r, ms));
let t; for (let i = 0; i < 60; i++) { try { const arr = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json(); t = arr.find(x => x.type === 'page' && x.url.includes('micromanagement')); if (t) break; } catch (e) { } await sleep(250); }
const ws = new WebSocket(t.webSocketDebuggerUrl); await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
let id = 0; const pend = new Map(); ws.onmessage = e => { const m = JSON.parse(e.data); if (m.id && pend.has(m.id)) { const p = pend.get(m.id); pend.delete(m.id); m.error ? p.rej(new Error(JSON.stringify(m.error))) : p.res(m.result); } };
const send = (method, params = {}) => new Promise((res, rej) => { const i = ++id; pend.set(i, { res, rej }); ws.send(JSON.stringify({ id: i, method, params })); });
const ev = async expr => { const r = await send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true }); if (r.exceptionDetails) throw new Error(r.exceptionDetails.text); return r.result.value; };
await send('Runtime.enable'); await send('Page.enable');
await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
await sleep(500);
const m = await ev(`(() => { const v=document.querySelector('#view'), h=document.querySelector('.hero'), tb=document.querySelector('.topbar'), sb=document.querySelector('#sidebar'), mn=document.querySelector('.main'); return { innerWidth, outerWidth, clientWidth: document.documentElement.clientWidth, scrollWidth: document.documentElement.scrollWidth, heroW: h?.getBoundingClientRect().width, heroScrollW: h?.scrollWidth, topbarW: tb?.getBoundingClientRect().width, topbarScrollW: tb?.scrollWidth, viewW: v?.getBoundingClientRect().width, mainW: mn?.getBoundingClientRect().width, sidebarTransform: getComputedStyle(sb).transform }; })()`);
console.log(JSON.stringify(m, null, 2));
const shot = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
fs.writeFileSync(path.join(here, 'shots', 'mobile-cdp-map.png'), Buffer.from(shot.data, 'base64'));
// open sidebar then shot
await ev(`toggleNav()`); await sleep(350);
const shot2 = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
fs.writeFileSync(path.join(here, 'shots', 'mobile-cdp-nav.png'), Buffer.from(shot2.data, 'base64'));
ws.close(); try { spawnSync('taskkill', ['/PID', String(chrome.pid), '/T', '/F'], { stdio: 'ignore' }); } catch (e) { }
setTimeout(() => process.exit(0), 300);
