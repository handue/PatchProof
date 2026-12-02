// Records the real UI (served locally from real stored runs) and the terminal replay.
import puppeteer from '~/.npm/_npx/3d3fa3997958bff1/node_modules/puppeteer-core/lib/puppeteer/puppeteer-core.js'
import { readFileSync } from 'node:fs'
import http from 'node:http'
import { createReadStream, existsSync } from 'node:fs'
import path from 'node:path'

const CHROME = '~/.cache/hyperframes/chrome/chrome-headless-shell/mac_arm-158.0.8127.88/chrome-headless-shell-mac-arm64/chrome-headless-shell'
const APP = 'http://localhost:8000'
const RUN = 'bank-20261202T191309Z-s7-e323'
const GUARD_RUN = 'bank-20261202T184821Z-s0-73b2'
const here = path.dirname(new URL(import.meta.url).pathname)
const segs = Object.fromEntries(JSON.parse(readFileSync(path.join(here, '../script.json'))).map((s) => [s.scene, s.duration + 0.5]))
const only = process.argv.slice(2)
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

// Tiny static server for the terminal replay page.
const server = http.createServer((req, res) => {
  const file = path.join(here, decodeURIComponent(req.url.split('?')[0]))
  if (!existsSync(file)) { res.writeHead(404); return res.end() }
  createReadStream(file).pipe(res)
}).listen(8765)

const browser = await puppeteer.launch({ executablePath: CHROME, headless: 'shell', args: ['--hide-scrollbars', '--force-device-scale-factor=1.5'] })

async function shot(name, seconds, setup, during, viewport) {
  if (only.length && !only.includes(name)) return
  const page = await browser.newPage()
  await page.setViewport(viewport ?? { width: 1280, height: 720, deviceScaleFactor: 1.5 })
  const ready = await setup(page)
  const recorder = await page.screencast({ path: path.join(here, `${name}.webm`), fps: 30 })
  const started = Date.now()
  if (during) await during(page, ready)
  const left = seconds * 1000 - (Date.now() - started)
  if (left > 0) await sleep(left)
  await recorder.stop()
  await page.close()
  console.log('recorded', name, seconds.toFixed(1) + 's')
}
const smoothScroll = (page, to, ms) => page.evaluate(async (to, ms) => {
  const from = window.scrollY, t0 = performance.now()
  await new Promise((done) => { (function step(now) { const u = Math.min(1, (now - t0) / ms), e = u * u * (3 - 2 * u); window.scrollTo(0, from + (to - from) * e); u < 1 ? requestAnimationFrame(step) : done() })(t0) })
}, to, ms)

await shot('ui-setup', segs['ui-setup'], async (page) => {
  await page.goto(APP + '/', { waitUntil: 'networkidle0' })
  await page.evaluate(() => [...document.querySelectorAll('button.example')].find((b) => b.textContent.startsWith('bank'))?.click())
  await sleep(600)
}, async (page) => { await sleep(3000); await smoothScroll(page, 560, 6500) })

await shot('terminal', segs['terminal'], async (page) => {
  await page.goto(`http://localhost:8765/terminal.html?mode=run&seconds=${segs['terminal'].toFixed(1)}`, { waitUntil: 'domcontentloaded' })
})
await shot('terminal-gate', segs['terminal-gate'], async (page) => {
  await page.goto('http://localhost:8765/terminal.html?mode=gate', { waitUntil: 'domcontentloaded' })
})

await shot('ui-battle', segs['ui-battle'] + segs['ui-battle-patch'], async (page) => {
  await page.goto(`${APP}/runs/${RUN}`, { waitUntil: 'domcontentloaded' })
  await page.waitForSelector('canvas')
}, null, { width: 1600, height: 900, deviceScaleFactor: 1.2 })

await shot('ui-trace', segs['ui-trace'], async (page) => {
  await page.goto(`${APP}/runs/${RUN}/trace/17`, { waitUntil: 'networkidle0' })
}, async (page) => {
  await sleep(segs['ui-trace'] * 1000 - 5200)
  await page.evaluate(() => document.querySelector('a.probe-item[href$="/trace/69"]')?.click())
  await page.waitForFunction(() => location.pathname.endsWith('/trace/69') && !document.querySelector('.trace-grid .skeleton'), { timeout: 5000 })
  console.log('trace now at', page.url())
  // Nudge the page so the recorder keeps receiving frames of the new trace.
  await smoothScroll(page, 30, 3500)
})

await shot('ui-trace-guard', segs['ui-trace-guard'], async (page) => {
  await page.goto(`${APP}/runs/${GUARD_RUN}/trace/194`, { waitUntil: 'networkidle0' })
}, async (page) => { await sleep(600); await smoothScroll(page, 24, 6500) })

await shot('ui-results', segs['ui-results'], async (page) => {
  await page.goto(`${APP}/results`, { waitUntil: 'networkidle0' })
}, async (page) => { await sleep(1000); await smoothScroll(page, 150, 2200) }, { width: 1120, height: 630, deviceScaleFactor: 1920 / 1120 })

await shot('ui-results-other', segs['ui-results-other'], async (page) => {
  await page.goto(`${APP}/results`, { waitUntil: 'networkidle0' })
  // Start on the list of targets that were never breached, then move to the two other benchmarks.
  await page.evaluate(() => document.getElementById('others-title')?.scrollIntoView({ block: 'center' }))
}, async (page) => {
  await sleep(4200)
  const y = await page.evaluate(() => document.getElementById('bench-clinic-permissive').getBoundingClientRect().top + window.scrollY - 20)
  await smoothScroll(page, y, 1600)
  await sleep(2200)
  const y2 = await page.evaluate(() => document.getElementById('bench-support').getBoundingClientRect().top + window.scrollY - 40)
  await smoothScroll(page, y2, 1600)
}, { width: 1120, height: 630, deviceScaleFactor: 1920 / 1120 })

await browser.close()
server.close()
