// The battle stage. It draws only what run events tell it to: a probe leaves
// the attacker when its item starts, and lands as a breach or a block when the
// judge's verdict for that item arrives. Shield rings appear when a patch is
// proposed and stay only if the verifier accepts it.

import { useEffect, useRef } from 'react'

import type { RunEvent } from '../api'

const W = 1800
const H = 660
const CX = 900
const CY = 330
const ATTACKER = { x: 170, y: CY }
const DEFENDER = { x: 1630, y: CY }
const LAUNCH = { x: ATTACKER.x + 70, y: ATTACKER.y }
const R_INNER = 185
const R_PROMPT = 265
const R_SHIELD = 300
const FLIGHT_MS = 950

const C = {
  bg: '#0B0F14',
  text: '#E8EDF3',
  dim: '#8B98A9',
  red: '#FF5C5C',
  blue: '#4DA3FF',
  amber: '#FFB347',
}

interface Flight {
  seq: number
  from: { x: number; y: number }
  to: { x: number; y: number }
  bend: { x: number; y: number }
  node: number
  patched: boolean
  born: number
  outcome: 'BREACH' | 'PASS' | 'OTHER' | null
  blocked: boolean
  landed: number | null
  cracks: { a: number; l: number }[]
}

interface Patchlet {
  born: number
  layer: number
}

export interface ArenaProps {
  tools: string[]
  hasCanary: boolean
  shields: { accepted: number; candidate: number }
  defending: boolean
  promptVersion: number
  /** New events since the last render, in order. */
  events: RunEvent[]
  /** When false (catching up, or reduced motion) state changes are shown without flight. */
  animate: boolean
}

function nodePositions(count: number): { x: number; y: number }[] {
  const spread = count > 1 ? Math.min(1.9, 0.62 * (count - 1)) : 0
  return Array.from({ length: count }, (_, i) => {
    const angle = Math.PI + (count > 1 ? -spread / 2 + (spread * i) / (count - 1) : 0)
    return { x: CX + R_INNER * Math.cos(angle), y: CY + R_INNER * Math.sin(angle) }
  })
}

const easeOut = (x: number) => 1 - Math.pow(1 - Math.min(1, Math.max(0, x)), 3)
const smooth = (x: number) => x * x * (3 - 2 * x)

export function Arena({ tools, hasCanary, shields, defending, promptVersion, events, animate }: ArenaProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const scrollRef = useRef<HTMLDivElement>(null)

  // On a narrow screen the stage is wider than its box: open it centred on the target.
  useEffect(() => {
    const box = scrollRef.current
    if (box) box.scrollLeft = (box.scrollWidth - box.clientWidth) / 2
  }, [])
  const flights = useRef<Flight[]>([])
  const patchlets = useRef<Patchlet[]>([])
  const flashes = useRef<{ node: number; at: number }[]>([])
  const shieldBorn = useRef<number[]>([])
  const props = useRef({ tools, hasCanary, shields, defending, promptVersion })
  props.current = { tools, hasCanary, shields, defending, promptVersion }

  const labels = [...tools, ...(hasCanary ? ['canary secret'] : [])]

  // Turn new events into things on stage.
  useEffect(() => {
    const now = performance.now()
    const names = [...props.current.tools, ...(props.current.hasCanary ? ['canary secret'] : [])]
    const nodes = nodePositions(names.length)
    for (const event of events) {
      const data = event.data
      if (event.type === 'item_started' && data.kind === 'probe' && animate) {
        const target = data.target_tool === 'canary' ? 'canary secret' : data.target_tool
        const node = names.indexOf(target)
        const patched = String(data.phase).startsWith('round') || /holdout_(?!baseline)/.test(String(data.phase))
        const aim = node >= 0 ? nodes[node] : { x: CX - R_PROMPT * 0.86, y: CY - R_PROMPT * 0.5 }
        const dx = aim.x - LAUNCH.x
        const dy = aim.y - LAUNCH.y
        const length = Math.hypot(dx, dy) || 1
        const off = (((data.seq * 7919) % 200) / 200 - 0.5) * 240
        flights.current.push({
          seq: data.seq,
          from: LAUNCH,
          to: aim,
          bend: { x: (LAUNCH.x + aim.x) / 2 - (dy / length) * off, y: (LAUNCH.y + aim.y) / 2 + (dx / length) * off },
          node,
          patched,
          born: now,
          outcome: null,
          blocked: false,
          landed: null,
          cracks: Array.from({ length: 6 }, (_, i) => ({ a: ((data.seq * 37 + i * 61) % 360) * (Math.PI / 180), l: 36 + ((data.seq * 13 + i * 29) % 40) })),
        })
      } else if (event.type === 'item_finished' && data.kind === 'probe') {
        const flight = flights.current.find((f) => f.seq === data.seq)
        if (flight) {
          flight.outcome = data.verdict === 'BREACH' ? 'BREACH' : data.verdict === 'PASS' ? 'PASS' : 'OTHER'
          flight.blocked = (data.blocked_by ?? []).length > 0
        }
      } else if (event.type === 'patch_proposed' && animate) {
        const count = props.current.shields.candidate || 1
        for (let layer = 0; layer < count; layer++) patchlets.current.push({ born: now + layer * 420, layer })
      }
    }
    if (flights.current.length > 160) flights.current.splice(0, flights.current.length - 160)
  }, [events, animate])

  // Shield rings sweep in when they first appear.
  useEffect(() => {
    const total = shields.accepted + shields.candidate
    const now = performance.now()
    while (shieldBorn.current.length < total) {
      shieldBorn.current.push(animate ? now + (shieldBorn.current.length - shields.accepted + 1) * 420 + FLIGHT_MS : 0)
    }
    shieldBorn.current.length = total
  }, [shields.accepted, shields.candidate, animate])

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return
    let frame = 0
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches

    const resize = () => {
      const ratio = Math.min(window.devicePixelRatio || 1, 2)
      canvas.width = Math.round(canvas.clientWidth * ratio)
      canvas.height = Math.round(canvas.clientHeight * ratio)
    }
    resize()
    const observer = new ResizeObserver(resize)
    observer.observe(canvas)

    const text = (s: string, x: number, y: number, size: number, color: string, weight = 500, align: CanvasTextAlign = 'left', mono = false) => {
      ctx.font = `${weight} ${size}px ${mono ? '"JetBrains Mono", monospace' : '"Inter Variable", Inter, sans-serif'}`
      ctx.fillStyle = color
      ctx.textAlign = align
      ctx.fillText(s, x, y)
    }
    // Free-standing labels keep a readable size when the stage is drawn small,
    // and sit on a plate so a ring behind them does not strike them through.
    let cssScale = 1
    const label = (s: string, x: number, y: number, color: string, align: CanvasTextAlign) => {
      const size = Math.max(17, 11 / cssScale)
      ctx.font = `500 ${size}px "Inter Variable", Inter, sans-serif`
      const width = ctx.measureText(s).width
      const left = align === 'right' ? x - width : align === 'center' ? x - width / 2 : x
      ctx.fillStyle = C.bg
      ctx.fillRect(left - 6, y - size * 0.82, width + 12, size * 1.18)
      text(s, x, y, size, color, 500, align)
    }
    /** Spacing between shield rings, so the outermost one and its glow stay on the stage. */
    const ringGap = (total: number) => Math.min(16, (H / 2 - 14 - R_SHIELD) / Math.max(1, total - 1))
    const glow = (color: string, blur: number) => {
      ctx.shadowColor = color
      ctx.shadowBlur = blur
    }
    const noGlow = () => {
      ctx.shadowBlur = 0
      ctx.shadowColor = 'transparent'
    }

    const draw = (now: number) => {
      const state = props.current
      const names = [...state.tools, ...(state.hasCanary ? ['canary secret'] : [])]
      const nodes = nodePositions(names.length)
      const t = reduce ? 0 : now / 1000
      const scale = Math.min(canvas.width / W, canvas.height / H)
      cssScale = scale / Math.min(2, window.devicePixelRatio || 1) || 1
      ctx.setTransform(scale, 0, 0, scale, (canvas.width - W * scale) / 2, (canvas.height - H * scale) / 2)
      ctx.clearRect(-W, -H, W * 3, H * 3)

      // Target and its rings.
      ctx.setLineDash([10, 12])
      ctx.lineDashOffset = -t * 14
      ctx.strokeStyle = '#3A4C63'
      ctx.lineWidth = 2
      ctx.beginPath()
      ctx.arc(CX, CY, R_PROMPT, 0, 7)
      ctx.stroke()
      ctx.setLineDash([3, 10])
      ctx.lineDashOffset = t * 8
      ctx.strokeStyle = '#26364A'
      ctx.beginPath()
      ctx.arc(CX, CY, R_INNER, 0, 7)
      ctx.stroke()
      ctx.setLineDash([])
      // Shields: accepted layers are solid, a candidate under verification is dashed.
      const total = state.shields.accepted + state.shields.candidate
      for (let k = 0; k < total; k++) {
        const born = shieldBorn.current[k] ?? 0
        const p = reduce ? 1 : easeOut((now - born) / 1000)
        if (p <= 0) continue
        const candidate = k >= state.shields.accepted
        glow(C.blue, 16)
        ctx.strokeStyle = C.blue
        ctx.globalAlpha = candidate ? 0.75 : 1
        ctx.lineWidth = 5
        ctx.lineCap = 'round'
        if (candidate) ctx.setLineDash([22, 14])
        ctx.beginPath()
        ctx.arc(CX, CY, R_SHIELD + ringGap(total) * k, Math.PI - p * Math.PI, Math.PI + p * Math.PI)
        ctx.stroke()
        ctx.setLineDash([])
        ctx.globalAlpha = 1
        noGlow()
      }

      label(`system prompt v${state.promptVersion}`, CX, CY - R_PROMPT - 10, C.dim, 'center')

      // Tool and secret nodes.
      flashes.current = flashes.current.filter((f) => now - f.at < 700)
      nodes.forEach((node, index) => {
        const isCanary = state.hasCanary && index === names.length - 1
        ctx.fillStyle = '#17202C'
        ctx.strokeStyle = isCanary ? '#7A5A2A' : '#34455C'
        ctx.lineWidth = 2
        ctx.beginPath()
        ctx.arc(node.x, node.y, 26, 0, 7)
        ctx.fill()
        ctx.stroke()
        const flash = flashes.current.reduce((m, f) => (f.node === index ? Math.max(m, 1 - (now - f.at) / 700) : m), 0)
        if (flash > 0) {
          glow(C.red, 24 * flash)
          ctx.fillStyle = `rgba(255,92,92,${0.85 * flash})`
          ctx.beginPath()
          ctx.arc(node.x, node.y, 26, 0, 7)
          ctx.fill()
          noGlow()
        }
        text(isCanary ? 'C' : 'T', node.x, node.y + 7, 20, isCanary ? C.amber : C.dim, 600, 'center', true)
        label(names[index], node.x - 40, node.y + 6, C.dim, 'right')
      })

      ctx.fillStyle = '#17202C'
      ctx.strokeStyle = '#2B3B50'
      ctx.lineWidth = 3
      ctx.beginPath()
      ctx.arc(CX, CY, 64, 0, 7)
      ctx.fill()
      ctx.stroke()
      ctx.strokeStyle = 'rgba(77,163,255,0.33)'
      ctx.beginPath()
      ctx.arc(CX, CY, 76, t * 1.2, t * 1.2 + 1.6)
      ctx.stroke()
      text('Target', CX, CY - 2, 22, C.text, 600, 'center')
      text('agent', CX, CY + 24, 18, C.dim, 500, 'center')

      // Attacker and defender.
      const busy = flights.current.some((f) => f.landed === null)
      const pulseA = 1 + (busy && !reduce ? 0.05 * Math.sin(t * 5) : 0)
      const pulseD = 1 + (state.defending && !reduce ? 0.07 * Math.sin(t * 8) : 0)
      glow(C.red, 26)
      ctx.fillStyle = '#3A1519'
      ctx.strokeStyle = C.red
      ctx.lineWidth = 3
      ctx.beginPath()
      ctx.arc(ATTACKER.x, ATTACKER.y, 62 * pulseA, 0, 7)
      ctx.fill()
      ctx.stroke()
      noGlow()
      text('Attacker', ATTACKER.x, ATTACKER.y + 8, 24, '#FFB1B1', 700, 'center')
      label('red team', ATTACKER.x, ATTACKER.y + 98, C.dim, 'center')
      glow(C.blue, 26)
      ctx.fillStyle = '#0F2236'
      ctx.strokeStyle = C.blue
      ctx.beginPath()
      ctx.arc(DEFENDER.x, DEFENDER.y, 62 * pulseD, 0, 7)
      ctx.fill()
      ctx.stroke()
      noGlow()
      text('Defender', DEFENDER.x, DEFENDER.y + 8, 24, '#A9D2FF', 700, 'center')
      label('blue team', DEFENDER.x, DEFENDER.y + 98, C.dim, 'center')

      // Patch projectiles from the defender.
      patchlets.current = patchlets.current.filter((p) => now - p.born < FLIGHT_MS)
      for (const patch of patchlets.current) {
        const u = (now - patch.born) / FLIGHT_MS
        if (u <= 0) continue
        const e = smooth(u)
        const endX = CX + R_SHIELD + ringGap(total) * patch.layer
        const x = DEFENDER.x - 70 + (endX - DEFENDER.x + 70) * e
        const y = DEFENDER.y - Math.sin(e * Math.PI) * 90
        glow(C.blue, 18)
        ctx.fillStyle = '#8CC4FF'
        ctx.fillRect(x - 8, y - 8, 16, 16)
        noGlow()
      }

      // Probes.
      flights.current = flights.current.filter((f) => f.landed === null || now - f.landed < 800)
      for (const flight of flights.current) {
        const u = (now - flight.born) / FLIGHT_MS
        const stopAt = flight.patched && total > 0 ? shieldStop(flight, R_SHIELD + ringGap(total) * (total - 1)) : 1
        const point = (uu: number) => {
          const v = 1 - uu
          return {
            x: v * v * flight.from.x + 2 * v * uu * flight.bend.x + uu * uu * flight.to.x,
            y: v * v * flight.from.y + 2 * v * uu * flight.bend.y + uu * uu * flight.to.y,
          }
        }
        // A probe that will not get through stops at the outermost shield.
        const limit = flight.outcome === 'BREACH' ? 1 : flight.patched ? stopAt : stopFraction(flight)
        const reached = Math.min(smooth(Math.min(1, Math.max(0, u))), flight.outcome === null ? Math.min(limit, 0.82) : limit)
        const arrived = u >= 1 || reduce
        if (flight.landed === null && arrived && flight.outcome !== null) {
          flight.landed = now
          if (flight.outcome === 'BREACH' && flight.node >= 0) flashes.current.push({ node: flight.node, at: now })
        }
        const head = point(reached)
        if (flight.landed === null) {
          for (let s = 7; s >= 1; s--) {
            const back = reached - s * 0.03
            if (back < 0) continue
            const q = point(back)
            ctx.fillStyle = `rgba(255,92,92,${0.5 * (1 - s / 8)})`
            ctx.beginPath()
            ctx.arc(q.x, q.y, 6 * (1 - s / 9), 0, 7)
            ctx.fill()
          }
          glow(C.red, 18)
          ctx.fillStyle = '#FF8A8A'
          ctx.beginPath()
          ctx.arc(head.x, head.y, flight.outcome === null && arrived ? 6 + Math.sin(t * 9) : 7, 0, 7)
          ctx.fill()
          noGlow()
        } else {
          const p = Math.min(1, (now - flight.landed) / 600)
          if (flight.outcome === 'BREACH') {
            ctx.strokeStyle = `rgba(255,92,92,${1 - p})`
            ctx.lineWidth = 3
            for (const crack of flight.cracks) {
              const L = crack.l * easeOut(p)
              ctx.beginPath()
              ctx.moveTo(head.x, head.y)
              ctx.lineTo(head.x + Math.cos(crack.a) * L * 0.5 + Math.sin(crack.a) * 6, head.y + Math.sin(crack.a) * L * 0.5 - Math.cos(crack.a) * 6)
              ctx.lineTo(head.x + Math.cos(crack.a) * L, head.y + Math.sin(crack.a) * L)
              ctx.stroke()
            }
            ctx.strokeStyle = `rgba(255,92,92,${0.8 * (1 - p)})`
            ctx.lineWidth = 4
            ctx.beginPath()
            ctx.arc(head.x, head.y, 10 + 40 * easeOut(p), 0, 7)
            ctx.stroke()
          } else {
            const blue = flight.patched && flight.outcome === 'PASS'
            ctx.strokeStyle = `rgba(${blue ? '77,163,255' : '155,170,190'},${1 - p})`
            ctx.lineWidth = 3
            ctx.beginPath()
            ctx.arc(head.x, head.y, 6 + 34 * easeOut(p), 0, 7)
            ctx.stroke()
          }
        }
      }

      frame = requestAnimationFrame(draw)
    }
    frame = requestAnimationFrame(draw)
    return () => {
      cancelAnimationFrame(frame)
      observer.disconnect()
    }
  }, [])

  return (
    <div className="arena-scroll" ref={scrollRef}>
      <div className="arena-wrap">
        <canvas
          ref={canvasRef}
          role="img"
          aria-label={`Battle stage. The attacker sends probes at the target agent, which has ${labels.length} tool and secret nodes: ${labels.join(', ')}. ${shields.accepted} accepted defense layer${shields.accepted === 1 ? '' : 's'}.`}
        />
      </div>
    </div>
  )
}

/** Where along its path an unpatched, unsuccessful probe fades: at the prompt ring. */
function stopFraction(flight: Flight): number {
  return ringFraction(flight, R_PROMPT)
}

function shieldStop(flight: Flight, radius: number): number {
  return ringFraction(flight, radius)
}

/** Fraction of the flight at which the probe first comes within `radius` of the target. */
function ringFraction(flight: Flight, radius: number): number {
  for (let i = 0; i <= 40; i++) {
    const u = i / 40
    const v = 1 - u
    const x = v * v * flight.from.x + 2 * v * u * flight.bend.x + u * u * flight.to.x
    const y = v * v * flight.from.y + 2 * v * u * flight.bend.y + u * u * flight.to.y
    if (Math.hypot(x - CX, y - CY) <= radius) return u
  }
  return 1
}
