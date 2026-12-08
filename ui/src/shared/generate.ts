// The Generate tab's view logic (GeneratePanel.tsx), kept here so it is
// unit-tested without a DOM.
import type { GeneratedEdge, GenerateResult, Pod } from '../api'
import { nonVolatileLabels } from './podLabels'

// ui_generate.go's maxLiveRecord: longer recordings belong in "guardbee record".
export const MAX_LIVE_SECONDS = 900
// generate.go's lowConfidenceFlows.
export const LOW_CONFIDENCE_FLOWS = 3

export type CheckState = 'ok' | 'warn' | 'fail'
export interface CheckLine {
  state: CheckState
  text: string
}

// The checks generate ran, in the CLI report's order (printGenerateReport).
// Only the self-check fails hard: holdout and saturation say the window may
// be too short, not that the policy is wrong for what was seen.
export function checkLines(r: GenerateResult): CheckLine[] {
  const selfDropped = r.selfCheck.newlyDropped?.length ?? 0
  const lines: CheckLine[] = [
    {
      state: r.selfCheck.passed ? 'ok' : 'fail',
      text: `Self-check: ${r.selfCheck.judged} observed flows judged by Cilium's engine, ${selfDropped} dropped by the generated policy`,
    },
  ]
  if (r.holdout.ran) {
    const n = r.holdout.newlyDropped?.length ?? 0
    lines.push({
      state: n === 0 ? 'ok' : 'warn',
      text: `Holdout: a policy from the first ${r.holdout.trainFlows} flows drops ${n} of the last ${r.holdout.testFlows}`,
    })
  } else {
    lines.push({ state: 'warn', text: `Holdout not run: ${r.holdout.reason ?? 'unknown reason'}` })
  }
  lines.push(
    r.newEdgesInTail === 0
      ? { state: 'ok', text: 'No new peers appeared at the end of the window' }
      : {
          state: 'warn',
          text: `${r.newEdgesInTail} peer(s) first appeared at the end of the window: it may not have seen everything yet`,
        },
  )
  if (r.droppedToday.length > 0) {
    lines.push({
      state: 'warn',
      text: `${r.droppedToday.length} edge(s) were already dropped by today's policies and are left out (listed below)`,
    })
  }
  return lines
}

// Everything else the result says, capture problems first.
export function resultNotes(r: GenerateResult): string[] {
  return [...r.problems, ...r.notes, ...(r.skippedBaseline ?? []).map((s) => `live policy not simulated: ${s}`)]
}

export function parsePeerLabelKeys(s: string): string[] {
  return s
    .split(',')
    .map((k) => k.trim())
    .filter(Boolean)
}

export function toggleExcluded(exclude: string[], id: string): string[] {
  return exclude.includes(id) ? exclude.filter((x) => x !== id) : [...exclude, id]
}

export function clampSeconds(v: string): number {
  return Math.min(MAX_LIVE_SECONDS, Math.max(1, Math.floor(Number(v)) || 1))
}

export function secondsLeft(total: number, startedMs: number, nowMs: number): number {
  return Math.max(0, total - Math.floor((nowMs - startedMs) / 1000))
}

// The server's named "error" event carries {"error": "..."}; a bare
// EventSource error (no data) is the connection failing, e.g. a 400 before
// the stream started.
export function recordErrorMessage(data: unknown): string {
  if (typeof data === 'string' && data) {
    try {
      const msg = JSON.parse(data).error
      if (typeof msg === 'string' && msg) return msg
    } catch {
      // not JSON: fall through to the generic message
    }
  }
  return 'recording failed (check the namespace and selector, and the server log)'
}

export function formatSeen(iso: string): string {
  const d = new Date(iso)
  return iso && !Number.isNaN(d.getTime()) ? d.toISOString().slice(0, 19).replace('T', ' ') : '—'
}

// generate.go's default peer label keys, in its order.
export const DEFAULT_PEER_LABEL_KEYS = ['app.kubernetes.io/name', 'app', 'k8s-app', 'name']

// "key=value" terms for the endpoint selector, from the namespace's live
// pods, most pods first. Per-replica labels (pod-template-hash…) are left
// out: a selector on them would stop matching at the next rollout.
export function selectorSuggestions(pods: Pod[]): string[] {
  const count = new Map<string, number>()
  for (const p of pods) {
    for (const [k, v] of nonVolatileLabels(p.labels)) {
      const term = `${k}=${v}`
      count.set(term, (count.get(term) ?? 0) + 1)
    }
  }
  return [...count.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([t]) => t)
}

// Label keys a peer could be selected by: generate's defaults first, then
// keys on the namespace's pods and on the peers of the last result. The
// namespace label is never offered: it is always added to a peer anyway.
export function peerLabelKeySuggestions(pods: Pod[], result: GenerateResult | null): string[] {
  const keys = new Set(DEFAULT_PEER_LABEL_KEYS)
  for (const p of pods) for (const [k] of nonVolatileLabels(p.labels)) keys.add(k)
  for (const e of result?.edges ?? []) for (const [k] of nonVolatileLabels(e.peer.labels ?? {})) keys.add(k)
  keys.delete('io.kubernetes.pod.namespace')
  return [...keys]
}

// Quotes a value for a POSIX or fish shell, only when it needs it: a
// selector like "app in (a,b)" must reach the CLI as one argument.
export function shellQuote(v: string): string {
  return /^[A-Za-z0-9_./:=,@%+-]+$/.test(v) ? v : `'${v.replace(/'/g, `'\\''`)}'`
}

// The CLI commands that record a capture for this tab and generate from
// it, filled in from the form (placeholders where it is still empty).
export function cliCommands(namespace: string, selector: string): { record: string; generate: string } {
  const ns = namespace.trim() ? shellQuote(namespace.trim()) : '<namespace>'
  const sel = selector.trim() ? shellQuote(selector.trim()) : '<selector>'
  const file = `${namespace.trim() ? namespace.trim().replace(/[^A-Za-z0-9_.-]/g, '_') : 'workload'}.flows.jsonl.gz`
  return {
    record: `guardbee record -n ${ns} --selector ${sel} --duration 24h -o ${file}`,
    generate: `guardbee generate -n ${ns} --selector ${sel} --flows-file ${file}`,
  }
}

// Why "Edit in Policy Editor" did not open the policy, kept with the YAML it
// is about so a regenerated policy clears it. null: it opened, or the user
// kept the draft they already had.
export interface EditError {
  yaml: string
  reason: string
}

export async function editInEditor(yaml: string, open: () => Promise<string | null>): Promise<EditError | null> {
  try {
    const reason = await open()
    return reason ? { yaml, reason } : null
  } catch (err) {
    return { yaml, reason: err instanceof Error ? err.message : String(err) }
  }
}

// What an edge's rule carries besides the port, for the edge table: the
// recorded HTTP requests (path with "?…" when queries were seen, which the
// rule allows), or that DNS goes through the proxy. A DNS rule is only
// written when the policy also has toFQDNs rules (generate.go writeRuleYAML).
export function edgeL7(e: GeneratedEdge, hasFQDN: boolean): string[] {
  if (e.http?.length) return e.http.map((h) => `${h.method} ${h.path}${h.query ? '?…' : ''}`)
  if (e.dns && hasFQDN) return ['DNS (any name, through the proxy)']
  return []
}

export function hasFQDNEdges(edges: GeneratedEdge[]): boolean {
  return edges.some((e) => e.peer.kind === 'fqdn' && !e.excluded)
}

// The --visibility-policy command for the CLI, filled from the form.
export function visibilityCommand(namespace: string, selector: string, httpPorts: string): string {
  const ns = namespace.trim() ? shellQuote(namespace.trim()) : '<namespace>'
  const sel = selector.trim() ? shellQuote(selector.trim()) : '<selector>'
  const ports = httpPorts
    .split(',')
    .map((p) => p.trim())
    .filter((p) => p !== '')
    .map((p) => ` --http-port ${shellQuote(p)}`)
    .join('')
  return `guardbee generate -n ${ns} --selector ${sel} --visibility-policy${ports} > visibility.yaml`
}
