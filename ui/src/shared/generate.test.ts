import { describe, expect, it } from 'vitest'
import type { GenerateResult, GeneratedEdge } from '../api'
import {
  MAX_LIVE_SECONDS,
  DEFAULT_PEER_LABEL_KEYS,
  checkLines,
  clampSeconds,
  cliCommands,
  editInEditor,
  peerLabelKeySuggestions,
  selectorSuggestions,
  shellQuote,
  formatSeen,
  parsePeerLabelKeys,
  recordErrorMessage,
  resultNotes,
  secondsLeft,
  toggleExcluded,
  edgeL7,
  hasFQDNEdges,
  visibilityCommand,
} from './generate'

const edge = (id: string): GeneratedEdge => ({
  id,
  direction: 'ingress',
  peer: { kind: 'entity', entity: 'host' },
  peerName: 'host',
  protocol: 'TCP',
  port: 5432,
  flows: 5,
  firstSeen: '2026-12-07T17:21:24Z',
  lastSeen: '2026-12-07T17:23:45Z',
  excluded: false,
  dns: false,
  http: [],
})

function result(over: Partial<GenerateResult> = {}): GenerateResult {
  return {
    yaml: 'kind: CiliumNetworkPolicy\n',
    name: 'app-postgres-generated',
    edges: [edge('a')],
    droppedToday: [],
    observedFlows: 56,
    skipped: {},
    from: '',
    to: '',
    selfCheck: { judged: 56, newlyDropped: [], passed: true },
    holdout: { ran: true, cut: '', trainFlows: 45, testFlows: 11, newlyDropped: [] },
    newEdgesInTail: 0,
    notes: [],
    problems: [],
    ...over,
  }
}

describe('checkLines', () => {
  it('is all ok for a saturated window that passes both checks', () => {
    expect(checkLines(result()).map((c) => c.state)).toEqual(['ok', 'ok', 'ok'])
    expect(checkLines(result())[0].text).toBe("Self-check: 56 observed flows judged by Cilium's engine, 0 dropped by the generated policy")
  })

  it('fails only on the self-check; holdout and saturation warn', () => {
    const lines = checkLines(
      result({
        selfCheck: { judged: 56, newlyDropped: ['x'], passed: false },
        holdout: { ran: true, cut: '', trainFlows: 45, testFlows: 11, newlyDropped: ['y', 'z'] },
        newEdgesInTail: 2,
        droppedToday: [edge('d')],
      }),
    )
    expect(lines.map((c) => c.state)).toEqual(['fail', 'warn', 'warn', 'warn'])
    expect(lines[1].text).toContain('drops 2 of the last 11')
    expect(lines[2].text).toMatch(/^2 peer\(s\) first appeared/)
    expect(lines[3].text).toMatch(/^1 edge\(s\) were already dropped/)
  })

  it('says why the holdout did not run, and tolerates null lists from older servers', () => {
    const lines = checkLines(
      result({
        selfCheck: { judged: 3, newlyDropped: null, passed: true },
        holdout: { ran: false, reason: 'too few flows', cut: '', trainFlows: 0, testFlows: 0, newlyDropped: null },
      }),
    )
    expect(lines[0].text).toContain('0 dropped')
    expect(lines[1]).toEqual({ state: 'warn', text: 'Holdout not run: too few flows' })
  })
})

it('resultNotes lists capture problems first, then notes, then skipped live policies', () => {
  expect(resultNotes(result({ problems: ['p'], notes: ['n'], skippedBaseline: ['ns/pol'] }))).toEqual([
    'p',
    'n',
    'live policy not simulated: ns/pol',
  ])
})

it('parsePeerLabelKeys splits on commas and drops blanks', () => {
  expect(parsePeerLabelKeys(' app.kubernetes.io/name, app ,,')).toEqual(['app.kubernetes.io/name', 'app'])
  expect(parsePeerLabelKeys('')).toEqual([])
})

it('toggleExcluded adds and removes an edge id', () => {
  expect(toggleExcluded([], 'a')).toEqual(['a'])
  expect(toggleExcluded(['a', 'b'], 'a')).toEqual(['b'])
})

it('clampSeconds keeps the live duration between 1 and the server cap', () => {
  expect(clampSeconds('30')).toBe(30)
  expect(clampSeconds('0')).toBe(1)
  expect(clampSeconds('')).toBe(1)
  expect(clampSeconds('2.7')).toBe(2)
  expect(clampSeconds('100000')).toBe(MAX_LIVE_SECONDS)
})

it('secondsLeft counts down whole seconds and stops at zero', () => {
  expect(secondsLeft(60, 1000, 1000)).toBe(60)
  expect(secondsLeft(60, 1000, 11_999)).toBe(50)
  expect(secondsLeft(60, 1000, 999_999)).toBe(0)
})

it('recordErrorMessage reads the server message, else says the connection failed', () => {
  expect(recordErrorMessage('{"error":"hubble-relay unreachable"}')).toBe('hubble-relay unreachable')
  for (const bad of [undefined, '', 'not json', '{}']) {
    expect(recordErrorMessage(bad)).toMatch(/^recording failed/)
  }
})

it('formatSeen prints UTC to the second, or a dash', () => {
  expect(formatSeen('2026-12-07T17:23:45.123Z')).toBe('2026-12-07 17:23:45')
  expect(formatSeen('')).toBe('—')
  expect(formatSeen('garbage')).toBe('—')
})

const pod = (name: string, labels: Record<string, string>) => ({ name, labels })

it('selectorSuggestions offers key=value terms by pod count, without per-replica labels', () => {
  const pods = [
    pod('postgres-0', { app: 'postgres', tier: 'db', 'pod-template-hash': 'abc' }),
    pod('postgres-1', { app: 'postgres', tier: 'db', 'pod-template-hash': 'def' }),
    pod('pgbouncer-x', { app: 'pgbouncer', tier: 'db' }),
  ]
  expect(selectorSuggestions(pods)).toEqual(['tier=db', 'app=postgres', 'app=pgbouncer'])
  expect(selectorSuggestions([])).toEqual([])
})

it('peerLabelKeySuggestions puts generate\'s defaults first and never offers the namespace key', () => {
  const r = result({
    edges: [{ ...edge('e'), peer: { kind: 'endpoints', labels: { team: 'web', 'io.kubernetes.pod.namespace': 'webapp' } } }],
  })
  const keys = peerLabelKeySuggestions([pod('p', { app: 'x', component: 'api', 'pod-template-hash': 'h' })], r)
  expect(keys.slice(0, DEFAULT_PEER_LABEL_KEYS.length)).toEqual(DEFAULT_PEER_LABEL_KEYS)
  expect(keys).toContain('component')
  expect(keys).toContain('team')
  expect(keys).not.toContain('io.kubernetes.pod.namespace')
  expect(keys).not.toContain('pod-template-hash')
})

it('shellQuote leaves plain selectors alone and quotes the rest as one argument', () => {
  expect(shellQuote('app=postgres,tier=db')).toBe('app=postgres,tier=db')
  expect(shellQuote('app.kubernetes.io/name=api')).toBe('app.kubernetes.io/name=api')
  expect(shellQuote('app in (a,b)')).toBe("'app in (a,b)'")
  expect(shellQuote("it's")).toBe("'it'\\''s'")
})

it('cliCommands fills in the form, with placeholders while it is empty', () => {
  expect(cliCommands('postgres', 'app=postgres')).toEqual({
    record: 'guardbee record -n postgres --selector app=postgres --duration 24h -o postgres.flows.jsonl.gz',
    generate: 'guardbee generate -n postgres --selector app=postgres --flows-file postgres.flows.jsonl.gz',
  })
  expect(cliCommands(' ', '').record).toBe('guardbee record -n <namespace> --selector <selector> --duration 24h -o workload.flows.jsonl.gz')
  expect(cliCommands('db', 'tier in (a,b)').generate).toContain("--selector 'tier in (a,b)'")
})

describe('editInEditor', () => {
  it('reports nothing when the editor opened the policy, or the user kept their draft', async () => {
    expect(await editInEditor('a: 1', async () => null)).toBeNull()
  })
  it('keeps the refusal with the YAML it is about', async () => {
    expect(await editInEditor('a: 1', async () => 'not a CiliumNetworkPolicy')).toEqual({ yaml: 'a: 1', reason: 'not a CiliumNetworkPolicy' })
  })
  it('turns a failed parse request into a reason', async () => {
    expect(await editInEditor('a: 1', async () => { throw new Error('HTTP 500') })).toEqual({ yaml: 'a: 1', reason: 'HTTP 500' })
    expect(await editInEditor('a: 1', async () => { throw 'boom' })).toEqual({ yaml: 'a: 1', reason: 'boom' })
  })
})

describe('edgeL7', () => {
  it('lists recorded HTTP requests, marking paths seen with a query', () => {
    const e = {
      ...edge('a'),
      http: [
        { method: 'GET', path: '/orders', query: true, requests: 3 },
        { method: 'POST', path: '/orders', query: false, requests: 1 },
      ],
    }
    expect(edgeL7(e, false)).toEqual(['GET /orders?…', 'POST /orders'])
  })
  it('names the DNS rule only when the policy has toFQDNs rules', () => {
    const e = { ...edge('dns'), dns: true }
    expect(edgeL7(e, true)).toEqual(['DNS (any name, through the proxy)'])
    expect(edgeL7(e, false)).toEqual([])
  })
})

describe('hasFQDNEdges', () => {
  const fqdn = { ...edge('f'), direction: 'egress' as const, peer: { kind: 'fqdn' as const, name: 'api.example.com' } }
  it('counts only included toFQDNs edges', () => {
    expect(hasFQDNEdges([edge('a'), fqdn])).toBe(true)
    expect(hasFQDNEdges([edge('a'), { ...fqdn, excluded: true }])).toBe(false)
  })
})

describe('visibilityCommand', () => {
  it('fills the form in and repeats --http-port', () => {
    expect(visibilityCommand('orders', 'app=orders', '8080, 80')).toBe(
      'guardbee generate -n orders --selector app=orders --visibility-policy --http-port 8080 --http-port 80 > visibility.yaml',
    )
  })
  it('keeps placeholders and quotes what the shell would split', () => {
    expect(visibilityCommand('', 'app in (a,b)', '')).toBe(
      "guardbee generate -n <namespace> --selector 'app in (a,b)' --visibility-policy > visibility.yaml",
    )
  })
})
