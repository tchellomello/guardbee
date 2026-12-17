// Generate tab: a CiliumNetworkPolicy from one workload's observed traffic,
// the same pipeline as "guardbee record" + "guardbee generate"
// (ui_generate.go calls generateFromCapture, the function the CLI calls),
// so the tab and the CLI refuse the same captures and the same policies.
// The traffic comes from an uploaded capture or a short live recording; the
// capture stays on the server, so unticking an edge regenerates from exactly
// the same flows.

import { useEffect, useMemo, useRef, useState } from 'react'
import {
  captureDownloadURL,
  fetchNamespaces,
  fetchVisibilityPolicy,
  recordCapture,
  runGenerate,
  uploadCapture,
  type CaptureMeta,
  type GenerateResult,
  type GeneratedEdge,
} from '../api'
import { CheckRow, Field } from './NamespaceScope'
import { SuggestInput } from './SuggestInput'
import { useNamespacePods } from '../shared/podLabels'
import { EmptyState, ResultsHeader, SectionLabel } from './Chips'
import { TEXT_ACTION } from '../shared/chipStyles'
import {
  LOW_CONFIDENCE_FLOWS,
  MAX_LIVE_SECONDS,
  checkLines,
  clampSeconds,
  cliCommands,
  edgeL7,
  editInEditor,
  hasFQDNEdges,
  peerLabelKeySuggestions,
  selectorSuggestions,
  formatSeen,
  parsePeerLabelKeys,
  resultNotes,
  secondsLeft,
  toggleExcluded,
  visibilityCommand,
  type CheckState,
  type EditError,
} from '../shared/generate'

const INPUT =
  'w-full border border-line bg-void px-3 py-2 text-sm text-ink placeholder:text-ink-faint focus:border-signal focus:outline-none disabled:cursor-not-allowed disabled:text-ink-faint'
const PRIMARY =
  'bg-signal px-5 py-2.5 font-display text-xs font-bold tracking-[0.1em] text-void uppercase transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40 cursor-pointer'
const SECONDARY =
  'border border-signal/40 bg-signal/5 px-3 py-1.5 text-[0.65rem] font-bold uppercase tracking-wider text-signal hover:bg-signal/10 cursor-pointer disabled:cursor-not-allowed disabled:opacity-50'

export interface GeneratePanelProps {
  onSendToVerdict: (namespace: string, yaml: string) => void
  // App's handleEditCandidateInEditor, the Verdict tab's own: the policy is
  // parsed by the engine, and a reason comes back when the editor can't
  // hold it. A generated policy is how a rule the recording missed gets
  // added by hand.
  onEditInEditor: (namespace: string, yaml: string) => Promise<string | null>
}

type Source = 'record' | 'upload'
type Direction = 'both' | 'ingress' | 'egress'

export function GeneratePanel({ onSendToVerdict, onEditInEditor }: GeneratePanelProps) {
  const [namespace, setNamespace] = useState('')
  const [selector, setSelector] = useState('')
  const [direction, setDirection] = useState<Direction>('both')
  const [peerLabelKeys, setPeerLabelKeys] = useState('')
  const [name, setName] = useState('')
  const [source, setSource] = useState<Source>('record')
  const [seconds, setSeconds] = useState(60)

  const [capture, setCapture] = useState<CaptureMeta | null>(null)
  const [recording, setRecording] = useState<{ flows: number; started: number } | null>(null)
  const [uploading, setUploading] = useState(false)
  const [exclude, setExclude] = useState<string[]>([])
  const [allowIncomplete, setAllowIncomplete] = useState(false)
  const [result, setResult] = useState<GenerateResult | null>(null)
  const [generating, setGenerating] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)
  const recorder = useRef<EventSource | null>(null)
  const [now, setNow] = useState(Date.now())

  // Suggestions, as in the other tabs: namespaces from the cluster, and the
  // selector's key=value terms from the chosen namespace's live pods. Pods
  // are only fetched for a namespace that exists, not for every prefix
  // typed on the way to it.
  const [namespaces, setNamespaces] = useState<string[]>([])
  useEffect(() => {
    let ignore = false
    fetchNamespaces()
      .then((res) => {
        if (!ignore) setNamespaces(res.namespaces)
      })
      .catch(() => {})
    return () => {
      ignore = true
    }
  }, [])
  const knownNamespace = namespaces.includes(namespace.trim()) ? namespace.trim() : ''
  const { byNamespace } = useNamespacePods(knownNamespace ? [knownNamespace] : [])
  const pods = useMemo(() => byNamespace[knownNamespace] ?? [], [byNamespace, knownNamespace])
  const selectorOptions = useMemo(() => selectorSuggestions(pods), [pods])
  const peerKeyOptions = useMemo(() => peerLabelKeySuggestions(pods, result), [pods, result])

  // Leaving the page mid-recording closes the stream, which stops and
  // discards the recording server-side.
  useEffect(() => () => recorder.current?.close(), [])
  useEffect(() => {
    if (!recording) return
    const t = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(t)
  }, [recording])

  async function generate(c: CaptureMeta, excl: string[], allow: boolean) {
    setGenerating(true)
    setError(null)
    try {
      setResult(
        await runGenerate({
          captureId: c.id,
          namespace: namespace.trim(),
          selector: selector.trim(),
          direction,
          peerLabelKeys: parsePeerLabelKeys(peerLabelKeys),
          name: name.trim(),
          exclude: excl,
          allowIncomplete: allow,
        }),
      )
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setGenerating(false)
    }
  }

  function gotCapture(c: CaptureMeta) {
    setCapture(c)
    setExclude([])
    setResult(null)
    generate(c, [], allowIncomplete)
  }

  function startRecording() {
    setError(null)
    setResult(null)
    setCapture(null)
    setRecording({ flows: 0, started: Date.now() })
    recorder.current = recordCapture(namespace.trim(), selector.trim(), seconds, {
      progress: (flows) => setRecording((r) => (r ? { ...r, flows } : r)),
      done: (c) => {
        setRecording(null)
        gotCapture(c)
      },
      error: (msg) => {
        setRecording(null)
        setError(msg)
      },
    })
  }

  function stopRecording() {
    recorder.current?.close()
    recorder.current = null
    setRecording(null)
  }

  async function handleUpload(file: File) {
    setError(null)
    setResult(null)
    setUploading(true)
    try {
      const c = await uploadCapture(file)
      // A capture from "guardbee record" names its own namespace and
      // selector; fill them in rather than make the user retype them.
      if (c.namespace && !namespace.trim()) setNamespace(c.namespace)
      if (c.selector && !selector.trim()) setSelector(c.selector)
      setCapture(c)
      setExclude([])
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setUploading(false)
    }
  }

  function toggleEdge(id: string) {
    if (!capture) return
    const next = toggleExcluded(exclude, id)
    setExclude(next)
    generate(capture, next, allowIncomplete)
  }

  async function copyYAML() {
    if (!result?.yaml) return
    await navigator.clipboard.writeText(result.yaml)
    setCopied(true)
    setTimeout(() => setCopied(false), 1500)
  }

  const subjectReady = namespace.trim() !== '' && selector.trim() !== ''
  const busy = recording !== null || uploading || generating

  return (
    <div className="space-y-6">
      <form
        onSubmit={(e) => {
          e.preventDefault()
          if (source === 'record') startRecording()
          else if (capture) generate(capture, exclude, allowIncomplete)
        }}
        className="rise-in space-y-5 border border-line bg-panel p-5"
      >
        <SectionLabel>Workload</SectionLabel>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-[minmax(0,16rem)_minmax(0,1fr)]">
          <Field label="Namespace">
            <SuggestInput
              value={namespace}
              onChange={setNamespace}
              suggestions={namespaces}
              multi={false}
              placeholder="myapp"
              className={INPUT}
            />
          </Field>
          <Field label="Endpoint selector">
            <SuggestInput
              value={selector}
              onChange={setSelector}
              suggestions={selectorOptions}
              multi
              placeholder="app=postgres"
              className={`${INPUT} font-mono`}
            />
          </Field>
        </div>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-[minmax(0,16rem)_minmax(0,1fr)_minmax(0,16rem)]">
          <Field label="Direction">
            <select value={direction} onChange={(e) => setDirection(e.target.value as Direction)} className={INPUT}>
              <option value="both">Ingress and egress</option>
              <option value="ingress">Ingress only</option>
              <option value="egress">Egress only</option>
            </select>
          </Field>
          <Field label="Peer label keys (optional)">
            <SuggestInput
              value={peerLabelKeys}
              onChange={setPeerLabelKeys}
              suggestions={peerKeyOptions}
              multi
              placeholder="app.kubernetes.io/name, app"
              className={`${INPUT} font-mono`}
            />
          </Field>
          <Field label="Policy name (optional)">
            <input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="derived from the selector" className={INPUT} />
          </Field>
        </div>

        <SectionLabel>Traffic</SectionLabel>
        <VisibilityBox namespace={namespace} selector={selector} name={name} onSendToVerdict={onSendToVerdict} />
        <div role="radiogroup" aria-label="Traffic source" className="flex flex-wrap gap-2">
          {(
            [
              ['record', 'Record live'],
              ['upload', 'Upload capture'],
            ] as const
          ).map(([v, label]) => (
            <button
              key={v}
              type="button"
              role="radio"
              aria-checked={source === v}
              onClick={() => setSource(v)}
              disabled={recording !== null}
              className={`border px-3 py-1.5 text-xs cursor-pointer disabled:cursor-not-allowed ${
                source === v ? 'border-signal bg-signal/10 text-signal' : 'border-line text-ink-dim hover:text-ink'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {source === 'record' ? (
          <div className="grid grid-cols-1 items-end gap-4 sm:grid-cols-[minmax(0,16rem)_auto]">
            <Field label={`Duration, seconds (max ${MAX_LIVE_SECONDS})`}>
              <input
                type="number"
                min={1}
                max={MAX_LIVE_SECONDS}
                value={seconds}
                onChange={(e) => setSeconds(clampSeconds(e.target.value))}
                className={INPUT}
              />
            </Field>
            {recording ? (
              <div className="flex flex-wrap items-center gap-4">
                <p className="text-sm text-ink" aria-live="polite">
                  Recording… <span className="font-mono">{recording.flows}</span> flows,{' '}
                  <span className="font-mono">{secondsLeft(seconds, recording.started, now)}s</span> left
                </p>
                <button type="button" onClick={stopRecording} className={`${TEXT_ACTION} hover:text-drop`}>
                  Cancel
                </button>
              </div>
            ) : (
              <button type="submit" disabled={!subjectReady || busy} className={PRIMARY}>
                Record and generate
              </button>
            )}
          </div>
        ) : (
          <div className="space-y-3">
            <Field label="Capture file (guardbee record, or hubble observe -o jsonpb)">
              <input
                type="file"
                accept=".jsonl,.json,.gz"
                disabled={busy}
                onChange={(e) => {
                  const f = e.target.files?.[0]
                  if (f) handleUpload(f)
                  e.target.value = ''
                }}
                className="block text-sm text-ink-dim file:mr-3 file:cursor-pointer file:border file:border-line file:bg-panel-raised file:px-3 file:py-1.5 file:text-xs file:text-ink"
              />
            </Field>
            <button type="submit" disabled={!subjectReady || !capture || busy} className={PRIMARY}>
              {generating ? 'Generating…' : 'Generate'}
            </button>
            <CliHint namespace={namespace} selector={selector} />
          </div>
        )}
        {!subjectReady && (
          <p className="text-xs text-ink-faint">A namespace and an endpoint selector pick the workload the policy is for.</p>
        )}
        <p className="text-xs text-ink-faint">
          A policy can only allow what the capture saw: a weekly job or a failover path missing from it would be dropped. Record
          a window that covers them, with <code className="font-mono">guardbee record</code> for anything longer than a few
          minutes.
        </p>
      </form>

      {error && (
        <div role="alert" className="rise-in border border-drop/40 bg-drop/10 px-4 py-3 text-sm text-drop">
          {error}
        </div>
      )}

      {capture && (
        <div className="rise-in flex flex-wrap items-center gap-x-4 gap-y-2 border border-line bg-panel px-4 py-3 text-xs text-ink-dim" data-testid="capture-summary">
          <span>
            Capture: <span className="font-mono text-ink">{capture.flows}</span> flows
            {capture.namespace && (
              <>
                {' '}
                from <span className="font-mono text-ink">{capture.namespace}</span>
              </>
            )}
            {capture.selector && (
              <>
                {' '}
                / <span className="font-mono text-ink">{capture.selector}</span>
              </>
            )}
          </span>
          <a href={captureDownloadURL(capture.id)} download={capture.name} className={TEXT_ACTION}>
            Download capture
          </a>
        </div>
      )}

      {!capture && !result && !recording && !error && (
        <EmptyState title="Ready to generate">
          Name a workload, then record its traffic live or upload a capture. GuardBee writes a policy that allows exactly
          what was seen, then checks it with Cilium's own engine against those same flows before showing it.
        </EmptyState>
      )}

      {result && (
        <GenerateResultView
          result={result}
          generating={generating}
          exclude={exclude}
          onToggleEdge={toggleEdge}
          allowIncomplete={allowIncomplete}
          onAllowIncomplete={(v) => {
            setAllowIncomplete(v)
            if (capture) generate(capture, exclude, v)
          }}
          copied={copied}
          onCopy={copyYAML}
          onSendToVerdict={() => onSendToVerdict(namespace.trim(), result.yaml)}
          onEditInEditor={() => onEditInEditor(namespace.trim(), result.yaml)}
        />
      )}
    </div>
  )
}

function GenerateResultView({
  result,
  generating,
  exclude,
  onToggleEdge,
  allowIncomplete,
  onAllowIncomplete,
  copied,
  onCopy,
  onSendToVerdict,
  onEditInEditor,
}: {
  result: GenerateResult
  generating: boolean
  exclude: string[]
  onToggleEdge: (id: string) => void
  allowIncomplete: boolean
  onAllowIncomplete: (v: boolean) => void
  copied: boolean
  onCopy: () => void
  onSendToVerdict: () => void
  onEditInEditor: () => Promise<string | null>
}) {
  // Kept with the YAML it is about, so a regenerated policy clears it.
  const [editError, setEditError] = useState<EditError | null>(null)
  const [editBusy, setEditBusy] = useState(false)
  async function handleEdit() {
    setEditBusy(true)
    setEditError(null)
    setEditError(await editInEditor(result.yaml, onEditInEditor))
    setEditBusy(false)
  }

  if (result.refused === 'incomplete') {
    return (
      <div className="rise-in space-y-3 border border-drop/40 bg-drop/10 p-5 text-sm text-drop" role="alert">
        <p className="font-semibold">The capture may be missing traffic, so a policy from it could drop flows nobody saw.</p>
        <ul className="list-disc space-y-1 pl-5 text-xs">
          {result.problems.map((p) => (
            <li key={p}>{p}</li>
          ))}
        </ul>
        <p className="text-xs">Record again, or accept the gaps:</p>
        <CheckRow label="Generate anyway from an incomplete capture" checked={allowIncomplete} onChange={onAllowIncomplete} />
      </div>
    )
  }

  const included = result.edges.filter((e) => !e.excluded).length
  return (
    <div className="space-y-6">
      <ResultsHeader title={result.refused ? 'Policy refused' : `Generated ${result.name}`} />

      <div className="rise-in space-y-4 border border-line bg-panel p-5" data-testid="generate-checks">
        <SectionLabel>Checks</SectionLabel>
        <ul className="space-y-2 text-sm">
          {checkLines(result).map((c) => (
            <CheckItem key={c.text} state={c.state}>
              {c.text}
            </CheckItem>
          ))}
        </ul>
        {result.refused === 'self-check' && (
          <div role="alert" className="border border-drop/40 bg-drop/10 px-3 py-2 text-xs text-drop">
            <p className="font-semibold">
              The generated policy drops traffic it was generated from, so it is not shown. This is a GuardBee bug; please report
              it with these flows:
            </p>
            <ul className="mt-1 list-disc pl-5 font-mono">
              {result.selfCheck.newlyDropped?.map((d) => (
                <li key={d}>{d}</li>
              ))}
            </ul>
          </div>
        )}
        {resultNotes(result).map((n) => (
          <p key={n} className="text-xs text-ink-dim">
            {n}
          </p>
        ))}
      </div>

      <div className="rise-in space-y-4 border border-line bg-panel p-5">
        <SectionLabel>
          Edges · {included} of {result.edges.length} allowed
        </SectionLabel>
        <p className="text-xs text-ink-faint">Untick an edge to leave it out of the policy; the policy is regenerated and checked again.</p>
        <EdgeTable edges={result.edges} hasFQDN={hasFQDNEdges(result.edges)} exclude={exclude} disabled={generating} onToggle={onToggleEdge} />
        {result.droppedToday.length > 0 && (
          <>
            <p className="pt-2 text-xs font-semibold text-ink-dim">Dropped today, never allowed</p>
            <EdgeTable edges={result.droppedToday} hasFQDN={false} />
          </>
        )}
      </div>

      {result.yaml && (
        <div className="rise-in space-y-4 border border-line bg-panel p-5">
          <SectionLabel
            actions={
              <>
                <button type="button" onClick={onCopy} className={TEXT_ACTION}>
                  {copied ? 'Copied' : 'Copy'}
                </button>
                <button
                  type="button"
                  onClick={handleEdit}
                  disabled={editBusy}
                  title="Open this policy in the Policy Editor tab to add rules the recording could not see"
                  className={TEXT_ACTION}
                >
                  ✎ Edit in Policy Editor
                </button>
                <button type="button" onClick={onSendToVerdict} className={SECONDARY}>
                  Check in Verdict
                </button>
              </>
            }
          >
            Policy
          </SectionLabel>
          {editError?.yaml === result.yaml && (
            <p role="alert" className="text-xs text-drop">
              {editError.reason}
            </p>
          )}
          <pre data-testid="generated-yaml" className="max-h-[32rem] overflow-auto border border-line bg-void p-4 font-mono text-xs text-ink">
            {result.yaml}
          </pre>
        </div>
      )}
    </div>
  )
}

const CHECK_MARK: Record<CheckState, [string, string]> = {
  ok: ['✓', 'text-unchanged'],
  warn: ['!', 'text-allow'],
  fail: ['✗', 'text-drop'],
}

function CheckItem({ state, children }: { state: CheckState; children: React.ReactNode }) {
  const [mark, color] = CHECK_MARK[state]
  return (
    <li className="flex gap-2">
      <span className={`w-4 shrink-0 font-mono font-bold ${color}`} aria-hidden="true">
        {mark}
      </span>
      <span className="text-ink-dim">{children}</span>
    </li>
  )
}

function EdgeTable({
  edges,
  hasFQDN,
  exclude,
  disabled,
  onToggle,
}: {
  edges: GeneratedEdge[]
  hasFQDN: boolean
  exclude?: string[]
  disabled?: boolean
  onToggle?: (id: string) => void
}) {
  return (
    <div className="overflow-x-auto border border-line">
      <table className="w-full min-w-[640px] text-left text-sm">
        <thead className="border-b border-line bg-panel-raised">
          <tr>
            {[onToggle ? 'Allow' : '', 'Direction', 'Peer', 'Port', 'L7 rules', 'Flows', 'Last seen'].map((h, i) => (
              <th key={i} className="px-3 py-2 text-[0.65rem] font-semibold tracking-[0.1em] text-ink-dim uppercase">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {edges.map((e) => (
            <tr key={e.id} data-edge={e.id} className="hover:bg-panel-raised/60">
              <td className="px-3 py-2">
                {onToggle && (
                  <input
                    type="checkbox"
                    aria-label={`Allow ${e.direction} ${e.peerName} ${e.protocol}/${e.port}`}
                    checked={!exclude?.includes(e.id)}
                    disabled={disabled}
                    onChange={() => onToggle(e.id)}
                    className="cursor-pointer accent-signal"
                  />
                )}
              </td>
              <td className="px-3 py-2 text-xs text-ink-dim">{e.direction === 'ingress' ? '← ingress' : '→ egress'}</td>
              <td className="px-3 py-2 font-mono text-xs text-ink">
                {e.peerName}
                {e.peer.kind === 'fqdn' && <span className="ml-2 text-[0.65rem] text-ink-faint">DNS name</span>}
                {e.flows < LOW_CONFIDENCE_FLOWS && <span className="ml-2 text-[0.65rem] text-allow">low confidence</span>}
              </td>
              <td className="px-3 py-2 font-mono text-xs text-ink">
                {e.protocol}/{e.port}
              </td>
              <td className="px-3 py-2 font-mono text-xs text-ink-dim" data-testid="edge-l7">
                {edgeL7(e, hasFQDN).map((l) => (
                  <div key={l}>{l}</div>
                ))}
              </td>
              <td className="px-3 py-2 font-mono text-xs text-ink">{e.flows}</td>
              <td className="px-3 py-2 font-mono text-xs text-ink-dim">{formatSeen(e.lastSeen)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

// How to make a capture with the CLI, for windows longer than a browser tab
// should stay open (a day covers daily jobs; a week, weekly ones). Filled in
// from the form so it can be pasted as is.
function CliHint({ namespace, selector }: { namespace: string; selector: string }) {
  const cmds = cliCommands(namespace, selector)
  const [copied, setCopied] = useState<string | null>(null)
  async function copy(key: string, text: string) {
    await navigator.clipboard.writeText(text)
    setCopied(key)
    setTimeout(() => setCopied(null), 1500)
  }
  return (
    <div className="space-y-2 border border-line bg-panel-raised/50 p-4 text-xs text-ink-dim" data-testid="cli-hint">
      <p>
        <span className="font-semibold text-ink">Record with the CLI</span> for longer windows, then upload the file here. It
        reconnects on its own and records any gap it could not cover:
      </p>
      <CommandLine label="record" text={cmds.record} copied={copied === 'record'} onCopy={() => copy('record', cmds.record)} />
      <p>Or generate from it in the CLI, with the same checks:</p>
      <CommandLine label="generate" text={cmds.generate} copied={copied === 'generate'} onCopy={() => copy('generate', cmds.generate)} />
    </div>
  )
}

function CommandLine({ label, text, copied, onCopy }: { label: string; text: string; copied: boolean; onCopy: () => void }) {
  return (
    <div className="flex items-start gap-3 border border-line bg-void px-3 py-2">
      <code className="min-w-0 flex-1 font-mono break-all text-ink">{text}</code>
      <button type="button" onClick={onCopy} className={TEXT_ACTION} aria-label={`Copy ${label} command`}>
        {copied ? 'Copied' : 'Copy'}
      </button>
    </div>
  )
}

// DNS names and HTTP paths only reach Hubble for traffic Cilium's proxy
// handles, so recording them takes a policy that sends DNS (and HTTP on the
// ports given) through it while allowing everything: generate.go
// visibilityPolicy, rendered here and applied by the user, never by GuardBee.
function VisibilityBox({
  namespace,
  selector,
  name,
  onSendToVerdict,
}: {
  namespace: string
  selector: string
  name: string
  onSendToVerdict: (namespace: string, yaml: string) => void
}) {
  const [httpPorts, setHttpPorts] = useState('')
  const [yaml, setYaml] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [copied, setCopied] = useState<string | null>(null)
  const ready = namespace.trim() !== '' && selector.trim() !== ''
  const command = visibilityCommand(namespace, selector, httpPorts)

  async function show() {
    setError(null)
    try {
      setYaml((await fetchVisibilityPolicy(namespace.trim(), selector.trim(), name.trim(), httpPorts)).yaml)
    } catch (err) {
      setYaml(null)
      setError(err instanceof Error ? err.message : String(err))
    }
  }
  async function copy(key: string, text: string) {
    await navigator.clipboard.writeText(text)
    setCopied(key)
    setTimeout(() => setCopied(null), 1500)
  }

  return (
    <details className="border border-line bg-panel-raised/50 p-4 text-xs text-ink-dim" data-testid="visibility-box">
      <summary className="cursor-pointer font-semibold text-ink">Record DNS names and HTTP paths</summary>
      <div className="mt-3 space-y-3">
        <p>
          Hubble only sees names and paths for traffic Cilium's proxy handles. Apply this policy before recording: it allows
          everything, and sends DNS (and HTTP on the ports below) through the proxy. Then outside destinations become{' '}
          <code className="font-mono">toFQDNs</code> by exact name, and HTTP requests become rules by method and exact path. It has
          the generated policy's name, so applying the generated policy replaces it.
        </p>
        <div className="grid grid-cols-1 items-end gap-4 sm:grid-cols-[minmax(0,16rem)_auto]">
          <Field label="HTTP ports (optional)">
            <input
              type="text"
              value={httpPorts}
              onChange={(e) => setHttpPorts(e.target.value)}
              placeholder="8080, 80"
              className={`${INPUT} font-mono`}
            />
          </Field>
          <button type="button" onClick={show} disabled={!ready} className={SECONDARY}>
            Show visibility policy
          </button>
        </div>
        {error && (
          <p role="alert" className="text-drop">
            {error}
          </p>
        )}
        {yaml && (
          <>
            <div className="flex flex-wrap items-center gap-3">
              <button type="button" onClick={() => copy('yaml', yaml)} className={TEXT_ACTION}>
                {copied === 'yaml' ? 'Copied' : 'Copy'}
              </button>
              <button
                type="button"
                onClick={() => onSendToVerdict(namespace.trim(), yaml)}
                title="Check first that it drops nothing: expect 0 newly dropped"
                className={SECONDARY}
              >
                Check in Verdict
              </button>
            </div>
            <pre data-testid="visibility-yaml" className="max-h-80 overflow-auto border border-line bg-void p-3 font-mono text-ink">
              {yaml}
            </pre>
          </>
        )}
        <CommandLine label="visibility" text={command} copied={copied === 'cmd'} onCopy={() => copy('cmd', command)} />
      </div>
    </details>
  )
}
