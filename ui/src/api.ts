// Typed client for the Go backend's JSON API (see ../../ui.go). Field names
// and shapes mirror ui.go's verdictRequest/verdictResponse/flowsResponse
// exactly — these two files are the one contract, kept in sync by hand since
// there's no shared schema generation for a project this size yet.
import { isProbeStage, splitNDJSON, type ProbeStageId } from './shared/probeStages'
import type { ProbeNote } from './shared/probeNotes'
import type { EgressRule, IngressRule, PolicyModel } from './policy'
import type { FlowFilterParams } from './shared/flowFilter'
import { recordErrorMessage } from './shared/generate'

// The flow filter (shared/flowFilter.ts, ui.go's flowFilterParams) rides
// along as the same top-level keys the CLI flags use: toPod, fromIp, verdict…
export interface VerdictRequest extends FlowFilterParams {
  replaceExisting?: boolean
  namespace: string // "" = all namespaces
  candidateYAML: string
  last: number
  showUnchanged: boolean
}

export type VerdictChange = 'NEWLY_DROPPED' | 'NEWLY_ALLOWED' | 'L7_CHANGED' | 'UNCHANGED'

export interface VerdictRow {
  baselineAllowed?: boolean
  candidateAllowed?: boolean
  change: VerdictChange
  source: string
  destination: string
  protocol: string
  port: number
  count: number
  explanation: string
  // Which half of the verdict flipped (verdictRow.side in verdict.go):
  // the destination's ingress policy, the source's egress policy, or both.
  side?: 'ingress' | 'egress' | 'both'
  // The endpoints' security-identity labels as Hubble reports them
  // ("k8s:app=foo", "reserved:kube-apiserver", …).
  sourceLabels?: string[]
  destinationLabels?: string[]
  // The Kubernetes Service the flow was addressed to ("ns/name"), if any.
  destinationService?: string
  // DNS names Hubble recorded for a world/CIDR destination, which toFQDNs
  // is judged on; each name is its own row.
  destinationNames?: string[]
  // The L7 rules the proxy applies to this flow on each side, absent when
  // that side doesn't redirect it (verdictRow.l7Baseline/l7Candidate).
  l7Baseline?: string
  l7Candidate?: string
  // The L7 request the verdict was judged on ("DNS api.github.com."),
  // absent for a connection-level row (verdictRow.l7Request).
  l7Request?: string
}

export interface VerdictCounts {
  unchanged: number
  newlyDropped: number
  newlyAllowed: number
  l7Changed: number
  notSimulated: number
  replySkipped: number
  total: number
}

export interface VerdictResponse {
  namespace: string
  candidateRuleCount: number
  baselineRuleCount: number
  flowsRequested: number
  flowsSampled: number
  counts: VerdictCounts
  rows: VerdictRow[]
  // Live baseline policies the engine couldn't load (fromNodes/toNodes), see fetchBaselineRules in policies.go.
  skippedPolicies?: string[]
  // Candidate constructs that can't work as written (candidateWarnings in
  // dnsverdict.go), e.g. toFQDNs without any rules.dns.
  warnings?: string[]
  // The kubeconfig context and API server this verdict judged (see kubeTarget in kube.go).
  context?: string
  apiServer?: string
}

// A policy Cilium attributed a flow's verdict to (blame.go's policyRef).
// kind is Cilium's derived-from label as-is: CiliumNetworkPolicy,
// CiliumClusterwideNetworkPolicy, NetworkPolicy or ClusterNetworkPolicy.
export interface PolicyRef {
  kind?: string
  namespace?: string
  name?: string
  labels?: string[]
  revision?: number
  // How the CLI renders it ("CNP:ns/name", "CCNP:name", …).
  display: string
}

// blame.go's decisions; absent when the flow isn't a policy decision.
export type PolicyDecision = 'allowed' | 'denied' | 'default-deny' | 'audit'

export interface Flow {
  time: string
  verdict: string
  dropReason?: string
  // The side the verdict was taken on: INGRESS or EGRESS.
  direction?: string
  source: string
  destination: string
  l4: string
  // Security-identity labels Hubble reports for each endpoint.
  sourceLabels?: string[]
  destinationLabels?: string[]
  // Policy attribution (blame.go's flowAttribution), on policy-verdict events.
  decision?: PolicyDecision
  allowedBy?: PolicyRef[]
  deniedBy?: PolicyRef[]
  decidedBy?: string
}

export interface FlowsResponse {
  namespace: string
  flows: Flow[]
}

export interface NamespacesResponse {
  namespaces: string[]
}

export interface ProbePod {
  name: string
  uid: string
}

export type ProbeProtocol = 'TCP' | 'UDP'

export interface ConnectionProbeRequest {
  replaceExisting: boolean
  candidateNamespace: string
  namespace: string
  pod: string
  uid: string
  host: string
  port: number
  protocol: ProbeProtocol
  candidateYAML: string
  // A catalog entry id from ProbeCapabilities.images, never an image
  // reference; omitted against a server without a catalog.
  imageId?: string
}

export interface ConnectionProbeResponse {
  uid?: string
  context?: string
  apiServer?: string
  image?: string
  imageId?: string
  startedAt?: string
  durationMs?: number
  namespace: string
  pod: string
  host: string
  port: number
  protocol?: ProbeProtocol
  outcome?: 'connected' | 'generated' | 'failed' | 'inconclusive'
  message: string
  containerName?: string
  // count: identical trace events of one connection, folded server-side.
  flows?: (Flow & { count?: number })[]
  simulation?: VerdictResponse
  // warnings: problems with this attempt. notes: standing caveats every
  // attempt carries (ephemeral entry remains, simulation mode, …), each with
  // a stable code (see shared/probeNotes.ts).
  warnings?: string[]
  notes?: ProbeNote[]
}

export interface ProbeImage {
  id: string
  name: string
  image: string
  protocols: ProbeProtocol[]
  description?: string
  // pinned: referenced by digest, so every test runs the same bytes.
  pinned: boolean
}

export interface ProbeCapabilities {
  enabled: boolean
  protocols?: ProbeProtocol[]
  context?: string
  apiServer?: string
  image?: string
  images?: ProbeImage[]
}

export function fetchProbeCapabilities(): Promise<ProbeCapabilities> {
  return fetch('/api/probes/capabilities').then((res) => parseErrorOrJSON<ProbeCapabilities>(res))
}

// Unlike /api/pods (label suggestions), this inventory contains only running
// probe-eligible Pods and their UID, so replacement cannot target a namesake.
export interface ClusterService {
  namespace: string
  name: string
  ports?: { port: number; protocol: string }[]
}

// GET /api/services: every Service (namespace '' = all). forbidden is set
// when GuardBee's RBAC lacks "list" on Services, so callers can fall back
// to Services seen in flows instead of showing an error.
export async function fetchServices(namespace = ''): Promise<{ services: ClusterService[]; forbidden?: boolean }> {
  const res = await fetch(`/api/services?${new URLSearchParams(namespace ? { namespace } : {})}`)
  if (res.status === 403) return { services: [], forbidden: true }
  return parseErrorOrJSON<{ services: ClusterService[] }>(res)
}

export function fetchProbePods(namespace: string): Promise<{ pods: ProbePod[]; excluded?: Record<string, number> }> {
  return fetch(`/api/probes/pods?${new URLSearchParams({ namespace })}`).then((res) =>
    parseErrorOrJSON<{ pods: ProbePod[]; excluded?: Record<string, number> }>(res)
  )
}

export function runConnectionProbe(req: ConnectionProbeRequest): Promise<ConnectionProbeResponse> {
  return fetch('/api/probes/connection', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(req),
  }).then(async (res) => {
    if (!res.ok) throw new ConnectionProbeError(await res.text() || `request failed: ${res.status}`, res.status)
    return res.json() as Promise<ConnectionProbeResponse>
  })
}

// runConnectionProbeStream is runConnectionProbe reported as it happens:
// onStage fires for each stage the server reaches, then the result resolves.
// A rejection before anything happened is still a plain HTTP status; one
// after the stream began arrives as an {"error","status"} line and keeps the
// same definite-vs-uncertain meaning. A stream that ends without a terminal
// line is uncertain (status 0): something may already have been injected.
export async function runConnectionProbeStream(req: ConnectionProbeRequest, onStage: (stage: ProbeStageId) => void): Promise<ConnectionProbeResponse> {
  const res = await fetch('/api/probes/connection/stream', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(req),
  })
  if (!res.ok) throw new ConnectionProbeError(await res.text() || `request failed: ${res.status}`, res.status)
  if (!res.body) throw new ConnectionProbeError('Connection test stream unavailable', 0)
  const reader = res.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ''
  for (;;) {
    const { value, done } = await reader.read()
    buffer += decoder.decode(value, { stream: !done })
    let parsed: ReturnType<typeof splitNDJSON>
    try {
      parsed = splitNDJSON(done ? `${buffer}\n` : buffer)
    } catch {
      throw new ConnectionProbeError('Connection test stream was corrupted', 0)
    }
    buffer = parsed.rest
    for (const line of parsed.lines) {
      const event = line as { stage?: unknown; result?: ConnectionProbeResponse; error?: string; status?: number }
      if (event.result) return event.result
      if (event.error !== undefined) throw new ConnectionProbeError(event.error, event.status ?? 0)
      if (isProbeStage(event.stage)) onStage(event.stage)
    }
    if (done) throw new ConnectionProbeError('Connection test ended before reporting a result', 0)
  }
}

export class ConnectionProbeError extends Error {
  readonly definiteRejection: boolean
  readonly status: number
  constructor(message: string, status: number) {
    super(message)
    this.status = status
    this.name = 'ConnectionProbeError'
    this.definiteRejection = [400, 403, 405, 409, 413, 415, 422, 429].includes(status)
  }
}

async function parseErrorOrJSON<T>(res: Response): Promise<T> {
  if (!res.ok) {
    const text = await res.text()
    throw new Error(text || `request failed: ${res.status}`)
  }
  return res.json() as Promise<T>
}

export function runVerdict(req: VerdictRequest): Promise<VerdictResponse> {
  return fetch('/api/verdict', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(req),
  }).then((res) => parseErrorOrJSON<VerdictResponse>(res))
}

// Query string shared by the one-shot and streaming flows endpoints.
export function flowsQuery(namespace: string, last: number, filter?: FlowFilterParams): URLSearchParams {
  const params = new URLSearchParams({ last: String(last) })
  if (namespace) params.set('namespace', namespace)
  for (const [key, vals] of Object.entries(filter ?? {})) {
    for (const v of vals ?? []) params.append(key, v)
  }
  return params
}

export function fetchFlows(namespace: string, last: number, filter?: FlowFilterParams): Promise<FlowsResponse> {
  return fetch(`/api/flows?${flowsQuery(namespace, last, filter)}`).then((res) => parseErrorOrJSON<FlowsResponse>(res))
}

// GET /api/flow-filter-options: every value --verdict/--drop-reason-desc
// accept, from the pinned Cilium's own enums.
export interface FlowFilterOptions {
  verdicts: string[]
  dropReasons: string[]
  eventTypes: string[]
}

export function fetchFlowFilterOptions(): Promise<FlowFilterOptions> {
  return fetch('/api/flow-filter-options').then((res) => parseErrorOrJSON<FlowFilterOptions>(res))
}

export function fetchNamespaces(): Promise<NamespacesResponse> {
  return fetch('/api/namespaces').then((res) => parseErrorOrJSON<NamespacesResponse>(res))
}

export interface Pod {
  name: string
  labels: Record<string, string>
}

export interface PodsResponse {
  namespace: string
  pods: Pod[]
}

export function fetchPods(namespace: string): Promise<PodsResponse> {
  return fetch(`/api/pods?namespace=${encodeURIComponent(namespace)}`).then((res) =>
    parseErrorOrJSON<PodsResponse>(res)
  )
}

export interface WorkloadMatch {
  namespace: string
  name: string
  serviceAccount: string
  selected: boolean
  ingress: boolean
  egress: boolean
}

export interface WorkloadsResult {
  valid: boolean
  error?: string
  workloads: WorkloadMatch[]
}

export function fetchPolicyWorkloads(namespace: string, candidateYAML: string): Promise<WorkloadsResult> {
  return fetch('/api/policy/workloads', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ namespace, candidateYAML }),
  }).then((res) => parseErrorOrJSON<WorkloadsResult>(res))
}

export interface PolicyValidationResult {
  valid: boolean
  ruleCount?: number
  error?: string
}

export function validatePolicy(namespace: string, candidateYAML: string): Promise<PolicyValidationResult> {
  return fetch('/api/policy/validate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ namespace, candidateYAML }),
  }).then((res) => parseErrorOrJSON<PolicyValidationResult>(res))
}

// Policy Editor preset templates — read server-side from a directory of real
// CiliumNetworkPolicy YAML (see ../../templates.go) rather than hardcoded
// here. Rule shapes omit "id": the frontend assigns a fresh one wherever a
// template is actually loaded or a rule preset added to the canvas.
export interface GenericPolicyTemplate {
  id: string
  name: string
  description: string
  // Free-text grouping for the Policy Editor's "Presets & Starters" menu
  // (see templates.go's guardbeeCategoryAnnotation) — "" for a template
  // that hasn't been categorized, grouped under PresetMenu's fallback.
  category: string
  policy: Omit<PolicyModel, 'ingressRules' | 'egressRules'> & {
    ingressRules: Omit<IngressRule, 'id'>[]
    egressRules: Omit<EgressRule, 'id'>[]
  }
}

export interface IngressRuleTemplate {
  id: string
  name: string
  description: string
  rule: Omit<IngressRule, 'id'>
}

export interface EgressRuleTemplate {
  id: string
  name: string
  description: string
  rule: Omit<EgressRule, 'id'>
}

export interface TemplatesResponse {
  generic: GenericPolicyTemplate[]
  ingress: IngressRuleTemplate[]
  egress: EgressRuleTemplate[]
}

export function fetchTemplates(): Promise<TemplatesResponse> {
  return fetch('/api/templates').then((res) => parseErrorOrJSON<TemplatesResponse>(res))
}

// Live CiliumNetworkPolicy/CiliumClusterwideNetworkPolicy state (Policies
// tab) — what's actually enforced on the cluster right now, as opposed to
// the Policy Editor's in-progress candidate or a Verdict run's opaque
// baselineRuleCount.
export interface PolicyListItem {
  kind: 'CiliumNetworkPolicy' | 'CiliumClusterwideNetworkPolicy'
  name: string
  namespace?: string
  description?: string
  ingressRuleCount: number
  egressRuleCount: number
}

export interface PoliciesResponse {
  namespace: string
  policies: PolicyListItem[]
}

export function fetchPolicies(namespace: string): Promise<PoliciesResponse> {
  const params = new URLSearchParams()
  if (namespace) params.set('namespace', namespace)
  return fetch(`/api/policies?${params}`).then((res) => parseErrorOrJSON<PoliciesResponse>(res))
}

// EditablePolicyModel is the same shape GenericPolicyTemplate.policy already
// uses — "Edit in Policy Editor" (GET /api/policies/edit) reuses that one
// JSON shape rather than inventing a second one, so the frontend's existing
// "load a preset" code path handles a live policy with no new parsing logic.
export type EditablePolicyModel = GenericPolicyTemplate['policy']

export function fetchPolicyForEdit(kind: string, namespace: string, name: string): Promise<EditablePolicyModel> {
  const params = new URLSearchParams({ kind, name })
  if (namespace) params.set('namespace', namespace)
  return fetch(`/api/policies/edit?${params}`).then((res) => parseErrorOrJSON<EditablePolicyModel>(res))
}

// PolicyParseResult backs POST /api/policy/parse — the Policy Editor's
// YAML import/hand-edit path (PolicyEditorPanel.tsx): same {valid, error}
// shape PolicyValidationResult already uses on failure, so the frontend
// has one consistent error shape regardless of which endpoint reported it,
// but carries the structured EditablePolicyModel back on success so the
// edited/imported YAML can replace the draft's model, not just report
// pass/fail like validatePolicy does.
export interface PolicyParseResult {
  valid: boolean
  policy?: EditablePolicyModel
  // True when `policy` is NOT a faithful rendering of the YAML (a scoped
  // ingressDeny/egressDeny the editor model can't express) — callers must
  // keep the user's text rather than regenerate it from `policy`.
  lossy?: boolean
  // Set (> 1) for a "---"-separated paste: `policy` is only the first one,
  // and the paste is always lossy for the single-policy editor.
  documents?: number
  error?: string
}

export function parsePolicy(namespace: string, candidateYAML: string): Promise<PolicyParseResult> {
  return fetch('/api/policy/parse', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ namespace, candidateYAML }),
  }).then((res) => parseErrorOrJSON<PolicyParseResult>(res))
}

// VersionInfo backs GET /api/version — the UI's counterpart to the CLI's
// stderr version-skew warning (see ../../clusterversion.go's
// warnOnVersionSkew). Unknown means detection couldn't reach hubble-relay
// or get a real version out of it; Skewed/NodeSkew are mutually exclusive
// with Unknown and with each other (see clusterversion.go's
// clusterVersionState).
export interface VersionInfo {
  binary: string
  pinned: string
  detected?: string
  skewed: boolean
  nodeSkew: boolean
  nodeVersions?: string[]
  unknown: boolean
}

export function fetchVersion(): Promise<VersionInfo> {
  return fetch('/api/version').then((res) => parseErrorOrJSON<VersionInfo>(res))
}

// Binary + pinned engine only, no cluster round trip (?client=1) — fast
// enough for the header on page load.
export function fetchClientVersion(): Promise<VersionInfo> {
  return fetch('/api/version?client=1').then((res) => parseErrorOrJSON<VersionInfo>(res))
}

// CompatGate/CompatResponse back GET /api/compat — compat.go's featureGates
// table, read-only, surfaced verbatim so "why was my candidate rejected"
// has a page to check (CompatModal.tsx) instead of only the rejection
// error text from a validate/parse call.
export interface CompatGate {
  name: string
  minVersion?: string
  maxVersion?: string
  reason: string
}

export interface CompatResponse {
  pinned: string
  gates: CompatGate[]
}

export function fetchCompat(): Promise<CompatResponse> {
  return fetch('/api/compat').then((res) => parseErrorOrJSON<CompatResponse>(res))
}

// Generate tab (../../ui_generate.go). A capture lives server-side under an
// ID, so regenerating with different exclusions re-reads the same flows.
export interface CaptureMeta {
  id: string
  namespace: string
  selector: string
  flows: number
  start: string
  problems: string[]
  name: string
}

export interface GeneratedEdge {
  id: string
  direction: 'ingress' | 'egress'
  peer: { kind: 'endpoints' | 'fqdn' | 'entity'; labels?: Record<string, string>; entity?: string; name?: string }
  peerName: string
  protocol: string
  port: number
  flows: number
  firstSeen: string
  lastSeen: string
  excluded: boolean
  // DNS requests to this peer went through Cilium's DNS proxy.
  dns: boolean
  // Recorded HTTP requests, exact (empty without HTTP visibility).
  http: HTTPPath[]
}

export interface HTTPPath {
  method: string
  path: string
  query: boolean
  requests: number
}

export interface GenerateResult {
  yaml: string
  name: string
  edges: GeneratedEdge[]
  droppedToday: GeneratedEdge[]
  observedFlows: number
  skipped: Record<string, number>
  from: string
  to: string
  selfCheck: { judged: number; newlyDropped: string[] | null; passed: boolean }
  holdout: { ran: boolean; reason?: string; cut: string; trainFlows: number; testFlows: number; newlyDropped: string[] | null }
  newEdgesInTail: number
  refused?: 'self-check' | 'incomplete'
  notes: string[]
  problems: string[]
  skippedBaseline?: string[]
}

export interface GenerateRequest {
  captureId: string
  namespace: string
  selector: string
  direction: 'both' | 'ingress' | 'egress'
  peerLabelKeys: string[]
  name: string
  exclude: string[]
  allowIncomplete: boolean
}

export function uploadCapture(file: Blob): Promise<CaptureMeta> {
  return fetch('/api/generate/capture', { method: 'POST', body: file }).then((res) => parseErrorOrJSON<CaptureMeta>(res))
}

export function runGenerate(req: GenerateRequest): Promise<GenerateResult> {
  return fetch('/api/generate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(req),
  }).then((res) => parseErrorOrJSON<GenerateResult>(res))
}

// The policy to record under so Hubble sees DNS names and HTTP paths
// (generate --visibility-policy). Rendered only; nothing is applied.
export function fetchVisibilityPolicy(namespace: string, selector: string, name: string, httpPorts: string): Promise<{ yaml: string; name: string }> {
  const params = new URLSearchParams({ namespace, selector, name, httpPorts })
  return fetch(`/api/generate/visibility?${params}`).then((res) => parseErrorOrJSON<{ yaml: string; name: string }>(res))
}

export function captureDownloadURL(id: string): string {
  return `/api/generate/capture/${encodeURIComponent(id)}`
}

// Records live over SSE (GET /api/generate/record). Closing the returned
// EventSource stops the recording server-side and discards it.
export function recordCapture(
  namespace: string,
  selector: string,
  seconds: number,
  on: { progress: (flows: number) => void; done: (m: CaptureMeta) => void; error: (msg: string) => void },
): EventSource {
  const params = new URLSearchParams({ namespace, selector, seconds: String(seconds) })
  const es = new EventSource(`/api/generate/record?${params}`)
  es.addEventListener('progress', (e) => on.progress(JSON.parse((e as MessageEvent).data).flows))
  es.addEventListener('done', (e) => {
    es.close()
    on.done(JSON.parse((e as MessageEvent).data))
  })
  // A named "error" event carries the server's message; a plain error
  // event (no data) is the connection failing, e.g. a 400 before streaming.
  es.addEventListener('error', (e) => {
    es.close()
    on.error(recordErrorMessage((e as MessageEvent).data))
  })
  return es
}
