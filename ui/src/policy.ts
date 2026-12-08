// Data model, presets, and YAML generator for CiliumNetworkPolicy /
// CiliumClusterwideNetworkPolicy (cilium.io/v2).

export type Protocol = 'TCP' | 'UDP' | 'ICMP' | 'ANY'

// A CiliumClusterwideNetworkPolicy has no metadata.namespace — PolicyModel's
// `namespace` field means something slightly different depending on `kind`
// (see generateCiliumNetworkPolicyYAML below): metadata.namespace for a CNP,
// or an explicit io.kubernetes.pod.namespace match label on the target
// selector for a CCNP. Reusing the one field keeps every namespace-aware
// bit of the editor (the live-pod picker, peer autocomplete) working
// unchanged for both kinds.
export type PolicyKind = 'CiliumNetworkPolicy' | 'CiliumClusterwideNetworkPolicy'

export interface PortRule {
  port: string
  protocol: Protocol
  // This port's L7 rules (rules.http / rules.dns): at most one kind, as
  // Cilium allows one L7 parser per port. Absent/empty = plain L4 port.
  // Only method + path for HTTP: a rule with host or header matching never
  // reaches the editor (templates.go's portRulesFitEditorModel), so
  // regenerating can't drop one and open the port wider.
  http?: HTTPRule[]
  dns?: FQDNMatch[]
}

// Cilium's PortRuleHTTP minus host/headers. Empty method or path = any.
// Both are regexes Envoy matches against the whole value.
export interface HTTPRule {
  method: string
  path: string
}

// Cilium's FQDNSelector: toFQDNs peers and rules.dns entries share it.
// One of matchName (exact) or matchPattern ("*" wildcards).
export interface FQDNMatch {
  matchName?: string
  matchPattern?: string
}

export interface EndpointSelectorRule {
  matchLabels: Record<string, string>
  namespace?: string
}

// K8sServiceRef is the simple (and by far the most common) form of Cilium's
// `Service` union — selecting one k8s Service by name/namespace rather than
// a whole set of Services via a label selector (api.K8sServiceSelectorNamespace,
// deferred: a v1 simplification, see generateCiliumNetworkPolicyYAML).
export interface K8sServiceRef {
  serviceName: string
  namespace: string
}

export interface IngressRule {
  id: string
  fromEndpoints: EndpointSelectorRule[]
  fromCIDRs: string[]
  fromEntities: string[] // "world" | "host" | "cluster"
  toPorts: PortRule[]
  // True = this entry is a scoped block (spec.ingressDeny) rather than an
  // allow (spec.ingress). Absent/false = allow, so every existing model and
  // stored draft keeps its meaning.
  deny?: boolean
}

export interface EgressRule {
  id: string
  toEndpoints: EndpointSelectorRule[]
  toCIDRs: string[]
  toEntities: string[] // "world" | "host" | "cluster"
  // Cilium's ToServices — egress-only, no ingress equivalent exists in the
  // real API (FromServices isn't a thing: inbound traffic doesn't originate
  // "from" a Service). Scoped to the K8sService{name, namespace} form only;
  // selecting a whole set of Services by label (K8sServiceSelector) is
  // deferred — see generateCiliumNetworkPolicyYAML's toServices branch.
  //
  // FromRequires/ToRequires (Cilium's AND-style peer-narrowing constraint)
  // were deliberately NOT added alongside this: the exact Cilium version
  // this project pins (go.mod: v1.20.4) marks both Deprecated with
  // `+kubebuilder:validation:MaxItems=0` — a real cluster's CRD schema
  // rejects any non-empty value outright. An editor feature for it would
  // generate YAML that parses fine in this tool but gets rejected by the
  // real cluster on apply, which is exactly the kind of guessed-semantics
  // bug this project's embedded-real-engine principle exists to prevent.
  toServices: K8sServiceRef[]
  // toFQDNs: egress-only, allow-only (Cilium has no toFQDNs on egressDeny
  // in the editor's model). Absent = none.
  toFQDNs?: FQDNMatch[]
  toPorts: PortRule[]
  // See IngressRule.deny — spec.egressDeny when true.
  deny?: boolean
}

export interface PolicyModel {
  kind: PolicyKind
  name: string
  namespace: string
  description: string
  targetLabels: Record<string, string>
  ingressRules: IngressRule[]
  egressRules: EgressRule[]
  // True means "deliberately deny all egress" (spec.egressDeny), distinct
  // from egressRules being empty because it hasn't been configured yet
  // (spec.egress omitted entirely, which is default-allow — see the egress
  // branch of generateCiliumNetworkPolicyYAML below). Ingress needs no
  // equivalent flag: an empty ingressRules list already means default-deny
  // for ingress, both in this editor and in real Cilium semantics.
  egressDenyAll: boolean
  // True means "this policy deliberately has no ingress section" (default
  // allow), the ingress-side mirror of egress's omit-when-empty behavior.
  // Without it, an empty ingressRules list always means default-deny and
  // the generator writes `ingressDeny: - {}` — which would lock down a
  // pod's ingress as a side effect of, say, a policy that only blocks one
  // egress destination. Only consulted while ingressRules is empty; adding
  // any ingress rule makes it irrelevant, so nothing needs to clear it.
  ingressUnmanaged?: boolean
}

// BLANK_POLICY is the editor's zero-state starting point — the one preset
// that's always available instantly (no fetch needed) as App.tsx's initial
// state and as the Policy Editor's "Blank Policy"/"Reset form" option. Every
// other preset (starting policies, and the per-rule "Web", "DNS", etc.
// buttons) is loaded over HTTP from the backend's /api/templates, which
// reads a directory of real CiliumNetworkPolicy YAML files rather than
// hardcoding them here — see shared/useTemplates.ts and templates.go.
export const BLANK_POLICY: PolicyModel = {
  kind: 'CiliumNetworkPolicy',
  name: 'custom-policy',
  namespace: 'default',
  description: 'Custom network policy',
  targetLabels: { app: 'my-service' },
  ingressRules: [],
  egressRules: [],
  egressDenyAll: false,
}

// IdlessPolicyModel is the shape every "whole policy" payload from the
// backend arrives in before it's usable as a PolicyModel — a generic
// template, a live policy loaded via "Edit in Policy Editor", or a
// successfully parsed hand-edited/imported YAML (see api.ts's
// EditablePolicyModel, which this is structurally identical to). None of
// them carry rule ids: the backend never invents one, since the same
// preset/parsed policy can be loaded more than once.
export type IdlessPolicyModel = Omit<PolicyModel, 'ingressRules' | 'egressRules'> & {
  ingressRules: Omit<IngressRule, 'id'>[]
  egressRules: Omit<EgressRule, 'id'>[]
}

// Assigns fresh rule ids to an id-less rule list — shared by App.tsx
// ("Edit in Policy Editor") and PolicyEditorPanel.tsx (loading a generic
// preset, or a successfully parsed hand-edited/imported YAML), so there's
// exactly one place a rule id gets minted rather than three.
export function toPolicyModel(editable: IdlessPolicyModel): PolicyModel {
  return {
    ...editable,
    ingressRules: editable.ingressRules.map((r, i) => ({ ...r, id: `ingress-${Date.now()}-${i}` })),
    egressRules: editable.egressRules.map((r, i) => ({ ...r, id: `egress-${Date.now()}-${i}` })),
  }
}

// Rule-level presets: common ingress/egress patterns (DNS, world HTTPS,
// cluster-internal, …) a user can drop into a rule list with one click
// instead of hand-assembling endpoints/entities/ports every time — distinct
// from the generic policy templates, which replace the whole policy model.
// "rule" has no "id": a fresh one is assigned wherever a preset is actually
// added to the canvas, since the same preset can be added more than once.
export interface IngressRulePreset {
  id: string
  name: string
  description: string
  rule: Omit<IngressRule, 'id'>
}

export interface EgressRulePreset {
  id: string
  name: string
  description: string
  rule: Omit<EgressRule, 'id'>
}

// A peer endpoint whose matchLabels have no non-empty key (e.g. the user
// cleared a label's key in the editor) isn't "no peer specified" — the
// generator below still emits a `- matchLabels:` list item for it, with
// nothing underneath, which Cilium reads as matching every endpoint. That's
// silently equivalent to "allow from/to anything" and needs a visible
// warning rather than looking like an ordinary scoped rule.
function endpointIsEffectivelyEmpty(ep: EndpointSelectorRule): boolean {
  return Object.entries(ep.matchLabels).filter(([k]) => k.trim()).length === 0
}

export function ruleHasNoEffectiveSelector(rule: IngressRule | EgressRule): boolean {
  const endpoints = 'fromEndpoints' in rule ? rule.fromEndpoints : rule.toEndpoints
  return endpoints.length > 0 && endpoints.some(endpointIsEffectivelyEmpty)
}

// True when a rule contributes zero lines to the generated YAML — every
// peer/CIDR/entity and every port has been cleared, so the rule is a no-op:
// still a node in the graph, but invisible to the actual generated policy.
export function ruleProducesNoOutput(rule: IngressRule | EgressRule): boolean {
  const endpoints = 'fromEndpoints' in rule ? rule.fromEndpoints : rule.toEndpoints
  const cidrs = 'fromCIDRs' in rule ? rule.fromCIDRs : rule.toCIDRs
  const entities = 'fromEntities' in rule ? rule.fromEntities : rule.toEntities
  const toServices = 'toServices' in rule ? rule.toServices : []
  const toFQDNs = 'toEndpoints' in rule ? (rule.toFQDNs ?? []) : []
  return (
    endpoints.length === 0 &&
    cidrs.length === 0 &&
    entities.length === 0 &&
    toServices.length === 0 &&
    toFQDNs.length === 0 &&
    rule.toPorts.length === 0
  )
}


export function generateCiliumNetworkPolicyYAML(model: PolicyModel): string {
  const lines: string[] = []

  const isClusterwide = model.kind === 'CiliumClusterwideNetworkPolicy'

  lines.push('apiVersion: cilium.io/v2')
  lines.push(`kind: ${model.kind}`)
  lines.push('metadata:')
  lines.push(`  name: ${model.name || 'unnamed-policy'}`)
  // A CiliumClusterwideNetworkPolicy has no metadata.namespace — the
  // Namespace field's value goes into the endpointSelector instead, below.
  if (!isClusterwide && model.namespace) {
    lines.push(`  namespace: ${model.namespace}`)
  }
  lines.push('spec:')
  if (model.description) {
    lines.push(`  description: "${model.description.replace(/"/g, '\\"')}"`)
  }

  // endpointSelector
  lines.push('  endpointSelector:')
  const targetLabelEntries = Object.entries(model.targetLabels).filter(([k]) => k.trim())
  if (targetLabelEntries.length > 0) {
    lines.push('    matchLabels:')
    for (const [k, v] of targetLabelEntries) {
      lines.push(`      ${k}: "${v}"`)
    }
    if (isClusterwide && model.namespace) {
      lines.push(`      io.kubernetes.pod.namespace: "${model.namespace}"`)
    }
  } else if (isClusterwide && model.namespace) {
    lines.push('    matchLabels:')
    lines.push(`      io.kubernetes.pod.namespace: "${model.namespace}"`)
  } else {
    lines.push('    matchLabels: {}')
  }

  // Cilium turns a direction default-deny as soon as ANY rule for it
  // exists, deny-only included (api.Rule.EnableDefaultDeny: "if a policy
  // only has Ingress or IngressDeny rules, then the default for ingress is
  // true"), so a policy that only blocks one flow would silently block
  // everything else too. A direction with scoped denies and no allows must
  // opt out explicitly; confirmed against the vendored engine. Mirrored
  // exactly by templates.go's policyFitsEditorModel.
  let ingressDefaultDenyOff = false
  let egressDefaultDenyOff = false

  // ingress
  const ingressAllow = model.ingressRules.filter((r) => !r.deny)
  const ingressDeny = linesForIngressRules(model.ingressRules.filter((r) => r.deny))
  if (ingressAllow.length === 0 && ingressDeny.length === 0 && model.ingressUnmanaged) {
    // Deliberately no ingress section — see PolicyModel.ingressUnmanaged.
  } else if (ingressAllow.length === 0 && ingressDeny.length === 0) {
    // No allow rules yet doesn't mean "nothing to generate" — the rest of
    // this editor already labels a rule-less target "Ingress: Default Deny"
    // (see PolicyGraph.tsx's target node badge and its "+ Default Deny —
    // click to add a rule" node), but omitting the ingress key entirely
    // left that label false: Cilium leaves ingress fully open until some
    // key (Ingress/IngressDeny/Egress/EgressDeny) is actually present, and
    // Sanitize() rejects a spec with none of them at all. An explicit
    // empty-match ingressDeny rule is the one Cilium-valid way to write
    // "deny all ingress" (confirmed against the vendored policy engine —
    // see examples/postgres-default-deny.yaml's comment for the same
    // finding) — it's what makes this editor's own "Default Deny" promise
    // real instead of a decorative label on a no-op policy.
    lines.push('  ingressDeny:')
    lines.push('    - {}')
  } else {
    if (ingressAllow.length > 0) {
      lines.push('  ingress:')
      lines.push(...linesForIngressRules(ingressAllow))
    }
    if (ingressDeny.length > 0) {
      lines.push('  ingressDeny:')
      lines.push(...ingressDeny)
      if (ingressAllow.length === 0) ingressDefaultDenyOff = true
    }
  }

  // egress
  const egressAllow = model.egressRules.filter((r) => !r.deny)
  const egressDeny = linesForEgressRules(model.egressRules.filter((r) => r.deny))
  if (model.egressDenyAll) {
    // The one Cilium-valid way to write "deny all egress" — a bare empty
    // `egress: []` doesn't work, Sanitize() rejects a rule with none of
    // Ingress/IngressDeny/Egress/EgressDeny at all (same finding as
    // ingress's own ingressDeny fallback above, confirmed against the
    // vendored policy engine — see examples/postgres-default-deny.yaml).
    lines.push('  egressDeny:')
    lines.push('    - {}')
  } else {
    if (egressAllow.length > 0) {
      lines.push('  egress:')
      lines.push(...linesForEgressRules(egressAllow))
    }
    if (egressDeny.length > 0) {
      lines.push('  egressDeny:')
      lines.push(...egressDeny)
      if (egressAllow.length === 0) egressDefaultDenyOff = true
    }
  }

  if (ingressDefaultDenyOff || egressDefaultDenyOff) {
    lines.push('  enableDefaultDeny:')
    if (ingressDefaultDenyOff) lines.push('    ingress: false')
    if (egressDefaultDenyOff) lines.push('    egress: false')
  }

  return lines.join('\n') + '\n'
}

// One YAML list item per peer kind (endpoints/CIDRs/entities/services), each
// carrying the rule's ports — identical for allow (ingress/egress) and deny
// (ingressDeny/egressDeny) lists, which share this shape in Cilium's API.
function linesForIngressRules(rules: IngressRule[]): string[] {
  const lines: string[] = []
  for (const rule of rules) {
    let emittedAny = false

    if (rule.fromEndpoints.length > 0) {
      emittedAny = true
      lines.push('    - fromEndpoints:')
      appendEndpointLines(lines, rule.fromEndpoints)
      appendPortLines(lines, rule.toPorts, '      ')
    }
    if (rule.fromCIDRs.length > 0) {
      emittedAny = true
      lines.push('    - fromCIDR:')
      for (const cidr of rule.fromCIDRs) lines.push(`        - "${cidr}"`)
      appendPortLines(lines, rule.toPorts, '      ')
    }
    if (rule.fromEntities.length > 0) {
      emittedAny = true
      lines.push('    - fromEntities:')
      for (const ent of rule.fromEntities) lines.push(`        - ${ent}`)
      appendPortLines(lines, rule.toPorts, '      ')
    }
    // If no endpoints/CIDRs/entities were specified, but ports were
    if (!emittedAny && rule.toPorts.length > 0) appendPortOnlyItem(lines, rule.toPorts)
  }
  return lines
}

function linesForEgressRules(rules: EgressRule[]): string[] {
  const lines: string[] = []
  for (const rule of rules) {
    let emittedAny = false

    if (rule.toEndpoints.length > 0) {
      emittedAny = true
      lines.push('    - toEndpoints:')
      appendEndpointLines(lines, rule.toEndpoints)
      appendPortLines(lines, rule.toPorts, '      ')
    }
    if (rule.toCIDRs.length > 0) {
      emittedAny = true
      lines.push('    - toCIDR:')
      for (const cidr of rule.toCIDRs) lines.push(`        - "${cidr}"`)
      appendPortLines(lines, rule.toPorts, '      ')
    }
    if (rule.toEntities.length > 0) {
      emittedAny = true
      lines.push('    - toEntities:')
      for (const ent of rule.toEntities) lines.push(`        - ${ent}`)
      appendPortLines(lines, rule.toPorts, '      ')
    }
    // toServices — scoped to the simple K8sService{name, namespace} form
    // only (Cilium's api.Service also supports K8sServiceSelector, selecting
    // a whole set of Services by label; deferred as a v1 simplification,
    // same spirit as this editor's existing toPorts/toCIDR scope decisions).
    if (rule.toServices.length > 0) {
      emittedAny = true
      lines.push('    - toServices:')
      for (const svc of rule.toServices) {
        lines.push('        - k8sService:')
        lines.push(`            serviceName: "${svc.serviceName}"`)
        if (svc.namespace) lines.push(`            namespace: "${svc.namespace}"`)
      }
      appendPortLines(lines, rule.toPorts, '      ')
    }
    const fqdns = (rule.toFQDNs ?? []).filter(fqdnMatchSet)
    if (fqdns.length > 0) {
      emittedAny = true
      lines.push('    - toFQDNs:')
      for (const f of fqdns) lines.push(...fqdnMatchLines(f, '        '))
      appendPortLines(lines, rule.toPorts, '      ')
    }
    if (!emittedAny && rule.toPorts.length > 0) appendPortOnlyItem(lines, rule.toPorts)
  }
  return lines
}

function fqdnMatchSet(f: FQDNMatch): boolean {
  return Boolean(f.matchName?.trim() || f.matchPattern?.trim())
}

// One list item of an FQDNSelector. JSON.stringify gives a valid YAML
// double-quoted scalar, so names and patterns ("*") need no other escaping.
function fqdnMatchLines(f: FQDNMatch, indent: string): string[] {
  if (f.matchName?.trim()) return [`${indent}- matchName: ${JSON.stringify(f.matchName.trim())}`]
  return [`${indent}- matchPattern: ${JSON.stringify((f.matchPattern ?? '').trim())}`]
}

function appendEndpointLines(lines: string[], endpoints: EndpointSelectorRule[]) {
  for (const ep of endpoints) {
    lines.push('        - matchLabels:')
    for (const [k, v] of Object.entries(ep.matchLabels).filter(([k]) => k.trim())) {
      lines.push(`            ${k}: "${v}"`)
    }
    if (ep.namespace) lines.push(`            io.kubernetes.pod.namespace: "${ep.namespace}"`)
  }
}

function appendPortOnlyItem(lines: string[], ports: PortRule[]) {
  lines.push('    - toPorts:')
  appendPortEntries(lines, ports, '        ')
}

function appendPortLines(lines: string[], ports: PortRule[], indent: string) {
  if (ports.length === 0) return
  lines.push(`${indent}toPorts:`)
  appendPortEntries(lines, ports, `${indent}  `)
}

function hasL7(p: PortRule): boolean {
  return (p.http?.length ?? 0) > 0 || (p.dns ?? []).some(fqdnMatchSet)
}

// Plain ports share one toPorts entry, as before. A port with L7 rules gets
// its own entry, since rules apply to every port of the entry they're in.
function appendPortEntries(lines: string[], ports: PortRule[], indent: string) {
  const plain = ports.filter((p) => !hasL7(p))
  if (plain.length > 0) {
    lines.push(`${indent}- ports:`)
    for (const p of plain) appendPortItem(lines, p, `${indent}    `)
  }
  for (const p of ports.filter(hasL7)) {
    lines.push(`${indent}- ports:`)
    appendPortItem(lines, p, `${indent}    `)
    lines.push(`${indent}  rules:`)
    if ((p.http?.length ?? 0) > 0) {
      lines.push(`${indent}    http:`)
      for (const h of p.http ?? []) {
        const fields: string[] = []
        if (h.method.trim()) fields.push(`method: ${JSON.stringify(h.method.trim())}`)
        if (h.path.trim()) fields.push(`path: ${JSON.stringify(h.path.trim())}`)
        // {} is Cilium's "any request", still through the proxy.
        if (fields.length === 0) lines.push(`${indent}      - {}`)
        else lines.push(`${indent}      - ${fields[0]}`, ...fields.slice(1).map((f) => `${indent}        ${f}`))
      }
    } else {
      lines.push(`${indent}    dns:`)
      for (const d of (p.dns ?? []).filter(fqdnMatchSet)) lines.push(...fqdnMatchLines(d, `${indent}      `))
    }
  }
}

function appendPortItem(lines: string[], p: PortRule, indent: string) {
  lines.push(`${indent}- port: "${p.port}"`)
  if (p.protocol && p.protocol !== 'ANY') lines.push(`${indent}  protocol: ${p.protocol}`)
}
