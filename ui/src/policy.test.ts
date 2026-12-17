import { describe, expect, it } from 'vitest'
import {
  BLANK_POLICY,
  generateCiliumNetworkPolicyYAML,
  ruleHasNoEffectiveSelector,
  ruleProducesNoOutput,
  type EgressRule,
  type IngressRule,
  type PolicyModel,
} from './policy'

function emptyIngressRule(overrides: Partial<IngressRule> = {}): IngressRule {
  return {
    id: 'ingress-1',
    fromEndpoints: [],
    fromCIDRs: [],
    fromEntities: [],
    toPorts: [],
    ...overrides,
  }
}

function emptyEgressRule(overrides: Partial<EgressRule> = {}): EgressRule {
  return {
    id: 'egress-1',
    toEndpoints: [],
    toCIDRs: [],
    toEntities: [],
    toServices: [],
    toPorts: [],
    ...overrides,
  }
}

describe('generateCiliumNetworkPolicyYAML', () => {
  it('emits an explicit ingressDeny for a policy with zero ingress/egress rules', () => {
    const yaml = generateCiliumNetworkPolicyYAML(BLANK_POLICY)
    expect(yaml).toContain('  ingressDeny:\n    - {}')
  })

  it('renders a fromEndpoints ingress rule with ports', () => {
    const model: PolicyModel = {
      ...BLANK_POLICY,
      ingressRules: [
        emptyIngressRule({
          fromEndpoints: [{ matchLabels: { app: 'frontend' } }],
          toPorts: [{ port: '8080', protocol: 'TCP' }],
        }),
      ],
    }
    const yaml = generateCiliumNetworkPolicyYAML(model)
    expect(yaml).toContain('  ingress:')
    expect(yaml).toContain('    - fromEndpoints:')
    expect(yaml).toContain('            app: "frontend"')
    expect(yaml).toContain('      toPorts:')
    expect(yaml).toContain('            - port: "8080"')
    expect(yaml).toContain('              protocol: TCP')
  })

  it('renders a fromCIDRs ingress rule', () => {
    const model: PolicyModel = {
      ...BLANK_POLICY,
      ingressRules: [emptyIngressRule({ fromCIDRs: ['10.0.0.0/8'] })],
    }
    const yaml = generateCiliumNetworkPolicyYAML(model)
    expect(yaml).toContain('    - fromCIDR:')
    expect(yaml).toContain('        - "10.0.0.0/8"')
  })

  it('renders a fromEntities ingress rule', () => {
    const model: PolicyModel = {
      ...BLANK_POLICY,
      ingressRules: [emptyIngressRule({ fromEntities: ['world'] })],
    }
    const yaml = generateCiliumNetworkPolicyYAML(model)
    expect(yaml).toContain('    - fromEntities:')
    expect(yaml).toContain('        - world')
  })

  it('renders a toEndpoints egress rule with ports', () => {
    const model: PolicyModel = {
      ...BLANK_POLICY,
      egressRules: [
        emptyEgressRule({
          toEndpoints: [{ matchLabels: { app: 'database' } }],
          toPorts: [{ port: '5432', protocol: 'TCP' }],
        }),
      ],
    }
    const yaml = generateCiliumNetworkPolicyYAML(model)
    expect(yaml).toContain('  egress:')
    expect(yaml).toContain('    - toEndpoints:')
    expect(yaml).toContain('            app: "database"')
    expect(yaml).toContain('      toPorts:')
    expect(yaml).toContain('            - port: "5432"')
  })

  it('renders a toCIDRs egress rule', () => {
    const model: PolicyModel = {
      ...BLANK_POLICY,
      egressRules: [emptyEgressRule({ toCIDRs: ['0.0.0.0/0'] })],
    }
    const yaml = generateCiliumNetworkPolicyYAML(model)
    expect(yaml).toContain('    - toCIDR:')
    expect(yaml).toContain('        - "0.0.0.0/0"')
  })

  it('renders a toEntities egress rule', () => {
    const model: PolicyModel = {
      ...BLANK_POLICY,
      egressRules: [emptyEgressRule({ toEntities: ['cluster'] })],
    }
    const yaml = generateCiliumNetworkPolicyYAML(model)
    expect(yaml).toContain('    - toEntities:')
    expect(yaml).toContain('        - cluster')
  })

  it('escapes a literal double quote in the description', () => {
    const model: PolicyModel = {
      ...BLANK_POLICY,
      description: 'Allows "trusted" traffic only',
    }
    const yaml = generateCiliumNetworkPolicyYAML(model)
    expect(yaml).toContain('  description: "Allows \\"trusted\\" traffic only"')
  })

  it('emits matchLabels: {} when the target has no labels', () => {
    const model: PolicyModel = { ...BLANK_POLICY, targetLabels: {} }
    const yaml = generateCiliumNetworkPolicyYAML(model)
    expect(yaml).toContain('    matchLabels: {}')
  })

  it('emits an explicit egressDeny when egressDenyAll is set, instead of omitting egress', () => {
    const model: PolicyModel = { ...BLANK_POLICY, egressDenyAll: true }
    const yaml = generateCiliumNetworkPolicyYAML(model)
    expect(yaml).toContain('  egressDeny:\n    - {}')
    expect(yaml).not.toContain('  egress:')
  })

  it('omits egress entirely (default-allow) when egressDenyAll is false and there are no egress rules', () => {
    const yaml = generateCiliumNetworkPolicyYAML(BLANK_POLICY)
    expect(yaml).not.toContain('egress')
  })

  it('emits a CiliumClusterwideNetworkPolicy with no metadata.namespace', () => {
    const model: PolicyModel = {
      ...BLANK_POLICY,
      kind: 'CiliumClusterwideNetworkPolicy',
      namespace: 'homeassistant',
    }
    const yaml = generateCiliumNetworkPolicyYAML(model)
    expect(yaml).toContain('kind: CiliumClusterwideNetworkPolicy')
    expect(yaml).not.toContain('namespace: homeassistant')
  })

  it('folds the clusterwide target namespace into an explicit io.kubernetes.pod.namespace match label', () => {
    const model: PolicyModel = {
      ...BLANK_POLICY,
      kind: 'CiliumClusterwideNetworkPolicy',
      namespace: 'homeassistant',
      targetLabels: { app: 'backend' },
    }
    const yaml = generateCiliumNetworkPolicyYAML(model)
    expect(yaml).toContain('      app: "backend"')
    expect(yaml).toContain('      io.kubernetes.pod.namespace: "homeassistant"')
  })

  it('a clusterwide policy with no target namespace set matches that app across every namespace', () => {
    const model: PolicyModel = {
      ...BLANK_POLICY,
      kind: 'CiliumClusterwideNetworkPolicy',
      namespace: '',
      targetLabels: { app: 'backend' },
    }
    const yaml = generateCiliumNetworkPolicyYAML(model)
    expect(yaml).not.toContain('io.kubernetes.pod.namespace')
  })

  it('renders a toServices egress rule as its own rule item', () => {
    const model: PolicyModel = {
      ...BLANK_POLICY,
      egressRules: [
        emptyEgressRule({
          toServices: [{ serviceName: 'postgres', namespace: 'data' }],
          toPorts: [{ port: '5432', protocol: 'TCP' }],
        }),
      ],
    }
    const yaml = generateCiliumNetworkPolicyYAML(model)
    expect(yaml).toContain('    - toServices:')
    expect(yaml).toContain('        - k8sService:')
    expect(yaml).toContain('            serviceName: "postgres"')
    expect(yaml).toContain('            namespace: "data"')
    expect(yaml).toContain('      toPorts:')
  })
})

describe('ruleHasNoEffectiveSelector', () => {
  it('is true when an endpoint has only an empty label key', () => {
    const rule = emptyIngressRule({ fromEndpoints: [{ matchLabels: { '': '' } }] })
    expect(ruleHasNoEffectiveSelector(rule)).toBe(true)
  })

  it('is false when an endpoint has a real label', () => {
    const rule = emptyIngressRule({ fromEndpoints: [{ matchLabels: { app: 'foo' } }] })
    expect(ruleHasNoEffectiveSelector(rule)).toBe(false)
  })

  it('is false for a rule using fromEntities/fromCIDRs instead of endpoints', () => {
    const rule = emptyIngressRule({ fromEntities: ['world'], fromCIDRs: ['1.2.3.0/24'] })
    expect(ruleHasNoEffectiveSelector(rule)).toBe(false)
  })
})

describe('ruleProducesNoOutput', () => {
  it('is true for a fully-empty rule', () => {
    expect(ruleProducesNoOutput(emptyIngressRule())).toBe(true)
  })

  it('is false once endpoints are set', () => {
    const rule = emptyIngressRule({ fromEndpoints: [{ matchLabels: { app: 'foo' } }] })
    expect(ruleProducesNoOutput(rule)).toBe(false)
  })

  it('is false once CIDRs are set', () => {
    expect(ruleProducesNoOutput(emptyIngressRule({ fromCIDRs: ['10.0.0.0/8'] }))).toBe(false)
  })

  it('is false once entities are set', () => {
    expect(ruleProducesNoOutput(emptyIngressRule({ fromEntities: ['host'] }))).toBe(false)
  })

  it('is false once ports are set', () => {
    expect(
      ruleProducesNoOutput(emptyIngressRule({ toPorts: [{ port: '80', protocol: 'TCP' }] })),
    ).toBe(false)
  })

  it('is false once toServices is set', () => {
    expect(
      ruleProducesNoOutput(emptyEgressRule({ toServices: [{ serviceName: 'postgres', namespace: 'data' }] })),
    ).toBe(false)
  })
})

describe('generateCiliumNetworkPolicyYAML deny rules (Block from a flow)', () => {
  const base: PolicyModel = { ...BLANK_POLICY, targetLabels: { run: 'x' } }

  it('emits a scoped egressDeny and opts egress out of default-deny when it is the only egress rule', () => {
    const yaml = generateCiliumNetworkPolicyYAML({
      ...base,
      ingressRules: [],
      egressRules: [emptyEgressRule({ deny: true, toCIDRs: ['98.67.213.35/32'], toPorts: [{ port: '443', protocol: 'TCP' }] })],
    })
    expect(yaml).toContain('  egressDeny:\n    - toCIDR:\n        - "98.67.213.35/32"')
    expect(yaml).toContain('  enableDefaultDeny:\n    egress: false\n')
    // Ingress is untouched: still the editor's own default-deny catchall.
    expect(yaml).toContain('  ingressDeny:\n    - {}')
    expect(yaml).not.toContain('ingress: false')
  })

  it('opts ingress out too when only a scoped ingressDeny exists, and drops the catchall', () => {
    const yaml = generateCiliumNetworkPolicyYAML({
      ...base,
      ingressRules: [emptyIngressRule({ deny: true, fromEntities: ['world'], toPorts: [{ port: '22', protocol: 'TCP' }] })],
    })
    expect(yaml).toContain('  ingressDeny:\n    - fromEntities:\n        - world')
    expect(yaml).not.toContain('- {}')
    expect(yaml).toContain('    ingress: false')
  })

  it('does NOT opt out when allow rules exist alongside the deny (default-deny is already intended)', () => {
    const yaml = generateCiliumNetworkPolicyYAML({
      ...base,
      ingressRules: [
        emptyIngressRule({ fromEntities: ['cluster'] }),
        emptyIngressRule({ deny: true, fromEntities: ['world'] }),
      ],
    })
    expect(yaml).toContain('  ingress:\n    - fromEntities:\n        - cluster')
    expect(yaml).toContain('  ingressDeny:\n    - fromEntities:\n        - world')
    expect(yaml).not.toContain('enableDefaultDeny')
  })
})

describe('generateCiliumNetworkPolicyYAML ingressUnmanaged', () => {
  const base: PolicyModel = { ...BLANK_POLICY, targetLabels: { run: 'x' } }
  const egressBlock = emptyEgressRule({ deny: true, toCIDRs: ['1.2.3.4/32'] })

  it('omits the ingress section instead of writing a deny-all catchall', () => {
    const yaml = generateCiliumNetworkPolicyYAML({ ...base, ingressUnmanaged: true, egressRules: [egressBlock] })
    expect(yaml).not.toContain('ingressDeny')
    expect(yaml).toContain('  egressDeny:')
  })

  it('still writes the default-deny catchall when not flagged (existing behavior)', () => {
    const yaml = generateCiliumNetworkPolicyYAML({ ...base, egressRules: [egressBlock] })
    expect(yaml).toContain('  ingressDeny:\n    - {}')
  })

  it('is ignored once an ingress rule exists', () => {
    const yaml = generateCiliumNetworkPolicyYAML({
      ...base,
      ingressUnmanaged: true,
      ingressRules: [emptyIngressRule({ fromEntities: ['cluster'] })],
    })
    expect(yaml).toContain('  ingress:\n    - fromEntities:\n        - cluster')
  })
})

describe('generateCiliumNetworkPolicyYAML L7 rules and toFQDNs', () => {
  it('gives a port with HTTP rules its own toPorts entry, quoting regex paths', () => {
    const model: PolicyModel = {
      ...BLANK_POLICY,
      ingressRules: [
        emptyIngressRule({
          fromEntities: ['cluster'],
          toPorts: [
            { port: '9090', protocol: 'TCP' },
            { port: '8080', protocol: 'TCP', http: [{ method: 'GET', path: '/orders(\\?.*)?' }, { method: '', path: '' }] },
          ],
        }),
      ],
    }
    expect(generateCiliumNetworkPolicyYAML(model)).toContain(
      [
        '      toPorts:',
        '        - ports:',
        '            - port: "9090"',
        '              protocol: TCP',
        '        - ports:',
        '            - port: "8080"',
        '              protocol: TCP',
        '          rules:',
        '            http:',
        '              - method: "GET"',
        '                path: "/orders(\\\\?.*)?"',
        '              - {}',
      ].join('\n'),
    )
  })

  it('writes DNS rules and toFQDNs peers', () => {
    const model: PolicyModel = {
      ...BLANK_POLICY,
      egressRules: [
        emptyEgressRule({
          toEntities: ['cluster'],
          toPorts: [{ port: '53', protocol: 'ANY', dns: [{ matchPattern: '*' }] }],
        }),
        emptyEgressRule({
          id: 'egress-2',
          toFQDNs: [{ matchName: 'example.com' }, { matchPattern: '*.example.org' }, { matchName: ' ' }],
          toPorts: [{ port: '443', protocol: 'TCP' }],
        }),
      ],
    }
    const yaml = generateCiliumNetworkPolicyYAML(model)
    expect(yaml).toContain(
      ['        - ports:', '            - port: "53"', '          rules:', '            dns:', '              - matchPattern: "*"'].join('\n'),
    )
    expect(yaml).toContain(
      ['    - toFQDNs:', '        - matchName: "example.com"', '        - matchPattern: "*.example.org"', '      toPorts:'].join('\n'),
    )
  })

  it('counts toFQDNs as output', () => {
    expect(ruleProducesNoOutput(emptyEgressRule({ toFQDNs: [{ matchName: 'example.com' }] }))).toBe(false)
  })
})
