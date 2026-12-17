package main

import (
	"net/netip"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/policy/api"
	policytypes "github.com/cilium/cilium/pkg/policy/types"
	"github.com/cilium/cilium/pkg/policy/utils"
)

// The agent gives an IP a cidr:<prefix> identity label only for prefixes a
// LIVE policy references (pkg/policy/cell's Importer: GetCIDRPrefixes →
// ipcache GetCIDRLabels), and the IP's identity carries its longest such
// prefix. A candidate's new, more specific toCIDR/toCIDRSet/egressDeny
// prefix therefore has no label on Hubble's copy of the destination: an
// allow read as NEWLY_DROPPED, and a deny, the dangerous direction, as
// UNCHANGED (#68). The engine still matches correctly whenever the IP's
// label is at least as specific as the rule's prefix (Cilium's CIDR
// selectors match by containment), or the prefix doesn't contain the IP.
// Only the remaining case, a prefix that contains the flow's IP but is more
// specific than any label it carries, is withheld (NOT_SIMULATED): what the
// agent would allocate there is ipcache's call, not reproduced here.

// cidrRulePrefixes is one rule's subject and the CIDR prefixes its L3
// peers reference, collected the way Cilium's importer does (excepts
// included).
type cidrRulePrefixes struct {
	subject  *policytypes.LabelSelector
	prefixes []netip.Prefix
}

func cidrPrefixesOf(rules api.Rules) []cidrRulePrefixes {
	var out []cidrRulePrefixes
	for _, r := range rules {
		entries := utils.RulesToPolicyEntries(api.Rules{r})
		if len(entries) == 0 {
			continue
		}
		if p := policy.GetCIDRPrefixes(entries); len(p) > 0 {
			out = append(out, cidrRulePrefixes{subject: entries[0].Subject, prefixes: p})
		}
	}
	return out
}

// cidrUnlabeled reports whether a CIDR rule selecting one of the flow's
// endpoints has a prefix that contains the world peer's IP but is more
// specific than every cidr: label that peer carries, so the engine can't
// see whether the agent would select it. A peer without a parseable IP is
// treated as possibly inside any such prefix.
func cidrUnlabeled(sets []cidrRulePrefixes, f *flowpb.Flow) bool {
	if len(sets) == 0 {
		return false
	}
	src, dst := f.GetSource(), f.GetDestination()
	peer, rawIP := dst, f.GetIP().GetDestination()
	if !fqdnCandidate(peer) {
		peer, rawIP = src, f.GetIP().GetSource() // an ingress rule's world source
		if !fqdnCandidate(peer) {
			return false
		}
	}
	ip, ipErr := netip.ParseAddr(rawIP)
	ip = ip.Unmap()
	longest := -1
	for _, l := range labels.ParseLabelArray(peer.GetLabels()...) {
		if p := l.GetCIDRPrefix(); p != nil && p.Bits() > longest {
			longest = p.Bits()
		}
	}
	srcLbls := labels.ParseLabelArray(src.GetLabels()...)
	dstLbls := labels.ParseLabelArray(dst.GetLabels()...)
	for _, s := range sets {
		if s.subject == nil || !s.subject.Matches(srcLbls) && !s.subject.Matches(dstLbls) {
			continue
		}
		for _, p := range s.prefixes {
			if p.Bits() == 0 || p.Bits() <= longest {
				continue // world label, or as coarse as a label the agent allocated
			}
			if ipErr != nil || p.Contains(ip) {
				return true
			}
		}
	}
	return false
}
