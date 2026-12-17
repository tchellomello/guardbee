package main

// The engine's world label for a CIDR selector depends on the agent's IP
// families: labels.getWorldLabel turns an IPv4 prefix (or 0.0.0.0/0) into
// reserved:world-ipv4 only when IPv6 is enabled too, and Hubble reports
// world peers with whatever label the cluster's agents chose. GuardBee
// embeds Cilium's packages with option.Config's defaults (both families
// on), so without this a single-stack cluster's world traffic never
// matched toCIDR 0.0.0.0/0 or toCIDRSet (#69). The flags are process-global
// in Cilium, so they are set once, before any policy is parsed, from the
// cluster's own cilium-config (or a capture's record of it).

import (
	"context"
	"fmt"
	"time"

	"github.com/cilium/cilium/pkg/option"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// ipFamilies is what the cluster's agents run with; nil fields mean
// unknown (no capture field, unreadable ConfigMap, absent key).
type ipFamilies struct {
	IPv4 *bool `json:"ipv4,omitempty"`
	IPv6 *bool `json:"ipv6,omitempty"`
}

// readIPFamilies reads enable-ipv4/enable-ipv6 from cilium-config, the
// same ConfigMap and RBAC newHTTPGate already uses. An absent key is the
// agent's own default (pkg/defaults: both true), which is what an install
// that never set it runs with.
func readIPFamilies(ctx context.Context, core kubernetes.Interface) (ipFamilies, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cm, err := core.CoreV1().ConfigMaps(hubbleNamespace).Get(ctx, "cilium-config", metav1.GetOptions{})
	if err != nil {
		return ipFamilies{}, fmt.Errorf("can't read %s/cilium-config for the cluster's IP families (%v)", hubbleNamespace, err)
	}
	flag := func(key string, def bool) *bool {
		v, ok := cm.Data[key]
		b := def
		if ok {
			b = v == "true"
		}
		return &b
	}
	return ipFamilies{IPv4: flag(option.EnableIPv4Name, true), IPv6: flag(option.EnableIPv6Name, true)}, nil
}

// apply sets Cilium's process-global families, returning a warning when
// they are unknown and the engine keeps its dual-stack default.
func (f ipFamilies) apply() string {
	if f.IPv4 == nil || f.IPv6 == nil {
		option.Config.EnableIPv4, option.Config.EnableIPv6 = true, true
		return "the cluster's IP families are unknown; judging as dual-stack, so toCIDR/toCIDRSet verdicts on world traffic may be wrong on a single-stack cluster"
	}
	option.Config.EnableIPv4, option.Config.EnableIPv6 = *f.IPv4, *f.IPv6
	return ""
}

// applyClusterIPFamilies reads and applies the live cluster's families,
// returning a warning (never an error: without them the engine still runs,
// just as before this check existed).
func applyClusterIPFamilies(ctx context.Context, core kubernetes.Interface) (ipFamilies, string) {
	f, err := readIPFamilies(ctx, core)
	if err != nil {
		return f, err.Error() + "; " + f.apply()
	}
	return f, f.apply()
}

// applyCaptureIPFamilies sets the families a capture recorded, for a
// process that judges only that capture (verdict --flows-file, generate).
func applyCaptureIPFamilies(c *capture) string {
	var f ipFamilies
	if c.header != nil && c.header.IPFamilies != nil {
		f = *c.header.IPFamilies
	}
	if w := f.apply(); w != "" {
		return "capture has no recorded IP families: " + w
	}
	return ""
}

// captureFamilyNote warns when a capture was recorded with other families
// than the ones this process already judges with (the UI's live cluster).
func captureFamilyNote(c *capture) string {
	if c.header == nil || c.header.IPFamilies == nil || c.header.IPFamilies.IPv4 == nil || c.header.IPFamilies.IPv6 == nil {
		return ""
	}
	f := *c.header.IPFamilies
	if *f.IPv4 != option.Config.EnableIPv4 || *f.IPv6 != option.Config.EnableIPv6 {
		return fmt.Sprintf("capture was recorded with enable-ipv4=%t enable-ipv6=%t, but it is judged with this cluster's enable-ipv4=%t enable-ipv6=%t; toCIDR/toCIDRSet verdicts on world traffic may differ", *f.IPv4, *f.IPv6, option.Config.EnableIPv4, option.Config.EnableIPv6)
	}
	return ""
}
