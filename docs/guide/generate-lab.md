---
layout: doc
title: Generate lab
description: Generate a CiliumNetworkPolicy from a workload's recorded traffic in the Lab, check it in Verdict, catch the nightly job the recording never saw, and add the missing rule by hand.
---

# Generate lab (policy from observed traffic)

The [Lab](lab.html) hardens a database with a policy you write. This lab
starts from the other end: **record what a workload really does, let
GuardBee write the policy, and then prove it before it enforces anything.**

It also shows where a generated policy stops being enough. A recording only
knows what happened while it ran. The `orders` workload here has a nightly
audit job that a few minutes of recording never sees, so the generated
policy would block it. Verdict finds that, and you add the missing rule by
hand in the Policy Editor.

The flow is the same in the UI and the CLI; each step shows both.

| Step | What you do | What proves it |
|---|---|---|
| 1 | Deploy `orders`, its client and its nightly audit CronJob | `rollout status` |
| 2 | Record `orders` and generate a policy | the self-check, holdout and saturation checks |
| 3 | Judge the policy against fresh traffic | Verdict: 0 newly dropped |
| 4 | Run the audit job the recording never saw | Verdict: 50 newly dropped |
| 5 | Add the missing rule by hand | Verdict: 0 newly dropped |
| 6 | Apply it and watch real traffic | `guardbee flows`: every path forwarded |

All manifests live in `lab/generate/`.

## Prerequisites

A running Lab ([Lab step 1](lab.html#step-1--bring-the-lab-up)) and the UI:

```
mise run lab-up
guardbee ui
```

---

## Step 1 — Deploy the workload

```
kubectl apply -f lab/generate/orders.yaml
kubectl -n orders rollout status deployment/orders
kubectl -n webapp rollout status deployment/orders-client
```

`orders.yaml` creates three things:

- **`orders`** (namespace `orders`, label `app=orders`) serves HTTP on
  `:8080` and checks `postgres.postgres.svc.cluster.local:5432` every 4
  seconds, so it needs DNS (`UDP:53`) and Postgres (`TCP:5432`) egress.
- **`orders-client`** (namespace `webapp`) calls `orders:8080` every 5
  seconds: the ingress any recording sees.
- **`orders-audit`** (namespace `webapp`) is a CronJob scheduled for
  03:00 that sweeps `orders:8080` 20 times. You'll run it by hand in step 4.
  Don't run it yet: it must stay out of the recording.

---

## Step 2 — Record and generate

### In the UI

Open **Generate**. Type `orders` in **Namespace** and pick `app=orders` from
the **Endpoint selector** suggestions (they come from the live pods in that
namespace). Keep **Record live**, set **Duration** to `60` or more, and click
**Record and generate**.

<div class="shot">
<div class="shot-titlebar"><span class="shot-dot red"></span><span class="shot-dot yellow"></span><span class="shot-dot green"></span><span class="shot-label">generate — workload</span></div>
<img src="../images/generate-01-workload.png" alt="Generate tab: namespace orders, the endpoint selector field suggesting app=orders, Record live selected with a 300 second duration" />
</div>

When the recording ends, the tab shows the checks, one row per edge, and the
policy:

<div class="shot">
<div class="shot-titlebar"><span class="shot-dot red"></span><span class="shot-dot yellow"></span><span class="shot-dot green"></span><span class="shot-label">generate — result</span></div>
<img src="../images/generate-02-result.png" alt="Generated app-orders-generated: self-check, holdout and saturation all pass; three edges allowed: ingress from webapp/app=orders-client on TCP/8080, egress to postgres/app=postgres on TCP/5432 and to kube-system/k8s-app=kube-dns on UDP/53; the policy YAML below" />
</div>

<div class="expect" markdown="1">
<div class="expect-titlebar"><span class="expect-dot red"></span><span class="expect-dot yellow"></span><span class="expect-dot green"></span><span class="expect-label">Expected result</span></div>
<div class="expect-body" markdown="1">

**Edges · 3 of 3 allowed**, all three checks green:

```
ingress  webapp/app=orders-client      TCP/8080
egress   postgres/app=postgres         TCP/5432
egress   kube-system/k8s-app=kube-dns  UDP/53
```

No `orders-audit`: it hasn't run.

</div>
</div>

Unticking an edge leaves it out: the policy is regenerated and checked again
from the same recording. **Download capture** saves the recording for the CLI.

### In the CLI

`record` writes the capture to a file; `generate` turns it into a policy.
The upload view of the Generate tab shows both commands for the namespace and
selector you typed:

<div class="shot">
<div class="shot-titlebar"><span class="shot-dot red"></span><span class="shot-dot yellow"></span><span class="shot-dot green"></span><span class="shot-label">generate — CLI commands</span></div>
<img src="../images/generate-04-cli.png" alt="Upload capture view showing the guardbee record and guardbee generate commands for namespace orders and selector app=orders, each with a Copy button" />
</div>

For the lab, a minute is enough:

```
guardbee record -n orders --selector app=orders --duration 60s -o orders.flows.jsonl.gz
guardbee generate -n orders --selector app=orders --flows-file orders.flows.jsonl.gz > orders-generated.yaml
```

`generate` prints the policy on stdout and the checks on stderr, and exits
`0`. It refuses to print a policy when the self-check fails (exit `2`) or the
capture says traffic may be missing (exit `3`, for example events Hubble
lost); record again in that case. On a real workload, record for as long as
its slowest regular traffic takes to show up: `--duration 24h` is common.

### What the checks warn you about

Had the audit job started near the end of the recording, the checks would
have said so. The holdout (a policy built from the first 80% of the window,
judged on the last 20%) drops the new peer, and saturation counts one peer
first seen at the end. Both mean the recording was too short to trust:

<div class="shot">
<div class="shot-titlebar"><span class="shot-dot red"></span><span class="shot-dot yellow"></span><span class="shot-dot green"></span><span class="shot-label">generate — window warnings</span></div>
<img src="../images/generate-03-window-warnings.png" alt="A recording the audit job ran into at the end: the holdout drops 1 of the last 66 flows and 1 peer first appeared at the end of the window, both marked with a warning; the edges include webapp/app=orders-audit" />
</div>

A quiet window gives no such warning, which is why the next steps exist.

---

## Step 3 — Judge it against fresh traffic

### In the UI

Click **✎ Edit in Policy Editor**. The generated policy opens in the Policy
Editor, where it parses as a valid CiliumNetworkPolicy. Click **Test in
Verdict Simulator**, then **Run verdict** (namespace `orders`).

### In the CLI

```
guardbee verdict -n orders orders-generated.yaml
```

<div class="expect" markdown="1">
<div class="expect-titlebar"><span class="expect-dot red"></span><span class="expect-dot yellow"></span><span class="expect-dot green"></span><span class="expect-label">Expected result</span></div>
<div class="expect-body" markdown="1">

**0 newly dropped**, exit `0`: everything `orders` did in the last few
minutes is still allowed.

</div>
</div>

This is the result that would ship the policy, and it would cause an outage
at 03:00.

---

## Step 4 — The job the recording never saw

Run the nightly audit now:

```
kubectl -n webapp create job --from=cronjob/orders-audit orders-audit-now
kubectl -n webapp wait --for=condition=complete job/orders-audit-now --timeout=120s
```

Judge the same policy again, only on the audit job's flows.

**In the UI:** in Verdict, expand **Filters**, set **From → Label / entity**
to `k8s:app=orders-audit`, and click **Run verdict**.

**In the CLI:**

```
guardbee verdict -n orders --from-label k8s:app=orders-audit orders-generated.yaml
```

<div class="shot">
<div class="shot-titlebar"><span class="shot-dot red"></span><span class="shot-dot yellow"></span><span class="shot-dot green"></span><span class="shot-label">verdict — the missed job</span></div>
<img src="../images/generate-05-verdict-drop.png" alt="Verdict run: 50 newly dropped, 50 real flows would BREAK if this candidate merged; the flow graph and table show webapp/orders-audit-now to orders on TCP:8080 as NEWLY_DROPPED, with Allow / Deny and + Add to Policy buttons" />
</div>

<div class="expect" markdown="1">
<div class="expect-titlebar"><span class="expect-dot red"></span><span class="expect-dot yellow"></span><span class="expect-dot green"></span><span class="expect-label">Expected result</span></div>
<div class="expect-body" markdown="1">

```
NEWLY_DROPPED  webapp/orders-audit-now-… -> orders/orders-…  TCP:8080
```

**50 newly dropped**, exit `2`.

</div>
</div>

---

## Step 5 — Add the missing rule by hand

### In the UI

On the `NEWLY_DROPPED` row, click **+ Add to Policy**. The Policy Editor
opens a new ingress rule on the same draft: peer `app=orders-audit` in
`webapp`, port `TCP 8080`, with the live pod it matches listed.

<div class="shot">
<div class="shot-titlebar"><span class="shot-dot red"></span><span class="shot-dot yellow"></span><span class="shot-dot green"></span><span class="shot-label">policy editor — the added rule</span></div>
<img src="../images/generate-06-add-rule.png" alt="Policy Editor rule dialog: Ingress source #2 allows app=orders-audit in webapp on TCP 8080, and Matching pods (live) lists orders-audit-now" />
</div>

The generated policy is a starting point, not a closed file: add or narrow
anything else here the same way (the [Policy Editor](commands.html#ui)
covers peers, entities, CIDRs and ports). Close the dialog, click **Test in
Verdict Simulator** and **Run verdict** with the same filter.

### In the CLI

Add the rule to `orders-generated.yaml` under `ingress:`:

```yaml
    - fromEndpoints:
        - matchLabels:
            "app": "orders-audit"
            "io.kubernetes.pod.namespace": "webapp"
      toPorts:
        - ports:
            - port: "8080"
              protocol: TCP
```

`lab/generate/orders-with-audit.yaml` is the finished file. Judge it:

```
guardbee verdict -n orders --from-label k8s:app=orders-audit lab/generate/orders-with-audit.yaml
guardbee verdict -n orders lab/generate/orders-with-audit.yaml
```

<div class="shot">
<div class="shot-titlebar"><span class="shot-dot red"></span><span class="shot-dot yellow"></span><span class="shot-dot green"></span><span class="shot-label">verdict — fixed</span></div>
<img src="../images/generate-07-verdict-clean.png" alt="Verdict run of the edited policy: 50 unchanged, 0 newly dropped, No regressions" />
</div>

<div class="expect" markdown="1">
<div class="expect-titlebar"><span class="expect-dot red"></span><span class="expect-dot yellow"></span><span class="expect-dot green"></span><span class="expect-label">Expected result</span></div>
<div class="expect-body" markdown="1">

**0 newly dropped**, exit `0`, for the audit job's flows and for everything
else.

</div>
</div>

---

## Step 6 — Apply it and watch real traffic

```
kubectl apply -f lab/generate/orders-with-audit.yaml
kubectl -n webapp delete job orders-audit-now
kubectl -n webapp create job --from=cronjob/orders-audit orders-audit-now
guardbee flows -n orders --last 200
guardbee flows -n orders --last 300 --verdict DROPPED
```

<div class="expect" markdown="1">
<div class="expect-titlebar"><span class="expect-dot red"></span><span class="expect-dot yellow"></span><span class="expect-dot green"></span><span class="expect-label">Expected result</span></div>
<div class="expect-body" markdown="1">

Every path `FORWARDED` with the policy enforcing default deny:

```
FORWARDED  orders/orders            -> kube-system/coredns  UDP:53
FORWARDED  orders/orders            -> postgres/postgres    TCP:5432
FORWARDED  webapp/orders-audit-now  -> orders/orders        TCP:8080
FORWARDED  webapp/orders-client     -> orders/orders        TCP:8080
```

and `0 flows` dropped.

</div>
</div>

---

## Clean up

```
kubectl delete -f lab/generate/orders-with-audit.yaml
kubectl -n webapp delete job orders-audit-now --ignore-not-found
kubectl delete -f lab/generate/orders.yaml
```

## What this lab shows

- **Generate proves the translation, not the coverage.** The self-check
  means the policy allows every recorded flow, judged by Cilium's own
  engine. It can't know about traffic that never happened while you
  recorded.
- **The holdout and saturation checks tell you when to record longer.**
  A quiet window passes them, so they don't replace a long recording.
- **Verdict on fresh traffic is the gate.** Run it again after the
  workload's slowest regular traffic (cron jobs, failover, certificate
  renewals) has had a chance to happen.
- **Edit the result like any other policy.** **+ Add to Policy** turns a
  `NEWLY_DROPPED` row into a rule, and the Policy Editor takes it from there.

`lab-validate.sh` runs this whole story, CLI side, on every CI Lab run.

## Next

| To | Read |
|---|---|
| Every `record` and `generate` flag, exit code and check | [Commands → generate](commands.html#generate) |
| How the generator picks labels and why it never writes `toCIDR` | [How it works](how-it-works.html) |
| Build a policy from default deny instead, layer by layer | [Zero-trust walkthrough](zero-trust-walkthrough.html) |
