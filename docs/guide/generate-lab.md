---
layout: doc
title: Generate lab
description: Generate a CiliumNetworkPolicy, with DNS names and HTTP paths, from a workload's recorded traffic in the Lab, check it in Verdict, catch the nightly job the recording never saw, and add the missing rule by hand.
---

# Generate lab (policy from observed traffic)

The [Lab](lab.html) hardens a database with a policy you write. This lab
starts from the other end: **record what a workload really does, let
GuardBee write the policy, and then prove it before it enforces anything.**
The policy goes down to the request: outside destinations by DNS name
(`toFQDNs`), HTTP by method and path.

It also shows where a generated policy stops being enough. A recording only
knows what happened while it ran. The `orders` workload here has a nightly
audit job that a few minutes of recording never sees, so the generated
policy would block it. Verdict finds that, and you add the missing rule by
hand in the Policy Editor.

The flow is the same in the UI and the CLI; each step shows both.

| Step | What you do | What proves it |
|---|---|---|
| 1 | Deploy `orders`, its client and its nightly audit CronJob | `rollout status` |
| 2 | Apply the visibility policy, so Hubble records names and paths | Verdict: 0 newly dropped |
| 3 | Record `orders` and generate a policy | the self-check, holdout and saturation checks |
| 4 | Judge the policy against fresh traffic | Verdict: 0 newly dropped |
| 5 | Run the audit job the recording never saw | Verdict: newly dropped, `GET /orders/export` named |
| 6 | Add the missing rule by hand | Verdict: 0 newly dropped |
| 7 | Apply it and watch real traffic | `guardbee flows`: every path forwarded, `/admin` refused |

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
  `:8080`, checks `postgres.postgres.svc.cluster.local:5432` every 4
  seconds and calls `https://example.com` every 10, so it needs DNS
  (`UDP:53`), Postgres (`TCP:5432`) and `example.com` (`TCP:443`) egress.
- **`orders-client`** (namespace `webapp`) calls `orders:8080` every 5
  seconds with `GET /orders`, `GET /orders?id=<n>` and `POST /orders`: the
  ingress any recording sees.
- **`orders-audit`** (namespace `webapp`) is a CronJob scheduled for
  03:00 that calls `GET /orders/export` 20 times. You'll run it by hand in
  step 5. Don't run it yet: it must stay out of the recording.

---

## Step 2 — Make names and paths visible

Hubble records DNS names and HTTP paths only for traffic Cilium's proxy
handles, which means traffic some policy already gives an L7 rule. Without
that, `generate` sees `example.com` as an address in `world` and the HTTP
calls as `TCP:8080`, and writes L3/L4 rules.

The **visibility policy** fixes that while you record. It allows everything,
and it sends DNS (and HTTP on the ports you name) through the proxy. It has
the same name as the policy `generate` writes, so applying the generated
policy later replaces it. GuardBee writes it; you apply it. GuardBee itself
never changes the cluster.

### In the UI

In **Generate**, type `orders` in **Namespace** and pick `app=orders` in
**Endpoint selector**. Open **Record DNS names and HTTP paths**, type `8080`
in **HTTP ports** and click **Show visibility policy**:

<div class="shot">
<div class="shot-titlebar"><span class="shot-dot red"></span><span class="shot-dot yellow"></span><span class="shot-dot green"></span><span class="shot-label">generate — visibility policy</span></div>
<img src="../images/generate-visibility.png" alt="Record DNS names and HTTP paths, opened: HTTP ports 8080, the visibility policy app-orders-generated allowing all entities and sending DNS and TCP 8080 through the proxy, and the matching guardbee generate --visibility-policy command" />
</div>

Click **Check in Verdict** and **Run verdict** before you apply it. Then
**Copy** it and apply it with `kubectl apply -f -`.

### In the CLI

```
guardbee generate -n orders --selector app=orders --visibility-policy --http-port 8080 > visibility.yaml
guardbee verdict -n orders visibility.yaml
kubectl apply -f visibility.yaml
```

<div class="expect" markdown="1">
<div class="expect-titlebar"><span class="expect-dot red"></span><span class="expect-dot yellow"></span><span class="expect-dot green"></span><span class="expect-label">Expected result</span></div>
<div class="expect-body" markdown="1">

**0 newly dropped**, exit `0`. DNS and `TCP:8080` flows show as
`L7_CHANGED`: still allowed, now through the proxy. `NEWLY_ALLOWED` rows on
your own cluster would mean live policies restrict the workload today, and
the visibility policy lifts that while it is applied.

</div>
</div>

Wait a few seconds for the proxy to take over before you record.

---

## Step 3 — Record and generate

### In the UI

Still in **Generate**, keep **Record live**, set **Duration** to `60` or
more, and click **Record and generate**.

<div class="shot">
<div class="shot-titlebar"><span class="shot-dot red"></span><span class="shot-dot yellow"></span><span class="shot-dot green"></span><span class="shot-label">generate — workload</span></div>
<img src="../images/generate-01-workload.png" alt="Generate tab: namespace orders, the endpoint selector field suggesting app=orders, Record live selected with a 300 second duration" />
</div>

When the recording ends, the tab shows the checks, one row per edge, and the
policy:

<div class="shot">
<div class="shot-titlebar"><span class="shot-dot red"></span><span class="shot-dot yellow"></span><span class="shot-dot green"></span><span class="shot-label">generate — result</span></div>
<img src="../images/generate-02-result.png" alt="Generated app-orders-generated: self-check, holdout and saturation all pass; four edges allowed: ingress from webapp/app=orders-client on TCP/8080 with GET /orders and POST /orders, egress to postgres/app=postgres on TCP/5432, to kube-system/k8s-app=kube-dns on UDP/53 with a DNS rule, and to example.com on TCP/443; the policy YAML below" />
</div>

<div class="expect" markdown="1">
<div class="expect-titlebar"><span class="expect-dot red"></span><span class="expect-dot yellow"></span><span class="expect-dot green"></span><span class="expect-label">Expected result</span></div>
<div class="expect-body" markdown="1">

**Edges · 4 of 4 allowed**, all three checks green:

```
ingress  webapp/app=orders-client      TCP/8080  GET /orders?…  POST /orders
egress   postgres/app=postgres         TCP/5432
egress   kube-system/k8s-app=kube-dns  UDP/53    DNS (any name, through the proxy)
egress   example.com                   TCP/443
```

No `orders-audit`: it hasn't run.

</div>
</div>

The rules are exact: the paths and the method as recorded (a path seen with
a query string also matches any query), and `example.com` by `matchName`.
Nothing is generalized. The DNS rule is there because `toFQDNs` only works
while the workload's DNS goes through the proxy: that is how Cilium learns
which addresses `example.com` has.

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
<img src="../images/generate-03-window-warnings.png" alt="A recording the audit job ran into at the end: the holdout drops flows of the last 20% and 1 peer first appeared at the end of the window, both marked with a warning; the edges include webapp/app=orders-audit" />
</div>

A quiet window gives no such warning, which is why the next steps exist.

---

## Step 4 — Judge it against fresh traffic

The generated policy replaces the visibility policy (same name), so judge it
that way: as a replacement, not on top of a policy that allows everything.

### In the UI

Click **✎ Edit in Policy Editor**. The generated policy opens in the Policy
Editor, names and paths included. Click **Test in Verdict Simulator**, keep
**Replace matching live policies**, and click **Run verdict** (namespace
`orders`).

### In the CLI

```
guardbee verdict --replace-existing -n orders orders-generated.yaml
```

<div class="expect" markdown="1">
<div class="expect-titlebar"><span class="expect-dot red"></span><span class="expect-dot yellow"></span><span class="expect-dot green"></span><span class="expect-label">Expected result</span></div>
<div class="expect-body" markdown="1">

**0 newly dropped**, exit `0`: everything `orders` did in the last few
minutes is still allowed. The HTTP and DNS flows are `L7_CHANGED`: the
visibility policy allowed any request there, the generated one only the
recorded ones.

</div>
</div>

This is the result that would ship the policy, and it would cause an outage
at 03:00.

---

## Step 5 — The job the recording never saw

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
guardbee verdict --replace-existing -n orders --from-label k8s:app=orders-audit orders-generated.yaml
```

<div class="shot">
<div class="shot-titlebar"><span class="shot-dot red"></span><span class="shot-dot yellow"></span><span class="shot-dot green"></span><span class="shot-label">verdict — the missed job</span></div>
<img src="../images/generate-05-verdict-drop.png" alt="Verdict run: every sampled audit flow newly dropped, the real flows would BREAK if this candidate merged; the flow graph and table show webapp/orders-audit-now to orders on TCP:8080 as NEWLY_DROPPED, the HTTP rows naming GET /orders/export, with Allow / Deny and + Add to Policy buttons" />
</div>

<div class="expect" markdown="1">
<div class="expect-titlebar"><span class="expect-dot red"></span><span class="expect-dot yellow"></span><span class="expect-dot green"></span><span class="expect-label">Expected result</span></div>
<div class="expect-body" markdown="1">

```
NEWLY_DROPPED  webapp/orders-audit-now-… -> orders/orders-…  TCP:8080
NEWLY_DROPPED  webapp/orders-audit-now-… -> orders/orders-…  TCP:8080  HTTP GET /orders/export
```

Every audit flow Hubble still holds is **newly dropped** (how many depends
on the buffer), exit `2`. The HTTP rows name the request the job makes.

</div>
</div>

---

## Step 6 — Add the missing rule by hand

### In the UI

On a `NEWLY_DROPPED` row, click **+ Add to Policy**. The Policy Editor
opens a new ingress rule on the same draft: peer `app=orders-audit` in
`webapp`, port `TCP 8080`, with the live pod it matches listed. That opens
all of `8080` to the job; narrow it to the one request it makes: set **L7**
on the port to **HTTP**, method `GET`, path `/orders/export`.

<div class="shot">
<div class="shot-titlebar"><span class="shot-dot red"></span><span class="shot-dot yellow"></span><span class="shot-dot green"></span><span class="shot-label">policy editor — the added rule</span></div>
<img src="../images/generate-06-add-rule.png" alt="Policy Editor rule dialog: Ingress source #2 allows app=orders-audit in webapp on TCP 8080, L7 set to HTTP with method GET and path /orders/export, and Matching pods (live) lists orders-audit-now" />
</div>

The generated policy is a starting point, not a closed file: add or narrow
anything else here the same way (the [Policy Editor](commands.html#ui)
covers peers, entities, CIDRs, DNS names, ports and their HTTP or DNS
rules). Close the dialog, click **Test in Verdict Simulator** and **Run
verdict** with the same filter.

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
          rules:
            http:
              - method: "GET"
                path: "/orders/export"
```

`lab/generate/orders-with-audit.yaml` is the finished file. Judge it:

```
guardbee verdict --replace-existing -n orders --from-label k8s:app=orders-audit lab/generate/orders-with-audit.yaml
guardbee verdict --replace-existing -n orders lab/generate/orders-with-audit.yaml
```

<div class="shot">
<div class="shot-titlebar"><span class="shot-dot red"></span><span class="shot-dot yellow"></span><span class="shot-dot green"></span><span class="shot-label">verdict — fixed</span></div>
<img src="../images/generate-07-verdict-clean.png" alt="Verdict run of the edited policy: 0 newly dropped; the audit job's flows to TCP:8080 are L7_CHANGED, from HTTP any request to HTTP GET /orders/export" />
</div>

<div class="expect" markdown="1">
<div class="expect-titlebar"><span class="expect-dot red"></span><span class="expect-dot yellow"></span><span class="expect-dot green"></span><span class="expect-label">Expected result</span></div>
<div class="expect-body" markdown="1">

**0 newly dropped**, exit `0`, for the audit job's flows and for everything
else. Its flows are `L7_CHANGED`: from any request to `GET /orders/export`.

</div>
</div>

---

## Step 7 — Apply it and watch real traffic

Applying it replaces the visibility policy:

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

Every path `FORWARDED` (or `REDIRECTED`, the proxy's half of an L7 flow)
with the policy enforcing default deny:

```
FORWARDED  orders/orders            -> kube-system/coredns  UDP:53
FORWARDED  orders/orders            -> postgres/postgres    TCP:5432
FORWARDED  orders/orders            -> reserved:world       TCP:443
FORWARDED  webapp/orders-audit-now  -> orders/orders        TCP:8080
FORWARDED  webapp/orders-client     -> orders/orders        TCP:8080
```

and `0 flows` dropped. The `TCP:443` flow is `example.com`, allowed by name; the table shows its identity.

</div>
</div>

The L7 rules enforce too. A path the policy doesn't list gets `403` from
Cilium's proxy, and a name it doesn't list gets no connection:

```
kubectl -n webapp exec deploy/orders-client -- wget -S -O /dev/null http://orders.orders.svc.cluster.local:8080/admin
kubectl -n orders exec deploy/orders -- wget -T 5 -O /dev/null https://example.org
```

<div class="expect" markdown="1">
<div class="expect-titlebar"><span class="expect-dot red"></span><span class="expect-dot yellow"></span><span class="expect-dot green"></span><span class="expect-label">Expected result</span></div>
<div class="expect-body" markdown="1">

`HTTP/1.1 403 Forbidden` for `/admin`, and a timeout for `example.org`.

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

- **Names and paths need the proxy while you record.** The visibility
  policy puts DNS and HTTP behind it for the recording; the generated
  policy keeps them there.
- **Generate proves the translation, not the coverage.** The self-check
  means the policy allows every recorded flow and request, judged by
  Cilium's own engine. It can't know about traffic that never happened
  while you recorded.
- **The holdout and saturation checks tell you when to record longer.**
  A quiet window passes them, so they don't replace a long recording.
- **Verdict on fresh traffic is the gate.** Run it again after the
  workload's slowest regular traffic (cron jobs, failover, certificate
  renewals) has had a chance to happen.
- **Edit the result like any other policy.** **+ Add to Policy** turns a
  `NEWLY_DROPPED` row into a rule, and the Policy Editor narrows it to a
  path or a name.

`lab-validate.sh` runs this whole story, CLI side, on every CI Lab run.

## Next

| To | Read |
|---|---|
| Every `record` and `generate` flag, exit code and check | [Commands → generate](commands.html#generate) |
| How the generator picks labels, names and paths, and why it never writes `toCIDR` | [How it works](how-it-works.html) |
| Build a policy from default deny instead, layer by layer | [Zero-trust walkthrough](zero-trust-walkthrough.html) |
