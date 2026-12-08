---
layout: doc
title: Config file
description: Keep the flags you repeat on every run (kubeconfig, Cilium's namespace, the UI's address) in one TOML file.
---

# Config file

Every run against a cluster that installs Cilium in `cilium-system` needs `--hubble-namespace cilium-system`. A dedicated kubeconfig needs `--kubeconfig`. The UI on another port needs `--addr`. The config file remembers these, so you don't have to type them each time.

Use it for settings that describe **your setup**: which cluster, where Cilium runs, how the UI listens. Keep flags that describe **one run** (`-n`, `--last`, filters, `--enable-probes`) on the command line.

## Where it lives

```
~/.config/guardbee/config.toml
```

When `$XDG_CONFIG_HOME` is set, it is `$XDG_CONFIG_HOME/guardbee/config.toml` instead. The path is the same on Linux and macOS. No file is fine: every flag keeps its built-in default.

`--config path` reads another file instead, see [one file per cluster](#one-file-per-cluster).

## Example

A commented copy is in the repo at [`examples/config.toml`](https://github.com/tchellomello/guardbee/blob/main/examples/config.toml). A test loads it with the real loader, so it always parses.

```toml
# Flags most commands share. Each applies to every command that has the flag.
kubeconfig = "/home/me/.kube/homelab"
hubble-namespace = "cilium-system"
# hubble-addr = "hubble-relay.cilium-system.svc:80"
debug = false

# The ui command's own flags.
[ui]
addr = "127.0.0.1:9000"
# templates-dir = "/home/me/guardbee-presets"
# probe-images-file = "/home/me/probe-images.yaml"
```

```fish
mkdir -p ~/.config/guardbee
cp examples/config.toml ~/.config/guardbee/config.toml
```

## Keys

Keys are the flag names without the dashes. Each key sets exactly one flag.

| Key | Flag | Table | Commands | Type | Example |
|---|---|---|---|---|---|
| `kubeconfig` | `--kubeconfig` | top level | `policies`, `flows`, `blame`, `verdict`, `record`, `generate`, `ui`, `version` | string | `"/home/me/.kube/homelab"` |
| `hubble-namespace` | `--hubble-namespace` | top level | `policies`, `flows`, `blame`, `verdict`, `record`, `generate`, `ui`, `version` | string | `"cilium-system"` |
| `hubble-addr` | `--hubble-addr` | top level | `policies`, `flows`, `blame`, `verdict`, `record`, `generate`, `ui`, `version` | string | `"hubble-relay.cilium-system.svc:80"` |
| `debug` | `--debug`, `-D` | top level | `policies`, `flows`, `blame`, `verdict`, `record`, `generate`, `ui`, `version` | `true`/`false` | `true` |
| `addr` | `--addr` | `[ui]` | `ui` | string | `"127.0.0.1:9000"` |
| `templates-dir` | `--templates-dir` | `[ui]` | `ui` | string | `"/home/me/guardbee-presets"` |
| `probe-images-file` | `--probe-images-file` | `[ui]` | `ui` | string | `"/home/me/probe-images.yaml"` |

`compat` takes none of these flags and doesn't read the file.

Not keys, on purpose:

- **`enable-probes`**: [refused](#enable-probes-is-not-allowed).
- **`namespace`**, `all-namespaces`, `--last`, filters, `record` and `generate`'s own flags (`--selector`, `--duration`, `--output`, `--visibility-policy`, `--http-port`, ...) and the other per-run flags: they choose what one run looks at. A default namespace in a file would silently change what leaving out `-n` means (cluster-wide).

### Paths are used as written

There is no `~` or `$VAR` expansion: `kubeconfig = "~/.kube/homelab"` looks for a directory literally named `~`. Write paths in full.

### `probe-images-file`

As a flag, `--probe-images-file` needs `--enable-probes` and can't be combined with `--probe-image`. From the file it is only a default catalog, so it is used only when `ui` runs with `--enable-probes` and without `--probe-image`. Otherwise it is ignored, so keeping it in the file doesn't break a plain `guardbee ui`.

## Which value wins

**A flag > the file > the built-in default.** The file only replaces a flag's default. A flag on the command line always wins, including `--debug=false` over `debug = true`.

With this file:

```toml
kubeconfig = "/home/me/.kube/homelab"
hubble-namespace = "cilium-system"
```

| Command | `--hubble-namespace` | `--kubeconfig` |
|---|---|---|
| `guardbee flows -n myapp` | `cilium-system` (file) | `/home/me/.kube/homelab` (file) |
| `guardbee flows -n myapp --hubble-namespace kube-system` | `kube-system` (flag) | `/home/me/.kube/homelab` (file) |
| `guardbee flows -n myapp --kubeconfig /tmp/kind.yaml` | `cilium-system` (file) | `/tmp/kind.yaml` (flag) |

### `$KUBECONFIG`

Without `--kubeconfig`, GuardBee's built-in default is `$KUBECONFIG`, then `~/.kube/config`. A `kubeconfig` key replaces that default, so **it also wins over `$KUBECONFIG`**:

```fish
set -x KUBECONFIG ~/.kube/kind.yaml
guardbee flows -n myapp                               # uses the file's /home/me/.kube/homelab
guardbee flows -n myapp --kubeconfig ~/.kube/kind.yaml   # uses kind.yaml
```

If you switch clusters with `$KUBECONFIG` or `kubectl config use-context`, leave `kubeconfig` out of the file, or use [one file per cluster](#one-file-per-cluster).

## One file per cluster

`--config` points at another file. It replaces the default file; the two are not merged. Every command except `compat` takes it, after the command name:

```fish
guardbee flows --config ~/.config/guardbee/homelab.toml -n myapp
guardbee ui --config ~/.config/guardbee/kind.toml
```

A fish abbreviation saves the typing:

```fish
abbr -a gbh guardbee --config ~/.config/guardbee/homelab.toml
```

Unlike the default file, a file named with `--config` must exist: a typo in the path is an error, not "no config".

## See which value won

`--debug` logs the file it read and, for every key the file could set, the value used and where it came from: `flag`, `config file` or `default`. With the file above:

```fish
guardbee policies -n myapp --hubble-namespace kube-system --debug
```

<div class="expect" markdown="1">
<div class="expect-titlebar"><span class="expect-dot red"></span><span class="expect-dot yellow"></span><span class="expect-dot green"></span><span class="expect-label">Expected output</span></div>
<div class="expect-body" markdown="1">

```
level=DEBUG msg="config file loaded" path=/home/me/.config/guardbee/config.toml
level=DEBUG msg="config value" key=debug value=true source=flag
level=DEBUG msg="config value" key=hubble-addr value="" source=default
level=DEBUG msg="config value" key=hubble-namespace value=kube-system source=flag
level=DEBUG msg="config value" key=kubeconfig value=/home/me/.kube/homelab source="config file"
```

</div>
</div>

Each line also starts with a `time=` stamp, left out here. Without a file the first line is `msg="config file: none"`.

## Errors

A bad file fails the command before it touches the cluster, the same way an unknown flag does. Nothing in the file is silently ignored. Every message names the file.

| Problem | Message | Fix |
|---|---|---|
| Unknown key, e.g. a typo | `config file /home/me/.config/guardbee/config.toml: unknown key "hubble-namspace"` | Correct the spelling; see [Keys](#keys) |
| A `[ui]` key at the top level | `... unknown key "addr" (it belongs under [ui])` | Move it under `[ui]` |
| A top-level key under `[ui]` | `... unknown key "ui.debug" (it is a top-level key, not under [ui])` | Move it above the first `[ui]` line |
| A table other than `[ui]` | `... unknown table [flows]` | Remove it; per-run flags stay on the command line |
| Wrong type | `... key "debug" must be true or false` or `... key "kubeconfig" must be a string` | Write `true`/`false` unquoted, strings in quotes |
| Invalid TOML | `config file /home/me/.config/guardbee/config.toml:1:34: toml: basic strings cannot have new lines` | Fix the syntax at that line:column |
| Unreadable file | `reading config file /home/me/.config/guardbee/config.toml: read ...: is a directory` (or `permission denied`) | Make it a readable file, or remove it |
| `--config` file missing | `reading config file /home/me/.config/guardbee/homelab.toml: open ...: no such file or directory` | Check the path; only the default file may be missing |
| `enable-probes` in the file | `... key "ui.enable-probes" is not allowed: --enable-probes appends ephemeral containers to running Pods, so it stays a per-run opt-in on the command line, never a persistent default` | Remove it; pass `--enable-probes` when you want tests |

A value of the right type that the flag itself refuses gets the flag's own message: `hubble-addr = "relay"` fails with `--hubble-addr must be host:port, got "relay"`. Use `--debug` to see that it came from the file.

### `enable-probes` is not allowed

[Connectivity tests](tcp-probes.html) append ephemeral containers to running Pods. That is the one thing GuardBee can change in a cluster, so it stays an explicit choice for each `ui` run. A file turning it on would make every later run change Pods without anyone asking that time.
