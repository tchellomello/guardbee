package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"

	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/pflag"
)

// The config file holds defaults for flags people otherwise repeat on every
// run (--kubeconfig, --hubble-namespace on clusters that install Cilium
// outside kube-system, ui's --addr, ...). Precedence is flag > file >
// built-in default: the file only replaces a flag's default, so a flag
// given on the command line always wins. That is decided per flag with
// pflag's Changed, which is true only for flags the command line set: the
// file is applied after fs.Parse and skips those.
//
// Keys are flag names, 1:1, so the file reads like the flags it replaces.
// Top-level keys are the flags most subcommands share; a [ui] table holds
// the ui subcommand's own. A table is named after the subcommand (the
// FlagSet's name) whose flags it holds, so adding one later keeps the
// mapping just as direct. A top-level key applies to every subcommand that
// has that flag and is simply not used by one that doesn't (compat takes
// none of them and doesn't read the file).
//
// Unknown keys are errors, never ignored: a misspelled key that silently
// did nothing would leave a run pointed at the wrong namespace or cluster
// with nothing to say so, exactly what an unknown flag is refused for.

// configKeys lists every key the file accepts, by table ("" = top level).
// boolean says the key takes true/false; every other key takes a string.
var configKeys = map[string]map[string]bool{
	"": {
		"kubeconfig":       false,
		"hubble-namespace": false,
		"hubble-addr":      false,
		"debug":            true,
	},
	"ui": {
		"addr":              false,
		"templates-dir":     false,
		"probe-images-file": false,
	},
}

// flagOnlyKeys are flags deliberately kept out of the file, with the reason
// the error gives. --enable-probes appends ephemeral containers to running
// Pods: it is a per-run, explicit opt-in, and a file turning it on would
// make every "ui" run mutate Pods without anyone asking that time.
var flagOnlyKeys = map[string]string{
	"enable-probes": "--enable-probes appends ephemeral containers to running Pods, so it stays a per-run opt-in on the command line, never a persistent default",
}

// configPathFlag is --config. Registered on every subcommand's FlagSet
// (registerConfigFlag), read by applyConfig after fs.Parse.
var configPathFlag string

// registerConfigFlag adds --config to a FlagSet. Every subcommand that
// reads the file registers it, so it is accepted in the same place as the
// flags the file replaces.
func registerConfigFlag(fs *pflag.FlagSet) {
	fs.StringVar(&configPathFlag, "config", "", "config file holding flag defaults (default: $XDG_CONFIG_HOME/"+binName+"/config.toml, or ~/.config/"+binName+"/config.toml)")
}

// defaultConfigPath is ~/.config/guardbee/config.toml, or under
// $XDG_CONFIG_HOME when set. Deliberately not os.UserConfigDir: on macOS
// that is ~/Library/Application Support, and the documented location is
// ~/.config on every OS. "" when there is no home directory to look in.
func defaultConfigPath() string {
	if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" {
		return filepath.Join(dir, binName, "config.toml")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", binName, "config.toml")
}

// configValues is a loaded file: table -> key -> value, every value already
// checked against configKeys (a string, or a bool for boolean keys).
type configValues map[string]map[string]any

// loadConfig reads and validates the file at path. A missing file is not
// an error unless it was named explicitly with --config (then a typo in
// the path would silently mean "no config"); it returns nil values.
// Unreadable or invalid files are errors naming the path.
func loadConfig(path string, explicit bool) (configValues, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && !explicit {
			return nil, nil
		}
		return nil, fmt.Errorf("reading config file %s: %w", path, err)
	}
	var raw map[string]any
	if err := toml.Unmarshal(data, &raw); err != nil {
		var de *toml.DecodeError
		if errors.As(err, &de) {
			row, col := de.Position()
			return nil, fmt.Errorf("config file %s:%d:%d: %v", path, row, col, err)
		}
		return nil, fmt.Errorf("config file %s: %w", path, err)
	}
	return validateConfig(path, raw)
}

// validateConfig checks every key against configKeys, in sorted order so
// the error for a file with several bad keys is the same on every run.
func validateConfig(path string, raw map[string]any) (configValues, error) {
	out := configValues{}
	if err := validateConfigTable(path, "", raw, out); err != nil {
		return nil, err
	}
	return out, nil
}

func validateConfigTable(path, table string, raw map[string]any, out configValues) error {
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out[table] = map[string]any{}
	for _, k := range keys {
		v := raw[k]
		name := k
		if table != "" {
			name = table + "." + k
		}
		if why, ok := flagOnlyKeys[k]; ok {
			return fmt.Errorf("config file %s: key %q is not allowed: %s", path, name, why)
		}
		if sub, isTable := v.(map[string]any); isTable && table == "" {
			if _, known := configKeys[k]; !known {
				return fmt.Errorf("config file %s: unknown table [%s]", path, k)
			}
			if err := validateConfigTable(path, k, sub, out); err != nil {
				return err
			}
			continue
		}
		boolean, known := configKeys[table][k]
		if !known {
			return fmt.Errorf("config file %s: unknown key %q%s", path, name, configKeyHint(table, k))
		}
		if _, isBool := v.(bool); boolean && !isBool {
			return fmt.Errorf("config file %s: key %q must be true or false", path, name)
		}
		if _, isString := v.(string); !boolean && !isString {
			return fmt.Errorf("config file %s: key %q must be a string", path, name)
		}
		out[table][k] = v
	}
	return nil
}

// configKeyHint points at the right table when a known key is in the wrong
// one, e.g. a top-level addr that belongs under [ui].
func configKeyHint(table, key string) string {
	for t, keys := range configKeys {
		if _, ok := keys[key]; ok && t != table {
			if t == "" {
				return " (it is a top-level key, not under [" + table + "])"
			}
			return " (it belongs under [" + t + "])"
		}
	}
	return ""
}

// applyConfig loads the config file and sets every flag of fs the command
// line didn't, from the top-level keys and the table named fs.Name().
// Call it right after fs.Parse. It returns the flags it set from the file,
// for the few callers whose flags interact (runUI). With --debug, it logs
// where each value that the file could have set came from.
//
// --debug is the one flag fs never sees as Changed: stripDebugFlag removes
// it before dispatch so it works on either side of the subcommand, and
// records debugFlagGiven instead.
func applyConfig(fs *pflag.FlagSet) (map[string]bool, error) {
	path, explicit := configPathFlag, configPathFlag != ""
	if !explicit {
		path = defaultConfigPath()
	}
	var values configValues
	if path != "" {
		var err error
		if values, err = loadConfig(path, explicit); err != nil {
			return nil, err
		}
	}

	fromFile := map[string]bool{}
	sources := map[string]string{}
	for _, table := range []string{"", fs.Name()} {
		for key := range configKeys[table] {
			if key == "debug" {
				continue
			}
			f := fs.Lookup(key)
			if f == nil {
				continue
			}
			v, inFile := values[table][key]
			switch {
			case f.Changed:
				sources[key] = "flag"
			case inFile:
				s, _ := v.(string)
				if err := fs.Set(key, s); err != nil {
					return nil, fmt.Errorf("config file %s: key %q: %w", path, key, err)
				}
				fromFile[key] = true
				sources[key] = "config file"
			default:
				sources[key] = "default"
			}
		}
	}

	debugSource := "default"
	switch {
	case debugFlagGiven || fs.Changed("debug"):
		debugSource = "flag"
	case values[""]["debug"] != nil:
		debugSource = "config file"
		if on, _ := values[""]["debug"].(bool); on {
			initDebugLogging(true)
		}
		fromFile["debug"] = true
	}
	sources["debug"] = debugSource

	if debugLogging {
		switch {
		case path == "":
			slog.Default().Debug("config file: no home directory to look in")
		case values == nil:
			slog.Default().Debug("config file: none", "path", path)
		default:
			slog.Default().Debug("config file loaded", "path", path)
		}
		names := make([]string, 0, len(sources))
		for k := range sources {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			val := strconv.FormatBool(debugLogging)
			if f := fs.Lookup(k); f != nil && k != "debug" {
				val = f.Value.String()
			}
			slog.Default().Debug("config value", "key", k, "value", val, "source", sources[k])
		}
	}
	return fromFile, nil
}

// configProbeImagesFile drops a probe-images-file that came from the config
// file when it can't apply, instead of letting newProbeBackendFromFlags
// refuse the run: as a flag it needs --enable-probes and excludes
// --probe-image, but as a default it only means "which catalog, when probes
// are on". Without this, keeping it in the file would make every plain
// "ui" run fail, and an explicit --probe-image would lose to a default.
func configProbeImagesFile(fromFile map[string]bool, enableProbes bool, probeImage, probeImagesFile string) string {
	if !fromFile["probe-images-file"] || (enableProbes && probeImage == "") {
		return probeImagesFile
	}
	slog.Default().Debug("config file's probe-images-file not used", "enableProbes", enableProbes, "probeImage", probeImage)
	return ""
}

// mustApplyConfig is applyConfig for the subcommands: a bad config file
// fails the command before it does anything, like a bad flag does.
func mustApplyConfig(fs *pflag.FlagSet) map[string]bool {
	fromFile, err := applyConfig(fs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s %s: %v\n", binName, fs.Name(), err)
		os.Exit(1)
	}
	return fromFile
}
