package main

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

// TestMain points $XDG_CONFIG_HOME at an empty directory so no test, and
// no child process a test re-executes (hubbleaddr_cmd_test.go), reads the
// developer's own ~/.config/guardbee/config.toml.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "guardbee-test-xdg-")
	if err != nil {
		panic(err)
	}
	os.Setenv("XDG_CONFIG_HOME", dir)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// configTestFlags builds a FlagSet the way the subcommands do (named after
// the subcommand, flags bound to the same package globals) and restores
// every global applyConfig can touch when the test ends.
func configTestFlags(t *testing.T, name string) (*pflag.FlagSet, *string, *string) {
	t.Helper()
	oldNS, oldAddr, oldCfg := hubbleNamespace, hubbleAddr, configPathFlag
	oldDebug, oldGiven, oldLogger := debugLogging, debugFlagGiven, slog.Default()
	t.Cleanup(func() {
		hubbleNamespace, hubbleAddr, configPathFlag = oldNS, oldAddr, oldCfg
		debugLogging, debugFlagGiven = oldDebug, oldGiven
		slog.SetDefault(oldLogger)
	})
	hubbleNamespace, hubbleAddr, configPathFlag = defaultHubbleNamespace, "", ""
	debugLogging, debugFlagGiven = false, false

	fs := pflag.NewFlagSet(name, pflag.ContinueOnError)
	var kubeconfig, addr string
	registerDebugFlag(fs)
	registerConfigFlag(fs)
	registerHubbleNamespaceFlag(fs)
	registerHubbleAddrFlag(fs)
	fs.StringVar(&kubeconfig, "kubeconfig", "", "")
	if name == "ui" {
		fs.StringVar(&addr, "addr", "127.0.0.1:4747", "")
		fs.Bool("enable-probes", false, "")
	}
	return fs, &kubeconfig, &addr
}

// writeConfig writes body as the default config file under the test's own
// $XDG_CONFIG_HOME and returns its path.
func writeConfig(t *testing.T, body string) string {
	t.Helper()
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	path := filepath.Join(xdg, binName, "config.toml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfigPrecedenceFlagOverFileOverDefault(t *testing.T) {
	writeConfig(t, `
kubeconfig = "/from/file/kubeconfig"
hubble-namespace = "cilium-system"
`)
	fs, kubeconfig, _ := configTestFlags(t, "policies")
	if err := fs.Parse([]string{"--hubble-namespace", "from-flag"}); err != nil {
		t.Fatal(err)
	}
	fromFile, err := applyConfig(fs)
	if err != nil {
		t.Fatal(err)
	}
	if hubbleNamespace != "from-flag" {
		t.Errorf("hubble-namespace = %q, want the flag's from-flag (flag > file)", hubbleNamespace)
	}
	if *kubeconfig != "/from/file/kubeconfig" {
		t.Errorf("kubeconfig = %q, want the file's value (file > default)", *kubeconfig)
	}
	if hubbleAddr != "" {
		t.Errorf("hubble-addr = %q, want the built-in default", hubbleAddr)
	}
	if fromFile["hubble-namespace"] || !fromFile["kubeconfig"] {
		t.Errorf("fromFile = %v, want only kubeconfig", fromFile)
	}
}

func TestConfigUITableAppliesOnlyToUI(t *testing.T) {
	writeConfig(t, `
hubble-addr = "relay:80"

[ui]
addr = "127.0.0.1:9000"
`)
	fs, _, addr := configTestFlags(t, "ui")
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := applyConfig(fs); err != nil {
		t.Fatal(err)
	}
	if *addr != "127.0.0.1:9000" || hubbleAddr != "relay:80" {
		t.Errorf("ui: addr=%q hubble-addr=%q, want both from the file", *addr, hubbleAddr)
	}

	// A subcommand without --addr loads the same file without complaint:
	// [ui] keys are known keys, just not this subcommand's flags.
	fs, _, _ = configTestFlags(t, "flows")
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := applyConfig(fs); err != nil {
		t.Fatalf("flows with a [ui] table: %v", err)
	}
}

func TestConfigRejectsBadKeys(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       []string
	}{
		{"misspelled", `hubble-namspace = "x"`, []string{`unknown key "hubble-namspace"`}},
		{"misspelled in table", "[ui]\nadress = \"x\"", []string{`unknown key "ui.adress"`}},
		{"ui key at top level", `addr = "127.0.0.1:9000"`, []string{`unknown key "addr"`, "belongs under [ui]"}},
		{"shared key under ui", "[ui]\ndebug = true", []string{`unknown key "ui.debug"`, "top-level key"}},
		{"unknown table", "[flows]\nlast = 5", []string{"unknown table [flows]"}},
		{"enable-probes", "[ui]\nenable-probes = true", []string{`"ui.enable-probes" is not allowed`, "per-run opt-in"}},
		{"enable-probes top level", `enable-probes = true`, []string{`"enable-probes" is not allowed`, "per-run opt-in"}},
		{"wrong type bool", `debug = "yes"`, []string{`key "debug" must be true or false`}},
		{"wrong type string", `kubeconfig = 1`, []string{`key "kubeconfig" must be a string`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, tc.body)
			fs, _, _ := configTestFlags(t, "ui")
			if err := fs.Parse(nil); err != nil {
				t.Fatal(err)
			}
			_, err := applyConfig(fs)
			if err == nil {
				t.Fatal("want an error, got none")
			}
			for _, w := range append(tc.want, path) {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
		})
	}
}

func TestConfigInvalidFile(t *testing.T) {
	path := writeConfig(t, "kubeconfig = \"unterminated\n")
	fs, _, _ := configTestFlags(t, "policies")
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	_, err := applyConfig(fs)
	if err == nil || !strings.Contains(err.Error(), path+":1:") {
		t.Fatalf("want an error naming %s and the line, got %v", path, err)
	}
}

func TestConfigUnreadableFile(t *testing.T) {
	// A directory where the file should be: os.ReadFile fails without the
	// error being "not exist", and that must not pass as "no config".
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	path := filepath.Join(xdg, binName, "config.toml")
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	fs, _, _ := configTestFlags(t, "policies")
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := applyConfig(fs); err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("want an error naming %s, got %v", path, err)
	}
}

func TestConfigMissingFile(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	fs, kubeconfig, _ := configTestFlags(t, "policies")
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	fromFile, err := applyConfig(fs)
	if err != nil {
		t.Fatalf("missing default file must not be an error: %v", err)
	}
	if len(fromFile) != 0 || *kubeconfig != "" || hubbleNamespace != defaultHubbleNamespace {
		t.Errorf("missing file changed values: fromFile=%v kubeconfig=%q hubble-namespace=%q", fromFile, *kubeconfig, hubbleNamespace)
	}

	// Named with --config, a missing file is a typo, not "no config".
	fs, _, _ = configTestFlags(t, "policies")
	missing := filepath.Join(t.TempDir(), "nope.toml")
	if err := fs.Parse([]string{"--config", missing}); err != nil {
		t.Fatal(err)
	}
	if _, err := applyConfig(fs); err == nil || !strings.Contains(err.Error(), missing) {
		t.Fatalf("--config with a missing file: want an error naming it, got %v", err)
	}
}

func TestConfigFlagPointsAtAnotherFile(t *testing.T) {
	writeConfig(t, `hubble-namespace = "from-default-file"`)
	other := filepath.Join(t.TempDir(), "other.toml")
	if err := os.WriteFile(other, []byte(`hubble-namespace = "from-other-file"`), 0o644); err != nil {
		t.Fatal(err)
	}
	fs, _, _ := configTestFlags(t, "flows")
	if err := fs.Parse([]string{"--config=" + other}); err != nil {
		t.Fatal(err)
	}
	if _, err := applyConfig(fs); err != nil {
		t.Fatal(err)
	}
	if hubbleNamespace != "from-other-file" {
		t.Errorf("hubble-namespace = %q, want --config's file to replace the default one", hubbleNamespace)
	}
}

func TestConfigDebug(t *testing.T) {
	writeConfig(t, `debug = true`)
	fs, _, _ := configTestFlags(t, "policies")
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := applyConfig(fs); err != nil {
		t.Fatal(err)
	}
	if !debugLogging {
		t.Error("debug = true in the file did not enable debug logging")
	}

	// --debug=false on the command line (stripped before dispatch, so the
	// FlagSet never sees it) must still beat the file.
	fs, _, _ = configTestFlags(t, "policies")
	stripDebugFlag([]string{"policies", "--debug=false"})
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := applyConfig(fs); err != nil {
		t.Fatal(err)
	}
	if debugLogging {
		t.Error("--debug=false lost to the file's debug = true")
	}
}

func TestDefaultConfigPath(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/xdg")
	if got, want := defaultConfigPath(), filepath.Join("/xdg", binName, "config.toml"); got != want {
		t.Errorf("with XDG_CONFIG_HOME: %q, want %q", got, want)
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "/home/someone")
	if got, want := defaultConfigPath(), filepath.Join("/home/someone", ".config", binName, "config.toml"); got != want {
		t.Errorf("without XDG_CONFIG_HOME: %q, want %q", got, want)
	}
}

func TestConfigProbeImagesFile(t *testing.T) {
	file := map[string]bool{"probe-images-file": true}
	for _, tc := range []struct {
		name         string
		fromFile     map[string]bool
		enableProbes bool
		probeImage   string
		want         string
	}{
		{"file value, probes on", file, true, "", "catalog.yaml"},
		{"file value, probes off: unused, not an error", file, false, "", ""},
		{"file value, --probe-image wins", file, true, "img:1", ""},
		{"flag value is never dropped", map[string]bool{}, false, "", "catalog.yaml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := configProbeImagesFile(tc.fromFile, tc.enableProbes, tc.probeImage, "catalog.yaml"); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// examples/config.toml is what the guide tells people to copy, so it must
// load with the real loader and set every value it shows; a key renamed or
// dropped from configKeys fails here instead of in a user's first run.
func TestExampleConfigLoads(t *testing.T) {
	values, err := loadConfig("examples/config.toml", true)
	if err != nil {
		t.Fatalf("examples/config.toml: %v", err)
	}
	if values[""]["hubble-namespace"] != "cilium-system" || values["ui"]["addr"] != "127.0.0.1:9000" {
		t.Errorf("examples/config.toml loaded as %v, want its hubble-namespace and [ui] addr", values)
	}
}
