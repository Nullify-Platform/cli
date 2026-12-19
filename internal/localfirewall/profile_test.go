package localfirewall

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestProfilePaths(t *testing.T) {
	t.Setenv("ZDOTDIR", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	home := t.TempDir()
	t.Setenv("SHELL", "/bin/zsh")
	bash := ".bashrc"
	pwsh := ".config/powershell/Microsoft.PowerShell_profile.ps1"
	if runtime.GOOS == "darwin" {
		bash = ".bash_profile"
	}
	if runtime.GOOS == "windows" {
		pwsh = "Documents/PowerShell/Microsoft.PowerShell_profile.ps1"
	}
	for shell, want := range map[string]string{"": ".zshrc", "auto": ".zshrc", "bash": bash, "zsh": ".zshrc", "sh": ".profile", "fish": ".config/fish/config.fish", "pwsh": pwsh, "pwsh.exe": pwsh} {
		got, err := Profile(home, shell)
		if err != nil || got != filepath.Join(home, want) {
			t.Errorf("Profile(%q): %q, %v", shell, got, err)
		}
	}
	if _, err := Profile(home, "unknown"); err == nil {
		t.Error("accepted unknown shell")
	}
	if _, err := Profile("relative", "sh"); err == nil {
		t.Error("accepted relative home")
	}
	zshProfiles, err := Profiles(home, "zsh")
	if err != nil || len(zshProfiles) != 2 || zshProfiles[0] != filepath.Join(home, ".zshrc") || zshProfiles[1] != filepath.Join(home, ".zshenv") {
		t.Fatalf("Profiles(zsh) = %v, %v", zshProfiles, err)
	}
	if cmd, err := Activation(filepath.Join(home, ".zshenv"), filepath.Join(home, "bin")); err != nil || !strings.Contains(cmd, "export PATH=") {
		t.Fatalf("Activation(.zshenv) = %q, %v", cmd, err)
	}
	if runtime.GOOS == "darwin" {
		for _, name := range []string{".profile", ".bash_login", ".bash_profile"} {
			writeTestProfile(t, filepath.Join(home, name), "")
			if got, err := Profile(home, "bash"); err != nil || got != filepath.Join(home, name) {
				t.Fatalf("did not use existing %s: %s, %v", name, got, err)
			}
		}
	}
}

func writeTestProfile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o640); err != nil {
		t.Fatal(err)
	}
}

func readTestProfile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestProfileExactRoundTrip(t *testing.T) {
	t.Setenv("ZDOTDIR", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	for _, shell := range []string{"bash", "sh", "zsh", "fish", "pwsh"} {
		t.Run(shell, func(t *testing.T) {
			for _, original := range []string{"", "# existing", "# existing\n\n", "\ufeff# existing\r\n# UTF-8 🐟\r\n"} {
				home := t.TempDir()
				bin := filepath.Join(home, "user's $tools", "bin")
				path, err := Profile(home, shell)
				if err != nil {
					t.Fatal(err)
				}
				writeTestProfile(t, path, original)
				before, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := SetProfile(path, bin, true); err != nil {
					t.Fatal(err)
				}
				active, err := ProfileActive(path, bin)
				if err != nil || !active {
					t.Fatalf("inactive profile: %v", err)
				}
				command, err := Activation(path, bin)
				if err != nil {
					t.Fatal(err)
				}
				enabled := readTestProfile(t, path)
				if !strings.HasPrefix(enabled, original) || strings.Count(enabled, command) != 1 {
					t.Fatalf("bad profile %q", enabled)
				}
				if strings.Contains(original, "\r\n") && strings.Contains(strings.ReplaceAll(enabled, "\r\n", ""), "\n") {
					t.Fatal("changed CRLF")
				}

				if err := SetProfile(path, bin, true); err != nil {
					t.Fatal(err)
				}
				if again := readTestProfile(t, path); again != enabled {
					t.Fatal("enable wrote a second block")
				}
				for range 2 {
					if err := SetProfile(path, bin, false); err != nil {
						t.Fatal(err)
					}
				}
				if got := readTestProfile(t, path); got != original {
					t.Fatalf("got %q, want %q", got, original)
				}
				active, err = ProfileActive(path, bin)
				if err != nil || active {
					t.Fatalf("profile remained active: %v", err)
				}
				after, err := os.Stat(path)
				if err != nil || after.Mode() != before.Mode() {
					t.Fatalf("permissions changed: %v", err)
				}
			}
		})
	}
}

func TestProfileCreatesOnlyWhenEnabling(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".config", "fish", "config.fish")
	bin := filepath.Join(home, "bin")
	if err := SetProfile(path, bin, false); err != nil {
		t.Fatal(err)
	}
	if active, err := ProfileActive(path, bin); active || err != nil {
		t.Fatalf("missing profile: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created config directory during read or removal")
	}
	if err := SetProfile(path, bin, true); err != nil {
		t.Fatal(err)
	}
	if err := SetProfile(path, bin, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected original missing profile, got %v", err)
	}
}

func TestProfileKeepsUnrelatedEdits(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".zshrc")
	bin := filepath.Join(home, "bin")
	for _, source := range []string{"# before", "# before\n"} {
		writeTestProfile(t, path, source)
		if err := SetProfile(path, bin, true); err != nil {
			t.Fatal(err)
		}
		writeTestProfile(t, path, readTestProfile(t, path)+"# after\n")
		if err := SetProfile(path, bin, false); err != nil {
			t.Fatal(err)
		}
		if got := readTestProfile(t, path); got != "# before\n# after\n" {
			t.Fatalf("changed unrelated edits: %q", got)
		}
	}
}

func TestProfileRejectsTampering(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".profile")
	bin := filepath.Join(home, "bin")
	if err := SetProfile(path, bin, true); err != nil {
		t.Fatal(err)
	}
	entry := readTestProfile(t, path)
	for _, contents := range []string{
		strings.ReplaceAll(entry, profileBegin, ""),
		strings.ReplaceAll(entry, profileEnd, ""),
		strings.ReplaceAll(entry, "export PATH", "other"),
		strings.ReplaceAll(entry, "/bin", "/other"),
		entry + entry,
		"binary\x00data",
		"\xff\xfe",
	} {
		if contents == entry {
			continue
		}
		writeTestProfile(t, path, contents)
		if active, err := ProfileActive(path, bin); err == nil || active {
			t.Fatal("accepted a corrupt block")
		}
		for _, enable := range []bool{true, false} {
			if err := SetProfile(path, bin, enable); err == nil {
				t.Fatal("rewrote tampered profile")
			}
		}
		if readTestProfile(t, path) != contents {
			t.Fatal("mutated tampered profile")
		}
	}
}

func TestActivationQuotesPaths(t *testing.T) {
	home := t.TempDir()
	bin := filepath.Join(home, "o'brien $var $(example)")
	for file, part := range map[string]string{".bashrc": `o'\''brien $var $(example)`, "config.fish": `o\'brien $var $(example)`, "profile.ps1": `o''brien $var $(example)`} {
		path := filepath.Join(home, file)
		cmd, err := Activation(path, bin)
		if err != nil || !strings.Contains(cmd, part) {
			t.Fatalf("%s: %q %v", file, cmd, err)
		}
		for _, bad := range []string{"relative", bin + "\nnext", bin + string(os.PathListSeparator) + "extra"} {
			if _, err := Activation(path, bad); err == nil {
				t.Errorf("accepted unsafe bin %q", bad)
			}
		}
	}
	if _, err := Activation(filepath.Join(home, "profile.ps1"), bin+"\u2019"); err == nil {
		t.Error("accepted a smart quote in PowerShell")
	}
	if _, err := Activation(filepath.Join(home, ".other"), bin); err == nil {
		t.Error("accepted an unrelated file")
	}
}

func TestProfileRefusesUnsafeFiles(t *testing.T) {
	for _, kind := range []string{"symlink", "parent symlink", "hard link", "directory", "writable by others"} {
		t.Run(kind, func(t *testing.T) {
			home := t.TempDir()
			target := filepath.Join(home, "target")
			const content = "existing"
			writeTestProfile(t, target, content)
			bin := filepath.Join(home, "bin")
			path := filepath.Join(home, ".bashrc")
			switch kind {
			case "symlink":
				if err := os.Symlink(target, path); err != nil {
					t.Skip(err)
				}
			case "parent symlink":
				if err := os.Symlink(home, filepath.Join(home, ".config")); err != nil {
					t.Skip(err)
				}
				path = filepath.Join(home, ".config", "fish", "config.fish")
			case "hard link":
				if err := os.Link(target, path); err != nil {
					t.Skip(err)
				}
			case "directory":
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			case "writable by others":
				if runtime.GOOS == "windows" {
					t.Skip("Unix permission bits")
				}
				writeTestProfile(t, path, content)
				if err := os.Chmod(path, 0o666); err != nil {
					t.Fatal(err)
				}
			}
			if active, err := ProfileActive(path, bin); active || err == nil {
				t.Fatalf("accepted unsafe profile: %v", err)
			}
			for _, enable := range []bool{true, false} {
				if err := SetProfile(path, bin, enable); err == nil {
					t.Fatal("accepted unsafe profile")
				}
			}
			if readTestProfile(t, target) != content {
				t.Fatal("modified unrelated target")
			}
			if kind == "symlink" {
				if dest, err := os.Readlink(path); err != nil || dest != target {
					t.Fatal("overwrote a symlink")
				}
			}
		})
	}
}

func TestProfileDetectsCompetingEdit(t *testing.T) {
	home := t.TempDir()
	const name = ".bashrc"
	path := filepath.Join(home, name)
	writeTestProfile(t, path, "initial")
	root, err := os.OpenRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	saved, err := readProfile(root, name)
	if err != nil {
		t.Fatal(err)
	}
	writeTestProfile(t, path, "later")
	if err := saved.replace(root, name, "stale"); err == nil {
		t.Fatal("accepted stale update")
	}
	if readTestProfile(t, path) != "later" {
		t.Fatal("lost a concurrent edit")
	}
	files, err := os.ReadDir(home)
	if err != nil || len(files) != 1 {
		t.Fatalf("temporary file cleanup: %v %v", files, err)
	}
}

func TestProfileShellOverrides(t *testing.T) {
	home := t.TempDir()
	zDir := filepath.Join(home, "dot files", "zsh")
	configDir := filepath.Join(home, "configuration")
	t.Setenv("ZDOTDIR", zDir)
	t.Setenv("XDG_CONFIG_HOME", configDir)
	tests := map[string]string{
		"zsh":  filepath.Join(zDir, ".zshrc"),
		"fish": filepath.Join(configDir, "fish", "config.fish"),
		"sh":   filepath.Join(home, ".profile"),
	}
	if runtime.GOOS != "windows" {
		tests["pwsh"] = filepath.Join(configDir, "powershell", "Microsoft.PowerShell_profile.ps1")
	}
	for shell, want := range tests {
		got, err := Profile(home, shell)
		if err != nil || got != want {
			t.Fatalf("%s profile = %q, %v, want %q", shell, got, err, want)
		}
	}
	t.Setenv("ZDOTDIR", "relative")
	if _, err := Profile(home, "zsh"); err == nil {
		t.Fatal("accepted a directory relative to the project")
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if _, err := Profile(home, "fish"); err == nil {
		t.Fatal("accepted an override outside the selected home")
	}
}
