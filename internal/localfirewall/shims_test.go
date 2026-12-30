package localfirewall

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func fakeTool(t *testing.T, dir, name string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, launcher(name))
	if err := os.WriteFile(path, []byte("test executable"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func shimPaths(t *testing.T) (string, string) {
	t.Helper()
	home := t.TempDir()
	bin := BinDir(home)
	if bin != filepath.Join(home, ".nullify", "firewall", "bin") {
		t.Fatalf("unexpected launcher directory %s", bin)
	}
	self := fakeTool(t, filepath.Join(home, "app"), "nullify")
	if runtime.GOOS == "windows" {
		if err := os.Symlink(self, filepath.Join(home, "probe.exe")); err != nil {
			t.Skipf("Windows symlinks unavailable: %v", err)
		}
	}
	return bin, self
}

func shimPath(t *testing.T, dirs ...string) string {
	t.Helper()
	value := strings.Join(dirs, string(os.PathListSeparator))
	t.Setenv("PATH", value)
	return value
}

func TestShimInstallAndDynamicNativeLookup(t *testing.T) {
	bin, self := shimPaths(t)
	shimPath(t, bin)
	for range 2 {
		if err := Install(bin, self, []string{"git", "npm", "pip3", "npm"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"git", "npm", "pip3"} {
		if !IsShim(bin, self, name) || !IsShim(bin, self, filepath.Join(bin, launcher(name))) {
			t.Errorf("%s not recognized", name)
		}
		if err := Check(bin, self, name); !errors.Is(err, exec.ErrNotFound) {
			t.Fatalf("expected absent native %s, got %v", name, err)
		}
	}

	first, second := t.TempDir(), t.TempDir()
	tool := fakeTool(t, first, "npm")
	link := filepath.Join(second, launcher("npm"))
	if err := os.Symlink(tool, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ dir, want string }{{first, tool}, {second, link}} {
		path := shimPath(t, bin, tc.dir)
		got, err := Native(bin, self, "npm")
		if err != nil || got != tc.want {
			t.Fatalf("native npm = %q, %v, want %q", got, err, tc.want)
		}
		if err := Check(bin, self, "npm"); err != nil {
			t.Fatal(err)
		}
		if os.Getenv("PATH") != path {
			t.Fatal("lookup modified PATH")
		}
	}
}

func TestShimDistinguishesManagedLinksAndSkipsSelf(t *testing.T) {
	bin, self := shimPaths(t)
	if err := Install(bin, self, []string{"git"}); err != nil {
		t.Fatal(err)
	}
	managed, other, native := t.TempDir(), t.TempDir(), t.TempDir()
	outside := filepath.Join(managed, launcher("git"))
	if err := os.Symlink(self, outside); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(self, filepath.Join(other, launcher("git"))); err != nil {
		t.Fatal(err)
	}
	actual := fakeTool(t, native, "git")
	shimPath(t, managed, bin, other, native)
	if IsShim(bin, self, "git") || IsShim(bin, self, outside) {
		t.Fatal("managed link was treated as a user launcher")
	}
	if !IsShim(bin, self, filepath.Join(bin, launcher("git"))) {
		t.Fatal("explicit local launcher ignored")
	}
	if err := Check(bin, self, "git"); err == nil || !strings.Contains(err.Error(), "shadows") {
		t.Fatalf("expected shadowing diagnostic, got %v", err)
	}
	if got, err := Native(bin, self, "git"); err != nil || got != actual {
		t.Fatalf("recursive lookup returned %q, %v", got, err)
	}
	shimPath(t, bin, managed, other)
	if _, err := Native(bin, self, "git"); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("expected only self links, got %v", err)
	}
}

func TestShimCollisionPreservesFilesAndOtherLinks(t *testing.T) {
	bin, self := shimPaths(t)
	conflict := fakeTool(t, bin, "npm")
	if err := Install(bin, self, []string{"git", "npm"}); err == nil {
		t.Fatal("accepted existing executable")
	}
	if _, err := os.Lstat(filepath.Join(bin, launcher("git"))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial installation: %v", err)
	}
	if err := Install(bin, self, []string{"git", "pip"}); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(bin, launcher("alias"))
	if err := os.Symlink(self, alias); err != nil {
		t.Fatal(err)
	}
	hardlink := filepath.Join(bin, launcher("pip"))
	if err := os.Remove(hardlink); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(self, hardlink); err != nil {
		t.Fatal(err)
	}
	if !IsShim(bin, self, hardlink) {
		t.Fatal("user hardlink not recognized")
	}
	for range 2 {
		if err := Remove(bin, self); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Lstat(filepath.Join(bin, launcher("git"))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owned launcher still present: %v", err)
	}
	for _, path := range []string{conflict, alias, hardlink} {
		if data, err := os.ReadFile(path); err != nil || string(data) != "test executable" {
			t.Errorf("unrelated path %q changed: %v", path, err)
		}
	}
}

func TestShimDiagnosticsAndBrokenLinks(t *testing.T) {
	bin, self := shimPaths(t)
	if err := Install(bin, self, []string{"npm"}); err != nil {
		t.Fatal(err)
	}
	shimPath(t, t.TempDir())
	if err := Check(bin, self, "npm"); err == nil || !strings.Contains(err.Error(), "PATH") {
		t.Fatalf("missing PATH diagnostic: %v", err)
	}
	if err := Check(bin, self, "pip"); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing launcher diagnostic: %v", err)
	}
	if err := os.Remove(self); err != nil {
		t.Fatal(err)
	}
	shimPath(t, bin)
	if err := Check(bin, self, "npm"); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Fatalf("broken launcher diagnostic: %v", err)
	}
	if err := Remove(bin, self); err != nil {
		t.Fatal(err)
	}
}

func TestShimRejectsUnsafePaths(t *testing.T) {
	bin, self := shimPaths(t)
	for _, name := range []string{"", "..", "../git", ".nullify-firewall", "other/git", "other\\npm", self} {
		if err := Install(bin, self, []string{name}); err == nil {
			t.Fatalf("installed invalid name %q", name)
		}
		if _, err := Native(bin, self, name); err == nil {
			t.Fatalf("resolved invalid name %q", name)
		}
	}
	if err := os.MkdirAll(filepath.Dir(bin), 0o700); err != nil {
		t.Fatal(err)
	}
	managed := t.TempDir()
	if err := os.Symlink(managed, bin); err != nil {
		t.Fatal(err)
	}
	if err := Install(bin, self, []string{"npm"}); err == nil {
		t.Fatal("followed directory link during install")
	}
	if err := Remove(bin, self); err == nil {
		t.Fatal("followed directory link during removal")
	}
	if contents, err := os.ReadDir(managed); err != nil || len(contents) != 0 {
		t.Fatalf("managed directory changed: %v %v", contents, err)
	}
}

func TestShimRejectsUnrelatedAndBrokenTargets(t *testing.T) {
	bin, self := shimPaths(t)
	if err := Install(bin, self, []string{"npm"}); err != nil {
		t.Fatal(err)
	}
	other := fakeTool(t, t.TempDir(), "nullify")
	if err := Remove(bin, other); err == nil {
		t.Fatal("removed links owned by a different CLI")
	}
	path := filepath.Join(bin, launcher("npm"))
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, path); err != nil {
		t.Fatal(err)
	}
	shimPath(t, bin)
	if err := Check(bin, self, "npm"); err == nil {
		t.Fatal("accepted unrelated launcher")
	}
	if err := os.Remove(other); err != nil {
		t.Fatal(err)
	}
	if err := Install(bin, self, []string{"npm"}); err == nil {
		t.Fatal("overwrote broken symlink")
	}
	if err := Remove(bin, self); err != nil {
		t.Fatal(err)
	}
	if got, err := os.Readlink(path); err != nil || got != other {
		t.Fatalf("unrelated broken link changed: %q, %v", got, err)
	}
}

func TestShimRejectsWritableBin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions")
	}
	bin, self := shimPaths(t)
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bin, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := Install(bin, self, []string{"npm"}); err == nil {
		t.Fatal("installed into a world-writable directory")
	}
}

func TestNativeRejectsWindowsBatchLaunchers(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows executable resolution")
	}
	home := t.TempDir()
	bin := BinDir(home)
	self := fakeTool(t, filepath.Join(home, "app"), "nullify")
	scripts, native := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(scripts, "npm.cmd"), []byte("@echo wrong script"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATHEXT", ".EXE;.CMD;.BAT")
	wanted := fakeTool(t, native, "npm")
	shimPath(t, scripts, native)
	if path, err := Native(bin, self, "npm"); !errors.Is(err, exec.ErrNotFound) || path != "" {
		t.Fatalf("batch file should not be treated as a native executable or skipped for a lower-priority tool: %q, %v", path, err)
	}
	shimPath(t, native, scripts)
	if path, err := Native(bin, self, "npm"); err != nil || !strings.EqualFold(path, wanted) {
		t.Fatalf("expected native executable: %q, %v", path, err)
	}
}

func TestShimmedManagersIncludesBrew(t *testing.T) {
	managers := ShimmedManagers()
	foundBrew := false
	for _, m := range managers {
		if m == "brew" {
			foundBrew = true
			break
		}
	}
	if !foundBrew {
		t.Fatalf("expected brew in ShimmedManagers(), got %v", managers)
	}
	bin, self := shimPaths(t)
	native := t.TempDir()
	fakeTool(t, native, "brew")
	if err := Install(bin, self, []string{"brew"}); err != nil {
		t.Fatalf("install brew shim: %v", err)
	}
	shimPath(t, bin, native)
	if err := Check(bin, self, "brew"); err != nil {
		t.Fatalf("check brew shim: %v", err)
	}
}

func TestCheckNativeScriptInterpreter(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix script launchers")
	}
	bin, self := shimPaths(t)
	if err := Install(bin, self, []string{"pip"}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := shimPath(t, bin, dir)
	interpreter := filepath.Join(dir, "missing-python")
	native := fakeTool(t, dir, "pip")
	for _, tc := range []struct {
		header  string
		missing bool
	}{
		{"#!" + interpreter + "\n", true},
		{"#!  " + interpreter + " -s\n", true},
		{"#!/bin/sh\n", false},
		{"#!/usr/bin/env python3\n", false},
		{"#!relative\n", false},
		{"#!\n", false},
		{"binary", false},
	} {
		if err := os.WriteFile(native, []byte(tc.header), 0700); err != nil {
			t.Fatal(err)
		}
		err := Check(bin, self, "pip")
		if tc.missing {
			if err == nil || !strings.Contains(err.Error(), interpreter) || !strings.Contains(err.Error(), native) {
				t.Fatalf("expected interpreter diagnostic for %q, got %v", tc.header, err)
			}
		} else if err != nil {
			t.Fatalf("unexpected diagnostic for %q: %v", tc.header, err)
		}
		if got, err := Native(bin, self, "pip"); err != nil || got != native || os.Getenv("PATH") != path {
			t.Fatalf("native lookup changed: %q, %v", got, err)
		}
	}
}
