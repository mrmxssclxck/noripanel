package cores

import (
	"fmt"
	"strings"
)

// Spec describes how to fetch and unpack a core binary from GitHub Releases.
type Spec struct {
	Name        string
	Repo        string
	Binary      string // executable name inside the archive
	Archive     string // "zip" or "tar.gz"
	VersionArgs []string
	// PreferPrerelease picks the newest GitHub release including prereleases (e.g. sing-box 1.15 beta with MASQUE).
	PreferPrerelease bool
	assetName        func(version, goos, goarch string) (string, error)
}

func (s Spec) AssetName(version, goos, goarch string) (string, error) {
	return s.assetName(version, goos, goarch)
}

func normalizeVersion(tag string) string {
	return strings.TrimPrefix(strings.TrimSpace(tag), "v")
}

func linuxOnly(core, goos string) error {
	if goos != "linux" {
		return fmt.Errorf("%s: releases are installed for linux only (host %s)", core, goos)
	}
	return nil
}

func xrayAsset(version, goos, goarch string) (string, error) {
	if err := linuxOnly("xray", goos); err != nil {
		return "", err
	}
	switch goarch {
	case "amd64":
		return "Xray-linux-64.zip", nil
	case "arm64":
		return "Xray-linux-arm64-v8a.zip", nil
	}
	return "", fmt.Errorf("xray: unsupported arch %q", goarch)
}

func singBoxAsset(version, goos, goarch string) (string, error) {
	if err := linuxOnly("sing-box", goos); err != nil {
		return "", err
	}
	switch goarch {
	case "amd64", "arm64":
		return fmt.Sprintf("sing-box-%s-linux-%s.tar.gz", normalizeVersion(version), goarch), nil
	}
	return "", fmt.Errorf("sing-box: unsupported arch %q", goarch)
}

func mitaAsset(version, goos, goarch string) (string, error) {
	if err := linuxOnly("mita", goos); err != nil {
		return "", err
	}
	switch goarch {
	case "amd64", "arm64":
		return fmt.Sprintf("mita_%s_linux_%s.tar.gz", normalizeVersion(version), goarch), nil
	}
	return "", fmt.Errorf("mita: unsupported arch %q", goarch)
}

func mtgAsset(version, goos, goarch string) (string, error) {
	if err := linuxOnly("mtg", goos); err != nil {
		return "", err
	}
	switch goarch {
	case "amd64", "arm64":
		return fmt.Sprintf("mtg-%s-linux-%s.tar.gz", normalizeVersion(version), goarch), nil
	}
	return "", fmt.Errorf("mtg: unsupported arch %q", goarch)
}

var specOrder = []string{"xray", "sing-box", "mita", "mtg"}

var specs = map[string]Spec{
	"xray": {
		Name: "xray", Repo: "XTLS/Xray-core", Binary: "xray", Archive: "zip",
		VersionArgs: []string{"version"}, assetName: xrayAsset,
	},
	"sing-box": {
		Name: "sing-box", Repo: "SagerNet/sing-box", Binary: "sing-box", Archive: "tar.gz",
		VersionArgs: []string{"version"}, PreferPrerelease: true, assetName: singBoxAsset,
	},
	"mita": {
		Name: "mita", Repo: "enfein/mieru", Binary: "mita", Archive: "tar.gz",
		VersionArgs: []string{"version"}, assetName: mitaAsset,
	},
	"mtg": {
		Name: "mtg", Repo: "9seconds/mtg", Binary: "mtg", Archive: "tar.gz",
		VersionArgs: []string{"--version"}, assetName: mtgAsset,
	},
}

func ListSpecs() []string {
	return append([]string(nil), specOrder...)
}

func GetSpec(name string) (Spec, bool) {
	s, ok := specs[name]
	return s, ok
}
