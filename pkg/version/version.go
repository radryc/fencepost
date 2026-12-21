// Package version exposes build metadata for all Fencepost binaries.
package version

import (
	"fmt"
	"runtime"
)

// These values are overridden at build time via -ldflags.
var (
	Version = "0.1.0-dev"
	Commit  = "unknown"
	Date    = "unknown"
)

// Info is a machine-readable description of the running binary.
type Info struct {
	Version  string `json:"version"`
	Commit   string `json:"commit"`
	Date     string `json:"date"`
	Go       string `json:"go"`
	Platform string `json:"platform"`
}

// Get returns the build metadata for the current binary.
func Get() Info {
	return Info{
		Version:  Version,
		Commit:   Commit,
		Date:     Date,
		Go:       runtime.Version(),
		Platform: runtime.GOOS + "/" + runtime.GOARCH,
	}
}

// String renders a single human-readable version line.
func String() string {
	return fmt.Sprintf("fencepost %s (commit %s, built %s, %s, %s)",
		Version, Commit, Date, runtime.Version(), runtime.GOOS+"/"+runtime.GOARCH)
}
