// Package buildinfo exposes build metadata shared by the service binaries.
package buildinfo

// Values are overridden by linker flags in release builds.
var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

// Info is the immutable snapshot of the current binary's build metadata.
type Info struct {
	Version   string
	Commit    string
	BuildDate string
}

// Current returns the metadata embedded in this binary.
func Current() Info {
	return Info{Version: Version, Commit: Commit, BuildDate: BuildDate}
}
