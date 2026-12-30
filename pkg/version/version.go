package version

import kitbuildinfo "github.com/bonjoski/kit/buildinfo"

// Version is the single source of truth for the Soulcaster semantic version.
const Version = "v0.6.0"

// Build provenance metadata injected at release build time via -ldflags.
var (
	Commit = "none"
	Date   = "unknown"
)

// Resolve returns single-source build metadata via github.com/bonjoski/kit/buildinfo.
func Resolve() kitbuildinfo.Info {
	c := Commit
	if c == "unknown" || c == "none" {
		c = ""
	}
	d := Date
	if d == "unknown" {
		d = ""
	}
	return kitbuildinfo.Resolve("soulcaster", Version, c, d)
}
