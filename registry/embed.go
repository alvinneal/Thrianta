// Package regdata embeds the agent registry data files (registry/*.yaml).
// The files are data, not code: edit them to add or correct agent locations.
package regdata

import "embed"

//go:embed *.yaml
var FS embed.FS
