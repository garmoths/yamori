// Package rules embeds the default detection content.
package rules

import "embed"

//go:embed linux nazar web windows
var Files embed.FS
