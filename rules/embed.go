// Package rules embeds the default detection content.
package rules

import "embed"

//go:embed cloud linux yamori network web windows
var Files embed.FS
