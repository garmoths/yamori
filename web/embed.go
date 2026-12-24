// Package web embeds the browser interface.
package web

import "embed"

//go:embed static
var Files embed.FS
