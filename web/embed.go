// Package web embeds the static Fencepost console assets so the console server
// can ship as a single self-contained binary.
package web

import "embed"

// Files contains the static console SPA and the shared Strata design system.
//
//go:embed index.html app.js styles.css tokens.css ui.css fencepost.png fonts/*.woff2
var Files embed.FS
