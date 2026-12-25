package webassets

import "embed"

// Assets embeds the lightweight zero-build single-page Web UI.
//
//go:embed index.html style.css app.js
var Assets embed.FS
