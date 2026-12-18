package panel

import "embed"

//go:embed web/index.html web/app.js
var WebAssets embed.FS
