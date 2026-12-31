package web

import "embed"

//go:embed all:dist
var Dist embed.FS

//go:embed stub/index.html
var Stub []byte

//go:embed public/webrtc-guard.js
var WebRTCGuard []byte
