package main

// The Inter font files (SIL Open Font License). Windows loads them for GDI
// (fonts_windows.go); the overview page also measures its text with them in pure Go
// (dashlayout.go), so the layout is the same on screen and in the previews.

import _ "embed"

//go:embed fonts/Inter-Regular.ttf
var interRegular []byte

//go:embed fonts/Inter-SemiBold.ttf
var interSemiBold []byte
