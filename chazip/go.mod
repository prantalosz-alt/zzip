module chazip

go 1.27

require (
	github.com/jchv/go-webview2 v0.0.0
	github.com/jchv/go-winloader v0.0.0
	github.com/klauspost/compress v1.20.4
	github.com/lxn/walk v0.0.0
	github.com/lxn/win v0.0.0
	golang.org/x/crypto v0.59.0
	golang.org/x/image v0.48.0
	golang.org/x/net v0.62.0
	github.com/makiuchi-d/gozxing v0.1.1
	golang.org/x/xerrors v0.0.0
	golang.org/x/sys v0.50.0
	golang.org/x/text v0.44.0
	gopkg.in/Knetic/govaluate.v3 v3.0.0
)

replace (
	github.com/jchv/go-webview2 => ../deps/go-webview2
	github.com/jchv/go-winloader => ../deps/winloader
	github.com/klauspost/compress => ../deps/compress
	github.com/lxn/walk => ../deps/walk
	github.com/lxn/win => ../deps/win
	golang.org/x/crypto => ../deps/crypto
	golang.org/x/image => ../deps/image
	golang.org/x/net => ../deps/net
	github.com/makiuchi-d/gozxing => ../deps/gozxing
	golang.org/x/xerrors => ../deps/xerrors
	golang.org/x/sys => ../deps/sys
	golang.org/x/text => ../deps/text
	gopkg.in/Knetic/govaluate.v3 => ../deps/govaluate
)
