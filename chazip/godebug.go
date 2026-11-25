// Modern TLS and certificate settings for the update check (also the default for
// go 1.27; kept explicit so they stay on).
//
//go:debug tls3des=0
//go:debug tlsmlkem=1
//go:debug x509usepolicies=1
//go:debug x509negativeserial=0
//go:debug rsa1024min=1
package main
