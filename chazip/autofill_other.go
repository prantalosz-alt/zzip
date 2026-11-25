//go:build !windows

package main

// Browser autofill exists only on Windows; these keep other builds compiling.

const extensionID = "heeohnemmnpemfpkhfnielnppiimhmgd"

var allowedExtensionIDs = []string{extensionID}

func autofillEnabled() bool { return false }

func isNativeHostCall() bool { return false }

func runNativeHost() {}
