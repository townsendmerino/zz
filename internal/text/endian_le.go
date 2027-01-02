//go:build !tinygo && (386 || amd64 || arm64 || loong64 || ppc64le)

package text

import "unsafe"

func loadU16LE(base unsafe.Pointer, off uintptr) uint16 {
	return *(*uint16)(unsafe.Add(base, off))
}
