//go:build !tinygo && (386 || amd64 || arm64 || loong64 || ppc64le)

package cdf

import "unsafe"

func loadU16LE(base unsafe.Pointer, off uintptr) uint32 {
	return uint32(*(*uint16)(unsafe.Add(base, off)))
}

func loadU32LE(base unsafe.Pointer, off uintptr) uint32 {
	return *(*uint32)(unsafe.Add(base, off))
}

func storeU16LE(base unsafe.Pointer, off uintptr, v uint16) {
	*(*uint16)(unsafe.Add(base, off)) = v
}
