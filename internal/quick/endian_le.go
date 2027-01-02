//go:build !tinygo && (386 || amd64 || arm64 || loong64 || ppc64le)

package quick

import "unsafe"

func loadU32LE(base unsafe.Pointer, off uintptr) uint32 {
	return *(*uint32)(unsafe.Add(base, off))
}

func loadU64LE(base unsafe.Pointer, off uintptr) uint64 {
	return *(*uint64)(unsafe.Add(base, off))
}

func storeU32LE(base unsafe.Pointer, off uintptr, v uint32) {
	*(*uint32)(unsafe.Add(base, off)) = v
}

func storeU64LE(base unsafe.Pointer, off uintptr, v uint64) {
	*(*uint64)(unsafe.Add(base, off)) = v
}
