//go:build 386 || amd64 || arm || arm64 || loong64 || mips64le || mipsle || ppc64le || riscv64 || wasm

package cdf

import "unsafe"

func loadU16LE(base unsafe.Pointer, off uintptr) uint32 {
	return uint32(*(*uint16)(unsafe.Add(base, off)))
}

func storeU16LE(base unsafe.Pointer, off uintptr, v uint16) {
	*(*uint16)(unsafe.Add(base, off)) = v
}
