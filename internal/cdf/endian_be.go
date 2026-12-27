//go:build !386 && !amd64 && !arm64 && !loong64 && !ppc64le

package cdf

import "unsafe"

func loadU16LE(base unsafe.Pointer, off uintptr) uint32 {
	p := unsafe.Add(base, off)
	return uint32(*(*byte)(p)) | uint32(*(*byte)(unsafe.Add(p, 1)))<<8
}

func storeU16LE(base unsafe.Pointer, off uintptr, v uint16) {
	p := unsafe.Add(base, off)
	*(*byte)(p) = byte(v)
	*(*byte)(unsafe.Add(p, 1)) = byte(v >> 8)
}
