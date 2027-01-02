//go:build tinygo || (!386 && !amd64 && !arm64 && !loong64 && !ppc64le)

package text

import "unsafe"

func loadU16LE(base unsafe.Pointer, off uintptr) uint16 {
	p := unsafe.Add(base, off)
	return uint16(*(*byte)(p)) | uint16(*(*byte)(unsafe.Add(p, 1)))<<8
}
