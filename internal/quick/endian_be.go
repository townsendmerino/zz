//go:build tinygo || (!386 && !amd64 && !arm64 && !loong64 && !ppc64le)

package quick

import (
	"encoding/binary"
	"unsafe"
)

func loadU32LE(base unsafe.Pointer, off uintptr) uint32 {
	return binary.LittleEndian.Uint32(unsafe.Slice((*byte)(unsafe.Add(base, off)), 4))
}

func loadU64LE(base unsafe.Pointer, off uintptr) uint64 {
	return binary.LittleEndian.Uint64(unsafe.Slice((*byte)(unsafe.Add(base, off)), 8))
}

func storeU32LE(base unsafe.Pointer, off uintptr, v uint32) {
	binary.LittleEndian.PutUint32(unsafe.Slice((*byte)(unsafe.Add(base, off)), 4), v)
}

func storeU64LE(base unsafe.Pointer, off uintptr, v uint64) {
	binary.LittleEndian.PutUint64(unsafe.Slice((*byte)(unsafe.Add(base, off)), 8), v)
}
