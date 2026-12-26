//go:build windows

package main

import (
	"math"
	"os"
	"syscall"
	"unsafe"
)

const mmapThreshold = 8 << 20

func mmapReadOnly(f *os.File, size int64) ([]byte, func(), bool) {
	if size < mmapThreshold || uint64(size) > uint64(math.MaxInt-1024) {
		return nil, nil, false
	}
	low := uint32(uint64(size))
	high := uint32(uint64(size) >> 32)
	h, err := syscall.CreateFileMapping(syscall.Handle(f.Fd()), nil, syscall.PAGE_READONLY, high, low, nil)
	if err != nil || h == 0 {
		return nil, nil, false
	}
	addr, err := syscall.MapViewOfFile(h, syscall.FILE_MAP_READ, 0, 0, uintptr(size))
	if err != nil || addr == 0 {
		_ = syscall.CloseHandle(h)
		return nil, nil, false
	}
	ptr := *(*unsafe.Pointer)(unsafe.Pointer(&addr))
	s := unsafe.Slice((*byte)(ptr), int(size))
	return s[:len(s):len(s)], func() {
		_ = syscall.UnmapViewOfFile(addr)
		_ = syscall.CloseHandle(h)
	}, true
}
