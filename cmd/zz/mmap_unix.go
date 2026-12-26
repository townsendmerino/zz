//go:build unix

package main

import (
	"math"
	"os"
	"syscall"
)

const mmapThreshold = 8 << 20

func mmapReadOnly(f *os.File, size int64) ([]byte, func(), bool) {
	if size < mmapThreshold || uint64(size) > uint64(math.MaxInt-1024) {
		return nil, nil, false
	}
	data, err := syscall.Mmap(int(f.Fd()), 0, int(size), syscall.PROT_READ, syscall.MAP_PRIVATE)
	if err != nil {
		return nil, nil, false
	}
	n := len(data)
	return data[:n:n], func() { _ = syscall.Munmap(data) }, true
}
