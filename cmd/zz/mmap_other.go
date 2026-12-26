//go:build !unix && !windows

package main

import "os"

const mmapThreshold = 8 << 20

func mmapReadOnly(_ *os.File, _ int64) ([]byte, func(), bool) {
	return nil, nil, false
}
