//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package zz_test

import "syscall"

func mkfifoForTest(path string) {
	_ = syscall.Mkfifo(path, 0600)
}
