//go:build unix

package zz_test

import "syscall"

func mkfifoForTest(path string) {
	_ = syscall.Mkfifo(path, 0600)
}
