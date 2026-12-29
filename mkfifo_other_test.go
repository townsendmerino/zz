//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd)

package zz_test

func mkfifoForTest(_ string) {}
