//go:build tinygo

package zz

import (
	"errors"
	"fmt"
	"io"
)

// PackDir is not supported under TinyGo because TinyGo's os package does not
// implement kernel-confined [os.Root] directory traversal. Use [PackFiles] for
// in-memory/stream archiving on TinyGo targets.
func PackDir(w io.Writer, root string, opts ...Option) error {
	return fmt.Errorf("zz: PackDir requires os.Root (%w)", errors.ErrUnsupported)
}

// ExtractDir is not supported under TinyGo because TinyGo's os package does not
// implement kernel-confined [os.Root] directory extraction. Use [UnpackFiles],
// [UnpackBytes], or [OpenArchive] on TinyGo targets.
func ExtractDir(destDir string, files []File, opts ...Option) error {
	return fmt.Errorf("zz: ExtractDir requires os.Root (%w)", errors.ErrUnsupported)
}

// UnpackDir is not supported under TinyGo because TinyGo's os package does not
// implement kernel-confined [os.Root] directory extraction. Use [UnpackFiles],
// [UnpackBytes], or [OpenArchive] on TinyGo targets.
func UnpackDir(r io.Reader, destDir string, opts ...Option) error {
	return fmt.Errorf("zz: UnpackDir requires os.Root (%w)", errors.ErrUnsupported)
}
