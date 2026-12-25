//go:build !unix

package audit

import "os"

func lockFile(*os.File) error { return nil }
