//go:build !unix

package plugin

import "os"

func flock(*os.File) error { return nil }
