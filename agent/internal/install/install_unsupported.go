//go:build !linux && !windows

package install

import (
	"context"
	"errors"
)

var errUnsupportedPlatform = errors.New("host installation is supported only on Linux and Windows")

// Install is unavailable on unsupported platforms.
func Install(context.Context, Options) error { return errUnsupportedPlatform }

// Uninstall is unavailable on unsupported platforms.
func Uninstall(context.Context, Options) error { return errUnsupportedPlatform }
