//go:build !windows

package collector

func newNativeSource() platformSource {
	return &fileSource{Root: "/"}
}
