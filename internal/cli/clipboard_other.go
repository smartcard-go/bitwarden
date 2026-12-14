//go:build !darwin

package cli

func detectPlatformClipboard() (Clipboard, bool) {
	return nil, false
}
