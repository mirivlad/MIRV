// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"strings"
	"testing"
)

func TestAttachmentFilename(t *testing.T) {
	for _, name := range []string{"схема.png", "log 2026.txt", "archive.tar.gz", "a.txt"} {
		if !attachmentName(name) {
			t.Errorf("valid filename rejected: %q", name)
		}
	}
	for _, name := range []string{"", ".", "..", "../a", "a/b", "a\\b", "a\r\nb", strings.Repeat("x", 256), string([]byte{0xff})} {
		if attachmentName(name) {
			t.Errorf("invalid filename accepted: %q", name)
		}
	}
}
func TestAttachmentMIME(t *testing.T) {
	tests := []struct {
		data []byte
		want string
	}{
		{[]byte("\x89PNG\r\n\x1a\n"), "image/png"},
		{[]byte("GIF89a"), "image/gif"},
		{[]byte("\xff\xd8\xff"), "image/jpeg"},
		{[]byte("<svg xmlns='http://www.w3.org/2000/svg'></svg>"), "application/octet-stream"},
		{[]byte("<html><script>test</script></html>"), "application/octet-stream"},
		{[]byte("plain text"), "application/octet-stream"},
	}
	for _, x := range tests {
		if got := attachmentMIME(x.data); got != x.want {
			t.Errorf("MIME %q, want %q", got, x.want)
		}
	}
}
