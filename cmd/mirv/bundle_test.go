// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"testing"
)

func TestPortableBundle(t *testing.T) {
	id := "10000000-0000-4000-8000-000000000001"
	original := bundleDocument{
		Title:       "Проверка",
		Body:        "[file](/api/v1/runbooks/attachment/" + id + ")",
		Attachments: []bundleFile{{ID: id, Filename: "данные.txt", Data: []byte("example")}},
	}
	archive, err := makeBundle(original)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := parseBundle(archive)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Title != original.Title || restored.Body != "[file](attachments/"+id+")" || len(restored.Attachments) != 1 {
		t.Fatal("metadata mismatch")
	}
	if !bytes.Equal(restored.Attachments[0].Data, original.Attachments[0].Data) || restored.Attachments[0].Filename != original.Attachments[0].Filename {
		t.Fatal("attachment mismatch")
	}
}

func TestMalformedPortableBundle(t *testing.T) {
	if _, err := parseBundle([]byte("not a ZIP archive")); err == nil {
		t.Fatal("invalid bundle accepted")
	}
}
