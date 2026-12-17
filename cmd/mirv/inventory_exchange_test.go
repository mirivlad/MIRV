package main

import (
	"bytes"
	"testing"
)

func TestAssetExchange(t *testing.T) {
	for _, format := range []string{"csv", "xlsx"} {
		data, _, e := exportAssetSheet([][]string{{"name", "kind", "notes"}, {"Сервер", "server", "one\ntwo"}}, format)
		if e != nil {
			t.Fatal(e)
		}
		rows, e := assetRows(data, format)
		if e != nil || len(rows) != 1 || *rows[0]["name"] != "Сервер" || *rows[0]["notes"] != "one\ntwo" {
			t.Fatalf("%s: %#v %v", format, rows, e)
		}
	}
	data, _, e := exportAssetSheet([][]string{{"name", "kind"}, {"=1+1", "pc"}}, "csv")
	if e != nil || !bytes.Contains(data, []byte("'=1+1")) {
		t.Fatal("CSV formula protection")
	}
	for _, bad := range []string{"name,kind,name\nx,pc,y", "name,kind,foreign\nx,pc,y", "foo,bar\nx,y", "name,kind\n"} {
		if _, e := assetRows([]byte(bad), "csv"); e == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	rows, e := assetRows([]byte("name;kind\nTest;pc"), "csv")
	if e != nil || len(rows) != 1 {
		t.Fatal(e)
	}
}
