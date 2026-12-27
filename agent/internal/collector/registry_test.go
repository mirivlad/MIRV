package collector

import (
	"errors"
	"io"
	"testing"
)

func TestReadBoundedSubKeyNamesContract(t *testing.T) {
	maximum := 4
	cases := []struct {
		name       string
		result     []string
		err        error
		wantNames  int
		wantOK     bool
		wantLimitN int
	}{
		{"empty", []string{}, io.EOF, 0, true, maximum + 1},
		{"small partial", []string{"a", "b"}, io.EOF, 2, true, maximum + 1},
		{"exact bound", []string{"a", "b", "c", "d"}, io.EOF, 4, true, maximum + 1},
		{"over bound", []string{"a", "b", "c", "d", "e"}, nil, 4, true, maximum + 1},
		{"other error", []string{"a"}, errors.New("enumeration failed"), 0, false, maximum + 1},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			requested := 0
			names, ok := readBoundedSubKeyNames(func(n int) ([]string, error) {
				requested = n
				return append([]string(nil), test.result...), test.err
			}, maximum)
			if ok != test.wantOK || len(names) != test.wantNames || requested != test.wantLimitN {
				t.Fatalf("result=(%v,%v) requested=%d, want len=%d ok=%v requested=%d",
					names, ok, requested, test.wantNames, test.wantOK, test.wantLimitN)
			}
		})
	}
	names, ok := readBoundedSubKeyNames(func(int) ([]string, error) {
		return []string{"a", "b"}, nil
	}, 0)
	if !ok || len(names) != 2 {
		t.Fatalf("default bound result=(%v,%v)", names, ok)
	}
}
