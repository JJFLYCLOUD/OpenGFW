package builtins_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/apernet/OpenGFW/ruleset/builtins"
)

func TestHostListMatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.txt")
	content := "# proxy list\nexample.com\n.sub.example.org\nUPPER.CASE.TEST\n"
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	hl, err := builtins.LoadHostList(path)
	if err != nil {
		t.Fatalf("LoadHostList: %v", err)
	}

	cases := []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"www.example.com", true},
		{"deep.www.example.com", true},
		{"notexample.com", false},
		{"sub.example.org", true},
		{"www.sub.example.org", true},
		{"example.org", false},
		{"upper.case.test", true},
		{"UPPER.CASE.TEST", true},
		{"www.upper.case.test", true},
		{"", false},
		{"example.com:443", true},
		{"www.example.com:8080", true},
	}
	for _, c := range cases {
		got := hl.Match(c.host)
		if got != c.want {
			t.Errorf("Match(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestHostListCache(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cache.txt")
	if err := os.WriteFile(path, []byte("example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}
	a, err := builtins.LoadHostList(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := builtins.LoadHostList(path)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Error("LoadHostList should return the same instance for the same path")
	}
}
