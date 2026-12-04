package builtins

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"sync"
)

// HostList is a set of domain names loaded from a text file. Each line holds
// one entry; lines starting with '#' and empty lines are ignored. Entries
// are matched as suffixes, i.e. "example.com" matches both "example.com"
// itself and any subdomain such as "www.example.com".
type HostList struct {
	names map[string]struct{}
}

var (
	hostListCacheMutex sync.Mutex
	hostListCache      = map[string]*HostList{}
)

// LoadHostList reads a host list from the given path. Results are cached, so
// calling it repeatedly with the same path returns the same instance.
func LoadHostList(path string) (*HostList, error) {
	hostListCacheMutex.Lock()
	defer hostListCacheMutex.Unlock()
	if l, ok := hostListCache[path]; ok {
		return l, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	l := &HostList{names: make(map[string]struct{})}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip a leading dot for convenience: ".example.com" and
		// "example.com" mean the same thing.
		line = strings.TrimPrefix(strings.ToLower(line), ".")
		if line == "" {
			continue
		}
		l.names[line] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(l.names) == 0 {
		return nil, fmt.Errorf("hostlist: %s contains no entries", path)
	}
	hostListCache[path] = l
	return l, nil
}

// Match reports whether host (a domain name, possibly with a port or
// trailing dot) is in the list, either exactly or as a subdomain of one of
// its entries.
func (l *HostList) Match(host string) bool {
	name := strings.ToLower(strings.TrimSpace(host))
	if name == "" {
		return false
	}
	// Strip a port suffix if present, e.g. "example.com:443".
	if i := strings.LastIndexByte(name, ':'); i >= 0 && !strings.Contains(name[:i], ":") {
		name = name[:i]
	}
	name = strings.TrimSuffix(name, ".")
	for suffix := name; ; {
		if _, ok := l.names[suffix]; ok {
			return true
		}
		i := strings.IndexByte(suffix, '.')
		if i < 0 {
			return false
		}
		suffix = suffix[i+1:]
	}
}
