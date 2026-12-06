package execx

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// Fake is a Runner for tests. Responses are keyed by the command line
// ("aws sts get-caller-identity ..."); the first registered prefix that
// matches wins.
type Fake struct {
	mu        sync.Mutex
	responses []fakeResponse
	// Tools lists the names LookPath finds. Missing names fail.
	Tools map[string]string
	// Calls records every command line run, with its env.
	Calls []FakeCall
}

// FakeCall is one recorded Run.
type FakeCall struct {
	Line string
	Env  []string
}

type fakeResponse struct {
	prefix string
	result Result
	err    error
}

// On registers the result for command lines starting with prefix.
func (f *Fake) On(prefix string, r Result) *Fake {
	f.responses = append(f.responses, fakeResponse{prefix: prefix, result: r})
	return f
}

// OnError registers a start error for command lines starting with prefix.
func (f *Fake) OnError(prefix string, err error) *Fake {
	f.responses = append(f.responses, fakeResponse{prefix: prefix, err: err})
	return f
}

// Run implements Runner.
func (f *Fake) Run(_ context.Context, env []string, name string, args ...string) (Result, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = append(f.Calls, FakeCall{Line: line, Env: env})
	for _, r := range f.responses {
		if strings.HasPrefix(line, r.prefix) {
			return r.result, r.err
		}
	}
	return Result{}, fmt.Errorf("fake: no response for %q", line)
}

// LookPath implements Runner.
func (f *Fake) LookPath(name string) (string, error) {
	if p, ok := f.Tools[name]; ok {
		return p, nil
	}
	return "", fmt.Errorf("exec: %q: executable file not found in %%PATH%%", name)
}
