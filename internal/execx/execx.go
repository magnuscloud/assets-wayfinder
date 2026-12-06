// Package execx runs the native tools Wayfinder wraps (aws, the Session
// Manager plugin, kubectl). Everything goes through the Runner interface so
// tests can use a fake and never touch a real cloud account.
package execx

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Result is the captured outcome of a command.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Runner starts native tools.
type Runner interface {
	// Run runs name with args and the given extra environment (KEY=VALUE),
	// captures output, and returns an error only if the process could not be
	// started. A non-zero exit is reported in Result.ExitCode.
	Run(ctx context.Context, env []string, name string, args ...string) (Result, error)
	// LookPath finds a tool on PATH or in its usual install location.
	LookPath(name string) (string, error)
}

// OS is the real Runner.
type OS struct{}

// Run implements Runner.
func (OS) Run(ctx context.Context, env []string, name string, args ...string) (Result, error) {
	path, err := OS{}.LookPath(name)
	if err != nil {
		return Result{}, err
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = MergeEnv(os.Environ(), env)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	res := Result{Stdout: out.Bytes(), Stderr: errb.Bytes()}
	if ee, ok := err.(*exec.ExitError); ok {
		res.ExitCode = ee.ExitCode()
		return res, nil
	}
	return res, err
}

// LookPath implements Runner. On Windows it also checks the default install
// folders of the AWS CLI and the Session Manager plugin, because their
// installers do not always update PATH for already-open terminals.
func (OS) LookPath(name string) (string, error) {
	p, err := exec.LookPath(name)
	if err == nil {
		return p, nil
	}
	for _, c := range knownLocations(name) {
		if st, statErr := os.Stat(c); statErr == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", err
}

func knownLocations(name string) []string {
	if runtime.GOOS != "windows" {
		return nil
	}
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	switch strings.TrimSuffix(strings.ToLower(name), ".exe") {
	case "aws":
		return []string{filepath.Join(pf, "Amazon", "AWSCLIV2", "aws.exe")}
	case "session-manager-plugin":
		return []string{filepath.Join(pf, "Amazon", "SessionManagerPlugin", "bin", "session-manager-plugin.exe")}
	}
	return nil
}

// MergeEnv returns base with overrides applied. An override written as a
// bare KEY (no "=") removes that variable. Keys are compared
// case-insensitively on Windows, where environment names are not
// case-sensitive.
func MergeEnv(base, overrides []string) []string {
	key := func(kv string) string {
		k, _, _ := strings.Cut(kv, "=")
		if runtime.GOOS == "windows" {
			return strings.ToUpper(k)
		}
		return k
	}
	drop := map[string]bool{}
	for _, kv := range overrides {
		drop[key(kv)] = true
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		if !drop[key(kv)] {
			out = append(out, kv)
		}
	}
	for _, kv := range overrides {
		if strings.Contains(kv, "=") {
			out = append(out, kv)
		}
	}
	return out
}
