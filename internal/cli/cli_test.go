package cli

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/magnuscloud/assets-wayfinder/internal/execx"
)

type okNet struct{}

func (okNet) LookupIP(context.Context, string) ([]net.IP, error) {
	return []net.IP{net.ParseIP("10.0.0.5")}, nil
}
func (okNet) Dial(context.Context, string, int) error { return nil }

func setup(t *testing.T) (Env, *bytes.Buffer, *bytes.Buffer, string) {
	t.Helper()
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "clients"), 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", "acme.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "clients", "acme.yaml"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	f := &execx.Fake{Tools: map[string]string{"aws": "aws", "session-manager-plugin": "smp", "kubectl": "kubectl"}}
	f.On("aws --version", execx.Result{Stdout: []byte("aws-cli/2.22.1")})
	f.On("aws sts", execx.Result{Stdout: []byte(`{"Account":"222222222222","Arn":"arn:aws:sts::222222222222:assumed-role/R/me"}`)})
	f.On("aws ssm", execx.Result{Stdout: []byte(`{"InstanceInformationList":[{"PingStatus":"Online","AgentVersion":"3"}]}`)})
	var out, errb bytes.Buffer
	e := Env{
		Stdout: &out, Stderr: &errb,
		Getenv:  func(k string) string { return map[string]string{"WAYFINDER_HOME": home}[k] },
		HomeDir: func() (string, error) { return "", errors.New("unused") },
		Runner:  f,
		Net:     okNet{},
	}
	return e, &out, &errb, home
}

func TestList(t *testing.T) {
	e, out, errb, _ := setup(t)
	if code := Run(context.Background(), e, []string{"list", "acme-prod"}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb)
	}
	got := out.String()
	for _, want := range []string{"acme-prod  (client acme, 222222222222, ap-south-1, PROD)", "  EC2\n    web-01", "  EKS\n", "  RDS\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("list output missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "acme-dev") {
		t.Errorf("list filtered to acme-prod shows acme-dev:\n%s", got)
	}
}

func TestDoctorJSONExitCode(t *testing.T) {
	e, out, errb, home := setup(t)
	code := Run(context.Background(), e, []string{"doctor", "acme-prod", "web-01", "--json"})
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(out.String(), `"status": "pass"`) {
		t.Fatalf("json output:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(home, "state", "acme", "aws", "config")); err != nil {
		t.Fatalf("isolated AWS config not written: %v", err)
	}

	// Signed in to the wrong account: doctor must exit non-zero.
	out.Reset()
	if code := Run(context.Background(), e, []string{"doctor", "acme-dev"}); code != 1 {
		t.Fatalf("want exit 1 for wrong account, got %d\n%s", code, out)
	}
}

func TestUnknownAccountAndPlannedCommands(t *testing.T) {
	e, _, errb, _ := setup(t)
	if code := Run(context.Background(), e, []string{"doctor", "nope"}); code != 1 || !strings.Contains(errb.String(), `no account named "nope"`) {
		t.Fatalf("exit %d: %s", code, errb)
	}
	errb.Reset()
	if code := Run(context.Background(), e, []string{"ssh", "acme-prod", "web-01"}); code != 2 || !strings.Contains(errb.String(), "not available yet") {
		t.Fatalf("exit %d: %s", code, errb)
	}
}

func TestNoClientFiles(t *testing.T) {
	e, _, errb, _ := setup(t)
	empty := t.TempDir()
	if code := Run(context.Background(), e, []string{"--home", empty, "list"}); code != 1 || !strings.Contains(errb.String(), "No client files found") {
		t.Fatalf("exit %d: %s", code, errb)
	}
}
