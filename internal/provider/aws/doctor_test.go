package aws

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/magnuscloud/assets-wayfinder/internal/check"
	"github.com/magnuscloud/assets-wayfinder/internal/config"
	"github.com/magnuscloud/assets-wayfinder/internal/execx"
	"github.com/magnuscloud/assets-wayfinder/internal/provider"
)

// fakeNet resolves every host to a private IP and accepts every connection,
// except hosts listed in noDNS or noDial.
type fakeNet struct {
	noDNS, noDial map[string]bool
	public        map[string]bool
}

func (f fakeNet) LookupIP(_ context.Context, host string) ([]net.IP, error) {
	if f.noDNS[host] {
		return nil, errors.New("no such host")
	}
	if f.public[host] {
		return []net.IP{net.ParseIP("52.95.1.1")}, nil
	}
	return []net.IP{net.ParseIP("10.1.2.3")}, nil
}

func (f fakeNet) Dial(_ context.Context, host string, _ int) error {
	if f.noDial[host] {
		return errors.New("i/o timeout")
	}
	return nil
}

const (
	callerProd = `{"Account":"222222222222","Arn":"arn:aws:sts::222222222222:assumed-role/ReadOnlyEngineer/dev@example.com"}`
	ssmOnline  = `{"InstanceInformationList":[{"InstanceId":"i-0abc1234def567890","PingStatus":"Online","AgentVersion":"3.3.0"}]}`
	eksActive  = `{"cluster":{"endpoint":"https://ABC.gr7.ap-south-1.eks.amazonaws.com","status":"ACTIVE","version":"1.31",
	               "resourcesVpcConfig":{"endpointPrivateAccess":true,"endpointPublicAccess":false}}}`
)

func healthyRunner() *execx.Fake {
	f := &execx.Fake{Tools: map[string]string{"aws": "aws", "session-manager-plugin": "smp", "kubectl": "kubectl"}}
	f.On("aws --version", execx.Result{Stdout: []byte("aws-cli/2.22.1 Python/3.12.6 Windows/10 exe/AMD64")})
	f.On("aws sts get-caller-identity", execx.Result{Stdout: []byte(callerProd)})
	f.On("aws ssm describe-instance-information", execx.Result{Stdout: []byte(ssmOnline)})
	f.On("aws eks describe-cluster", execx.Result{Stdout: []byte(eksActive)})
	return f
}

func target(t *testing.T, account, resource string) provider.Target {
	t.Helper()
	c, err := config.LoadFile(filepath.Join("..", "..", "..", "examples", "acme.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := c.Account(account)
	tg := provider.Target{Client: c, Account: a}
	if resource != "" {
		r, ok := c.Resource(account, resource)
		if !ok {
			t.Fatalf("no resource %s", resource)
		}
		tg.Resource = &r
	}
	return tg
}

func run(t *testing.T, f *execx.Fake, n Net, env map[string]string, tg provider.Target) *check.Report {
	t.Helper()
	p := &Provider{Home: t.TempDir(), Runner: f, Net: n, Getenv: func(k string) string { return env[k] }}
	return p.Doctor(context.Background(), tg)
}

func find(t *testing.T, r *check.Report, name string) check.Result {
	t.Helper()
	for _, res := range r.Results {
		if strings.Contains(res.Name, name) {
			return res
		}
	}
	t.Fatalf("no result named %q in %+v", name, r.Results)
	return check.Result{}
}

func TestDoctorHealthyProdAccount(t *testing.T) {
	f := healthyRunner()
	r := run(t, f, fakeNet{}, nil, target(t, "acme-prod", ""))
	if !r.OK() || r.Count(check.Warn) != 0 {
		var b strings.Builder
		r.WriteText(&b)
		t.Fatalf("expected all pass:\n%s", b.String())
	}
	if got := find(t, r, "Credentials").Detail; !strings.Contains(got, "ReadOnlyEngineer") {
		t.Errorf("credentials detail: %q", got)
	}
	if got := find(t, r, "ABC.gr7").Detail; !strings.Contains(got, "private IP") {
		t.Errorf("eks endpoint detail: %q", got)
	}
	// Every AWS call must use the isolated profile, never the engineer's own.
	for _, c := range f.Calls {
		env := strings.Join(c.Env, " ")
		if strings.HasPrefix(c.Line, "aws sts") && !strings.Contains(env, "AWS_PROFILE=acme-prod") {
			t.Errorf("%s ran without the account profile: %v", c.Line, c.Env)
		}
	}
}

func TestDoctorNotSignedInSkipsResourceChecks(t *testing.T) {
	f := healthyRunner()
	f2 := &execx.Fake{Tools: f.Tools}
	f2.On("aws --version", execx.Result{Stdout: []byte("aws-cli/2.22.1")})
	f2.On("aws sts", execx.Result{ExitCode: 255, Stderr: []byte("Error loading SSO Token: Token for wayfinder-acme does not exist")})
	r := run(t, f2, fakeNet{}, nil, target(t, "acme-prod", "web-01"))
	cred := find(t, r, "Credentials")
	if cred.Status != check.Fail || !strings.Contains(cred.Hint, "wayfinder login acme-prod") {
		t.Fatalf("credentials: %+v", cred)
	}
	if got := find(t, r, "SSM agent").Status; got != check.Skip {
		t.Fatalf("ssm check should be skipped, got %s", got)
	}
}

func TestDoctorWrongAccount(t *testing.T) {
	f := healthyRunner()
	r := run(t, f, fakeNet{}, nil, target(t, "acme-dev", "billing-db"))
	cred := find(t, r, "Credentials")
	if cred.Status != check.Fail || !strings.Contains(cred.Detail, "different") && !strings.Contains(cred.Detail, "222222222222") {
		t.Fatalf("credentials: %+v", cred)
	}
}

func TestDoctorSSMAgentOffline(t *testing.T) {
	f := &execx.Fake{Tools: map[string]string{"aws": "aws", "session-manager-plugin": "smp"}}
	f.On("aws --version", execx.Result{Stdout: []byte("aws-cli/2.22.1")})
	f.On("aws sts", execx.Result{Stdout: []byte(callerProd)})
	f.On("aws ssm", execx.Result{Stdout: []byte(`{"InstanceInformationList":[]}`)})
	r := run(t, f, fakeNet{}, nil, target(t, "acme-prod", "web-01"))
	res := find(t, r, "SSM agent")
	if res.Status != check.Fail || !strings.Contains(res.Hint, "AmazonSSMManagedInstanceCore") {
		t.Fatalf("ssm: %+v", res)
	}
}

func TestDoctorEndpointDNS(t *testing.T) {
	n := fakeNet{noDNS: map[string]bool{"ssmmessages.ap-south-1.amazonaws.com": true}}

	r := run(t, healthyRunner(), n, nil, target(t, "acme-prod", "web-01"))
	if got := find(t, r, "ssmmessages").Status; got != check.Fail {
		t.Fatalf("without a proxy a DNS failure is a failure, got %s", got)
	}

	r = run(t, healthyRunner(), n, map[string]string{"HTTPS_PROXY": "http://user:secret@proxy.acme.local:8080"}, target(t, "acme-prod", "web-01"))
	if got := find(t, r, "ssmmessages").Status; got != check.Warn {
		t.Fatalf("with a proxy a DNS failure is a warning, got %s", got)
	}
	if got := find(t, r, "HTTPS proxy").Detail; strings.Contains(got, "secret") {
		t.Fatalf("proxy password printed: %q", got)
	}
}

func TestDoctorRDSDirectUnreachable(t *testing.T) {
	n := fakeNet{noDial: map[string]bool{"orders.abcdefghij.ap-south-1.rds.amazonaws.com": true}}
	r := run(t, healthyRunner(), n, nil, target(t, "acme-prod", "orders-db"))
	res := find(t, r, "orders.abcdefghij")
	if res.Status != check.Fail || !strings.Contains(res.Detail, "port 5432 is not reachable") {
		t.Fatalf("rds: %+v", res)
	}
}

func TestDoctorEKSPrivateAccessOff(t *testing.T) {
	f := healthyRunner()
	f2 := &execx.Fake{Tools: f.Tools}
	f2.On("aws eks", execx.Result{Stdout: []byte(strings.Replace(eksActive, `"endpointPrivateAccess":true`, `"endpointPrivateAccess":false`, 1))})
	f2.On("aws --version", execx.Result{Stdout: []byte("aws-cli/2.22.1")})
	f2.On("aws sts", execx.Result{Stdout: []byte(callerProd)})
	r := run(t, f2, fakeNet{}, nil, target(t, "acme-prod", "eks-main"))
	if got := find(t, r, "Private endpoint").Status; got != check.Fail {
		t.Fatalf("want fail, got %s", got)
	}
}

func TestDoctorMissingToolsAndOldCLI(t *testing.T) {
	f := &execx.Fake{Tools: map[string]string{"aws": "aws"}}
	f.On("aws --version", execx.Result{Stdout: []byte("aws-cli/1.29.0 Python/3.8")})
	f.On("aws sts", execx.Result{Stdout: []byte(callerProd)})
	f.On("aws eks", execx.Result{Stdout: []byte(eksActive)})
	r := run(t, f, fakeNet{}, nil, target(t, "acme-prod", "eks-main"))
	for _, name := range []string{"AWS CLI", "Session Manager plugin", "kubectl"} {
		if got := find(t, r, name).Status; got != check.Fail {
			t.Errorf("%s: want fail, got %s", name, got)
		}
	}
}

func TestDoctorPublicEndpointWithoutProxyWarns(t *testing.T) {
	n := fakeNet{public: map[string]bool{"ssm.ap-south-1.amazonaws.com": true}}
	r := run(t, healthyRunner(), n, nil, target(t, "acme-prod", "web-01"))
	if got := find(t, r, "ssm.ap-south-1").Status; got != check.Warn {
		t.Fatalf("public API endpoint without proxy should warn, got %s", got)
	}
	r = run(t, healthyRunner(), n, map[string]string{"HTTPS_PROXY": "http://proxy:8080"}, target(t, "acme-prod", "web-01"))
	if got := find(t, r, "ssm.ap-south-1").Status; got != check.Pass {
		t.Fatalf("with a proxy the local IP does not matter, got %s", got)
	}
}
