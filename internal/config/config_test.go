package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExampleFileIsValid(t *testing.T) {
	c, err := LoadFile(filepath.Join("..", "..", "examples", "acme.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Client != "acme" || len(c.Accounts) != 2 || len(c.Resources) != 5 {
		t.Fatalf("unexpected parse: %+v", c)
	}
	a, ok := c.Account("acme-prod")
	if !ok || !a.IsProd() {
		t.Fatalf("acme-prod should be a prod account: %+v", a)
	}
	r, ok := c.Resource("acme-dev", "eks-dev")
	if !ok || r.EffectiveMode() != ModeSSMForward {
		t.Fatalf("eks-dev: %+v", r)
	}
}

const minimal = `
version: 1
client: acme
auth:
  method: sts
accounts:
  - name: acme-dev
    id: "111111111111"
    region: eu-west-1
`

func TestSTSNeedsNoRole(t *testing.T) {
	if _, err := Parse([]byte(minimal)); err != nil {
		t.Fatal(err)
	}
}

func TestValidationErrors(t *testing.T) {
	cases := map[string]struct {
		yaml string
		want string
	}{
		"unknown key":               {minimal + "extra: 1\n", "field extra not found"},
		"account id unquoted short": {strings.Replace(minimal, `"111111111111"`, "1234", 1), "12-digit"},
		"bad region":                {strings.Replace(minimal, "eu-west-1", "europe", 1), "not an AWS region"},
		"sso without block":         {strings.Replace(minimal, "method: sts", "method: sso", 1), "auth.sso is required"},
		"bad method":                {strings.Replace(minimal, "method: sts", "method: password", 1), "auth.method must be"},
		"sso without role": {strings.Replace(minimal, "method: sts", "method: sso\n  sso:\n    start_url: https://x.awsapps.com/start\n    region: eu-west-1", 1),
			"role (the SSO permission set) is required"},
		"resource unknown account": {minimal + `resources:
  - name: web
    type: ec2
    account: nope
    instance_id: i-0abc1234def567890
`, `account "nope" is not listed`},
		"bad instance": {minimal + `resources:
  - name: web
    type: ec2
    account: acme-dev
    instance_id: web-01
`, "instance_id"},
		"forward without via": {minimal + `resources:
  - name: k
    type: eks
    account: acme-dev
    cluster: main
    mode: ssm-forward
`, "via (an SSM-managed instance"},
		"rds needs port": {minimal + `resources:
  - name: db
    type: rds
    account: acme-dev
    endpoint: db.example.internal
`, "port is required"},
		"secret needs id": {minimal + `resources:
  - name: db
    type: rds
    account: acme-dev
    endpoint: db.example.internal
    port: 5432
    db_auth: secret
`, "secret_id is required"},
		"endpoint with scheme": {minimal + `resources:
  - name: db
    type: rds
    account: acme-dev
    endpoint: https://db.example.internal
    port: 5432
`, "hostname without scheme"},
		"unknown type": {minimal + `resources:
  - name: x
    type: vm
    account: acme-dev
`, "type must be"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestLoadDirRejectsDuplicateAccounts(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a.yaml", minimal)
	write("b.yml", strings.Replace(minimal, "client: acme", "client: other", 1))
	if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "defined in both") {
		t.Fatalf("want duplicate account error, got %v", err)
	}
}

func TestLoadDirFindsAccount(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "acme.yaml"), []byte(minimal), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignored"), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, a, err := set.FindAccount("acme-dev")
	if err != nil || c.Client != "acme" || a.ID != "111111111111" {
		t.Fatalf("got %v %+v %v", c, a, err)
	}
	if _, _, err := set.FindAccount("missing"); err == nil {
		t.Fatal("want error for missing account")
	}
}
