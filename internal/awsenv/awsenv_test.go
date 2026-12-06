package awsenv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/magnuscloud/assets-wayfinder/internal/config"
)

func TestRenderSSOConfig(t *testing.T) {
	c, err := config.LoadFile(filepath.Join("..", "..", "examples", "acme.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	got := RenderConfig(c)
	for _, want := range []string{
		"[profile acme-prod]\nregion = ap-south-1\nsso_session = wayfinder-acme\nsso_account_id = 222222222222\nsso_role_name = ReadOnlyEngineer\n",
		"[sso-session wayfinder-acme]\nsso_start_url = https://acme.awsapps.com/start\nsso_region = ap-south-1\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("config missing:\n%s\n--- got ---\n%s", want, got)
		}
	}
}

func TestRenderSTSConfigHasNoSSO(t *testing.T) {
	c := &config.Client{Client: "acme", Auth: config.Auth{Method: config.AuthSTS},
		Accounts: []config.Account{{Name: "acme-dev", ID: "111111111111", Region: "eu-west-1"}}}
	got := RenderConfig(c)
	if strings.Contains(got, "sso") {
		t.Fatalf("sts config should not mention sso:\n%s", got)
	}
	if !strings.Contains(got, "[profile acme-dev]\nregion = eu-west-1\n") {
		t.Fatalf("missing profile:\n%s", got)
	}
}

func TestWriteConfigAndEnv(t *testing.T) {
	home := t.TempDir()
	c := &config.Client{Client: "acme", Auth: config.Auth{Method: config.AuthSTS},
		Accounts: []config.Account{{Name: "acme-dev", ID: "111111111111", Region: "eu-west-1"}}}
	p, err := WriteConfig(home, c)
	if err != nil {
		t.Fatal(err)
	}
	if p.Config != filepath.Join(home, "state", "acme", "aws", "config") {
		t.Fatalf("unexpected path %s", p.Config)
	}
	if _, err := os.Stat(p.Config); err != nil {
		t.Fatal(err)
	}
	env := Env(p, c.Accounts[0])
	joined := strings.Join(env, "\n")
	for _, want := range []string{"AWS_CONFIG_FILE=" + p.Config, "AWS_PROFILE=acme-dev", "AWS_REGION=eu-west-1", "\nAWS_ACCESS_KEY_ID\n"} {
		if !strings.Contains("\n"+joined+"\n", want) {
			t.Errorf("env missing %q", want)
		}
	}
}
