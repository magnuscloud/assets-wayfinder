package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// LoadFile reads and validates one client file. Unknown keys are errors, so
// typos are caught when the file is reviewed rather than at connect time.
func LoadFile(path string) (*Client, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.Path = path
	return c, nil
}

// Parse decodes and validates a client file.
func Parse(data []byte) (*Client, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var c Client
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("file is empty")
		}
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Set is every client loaded from a config directory.
type Set struct {
	Clients []*Client
}

// LoadDir loads every *.yaml and *.yml file in dir. Account names must be
// unique across all clients, because commands address an account by name.
func LoadDir(dir string) (*Set, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if !e.IsDir() && (ext == ".yaml" || ext == ".yml") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	set := &Set{}
	owner := map[string]string{}
	clientNames := map[string]string{}
	for _, n := range names {
		c, err := LoadFile(filepath.Join(dir, n))
		if err != nil {
			return nil, err
		}
		if prev, ok := clientNames[c.Client]; ok {
			return nil, fmt.Errorf("client %q is defined in both %s and %s", c.Client, prev, n)
		}
		clientNames[c.Client] = n
		for _, a := range c.Accounts {
			if prev, ok := owner[a.Name]; ok {
				return nil, fmt.Errorf("account %q is defined in both %s and %s", a.Name, prev, n)
			}
			owner[a.Name] = n
		}
		set.Clients = append(set.Clients, c)
	}
	return set, nil
}

// FindAccount returns the client that owns the named account.
func (s *Set) FindAccount(name string) (*Client, Account, error) {
	for _, c := range s.Clients {
		if a, ok := c.Account(name); ok {
			return c, a, nil
		}
	}
	return nil, Account{}, fmt.Errorf("no account named %q in any client file", name)
}

var (
	nameRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	accountIDRe = regexp.MustCompile(`^[0-9]{12}$`)
	regionRe    = regexp.MustCompile(`^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-[0-9]$`)
	instanceRe  = regexp.MustCompile(`^(i|mi)-[0-9a-f]{8,17}$`)
	roleRe      = regexp.MustCompile(`^[A-Za-z0-9+=,.@_-]{1,64}$`)
	hostRe      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
)

// Validate checks the whole file and reports every problem at once.
func (c *Client) Validate() error {
	var errs []string
	add := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }

	if c.Version != SchemaVersion {
		add("version must be %d, got %d", SchemaVersion, c.Version)
	}
	if !nameRe.MatchString(c.Client) {
		add("client %q must be lowercase letters, digits and dashes", c.Client)
	}

	switch c.Auth.Method {
	case AuthSSO:
		if c.Auth.SSO == nil {
			add("auth.sso is required when auth.method is sso")
		} else {
			u, err := url.Parse(c.Auth.SSO.StartURL)
			if err != nil || u.Scheme != "https" || u.Host == "" {
				add("auth.sso.start_url must be an https URL")
			}
			if !regionRe.MatchString(c.Auth.SSO.Region) {
				add("auth.sso.region %q is not an AWS region", c.Auth.SSO.Region)
			}
		}
	case AuthSTS:
		if c.Auth.SSO != nil {
			add("auth.sso must be empty when auth.method is sts")
		}
	default:
		add("auth.method must be %q or %q, got %q", AuthSSO, AuthSTS, c.Auth.Method)
	}

	if len(c.Accounts) == 0 {
		add("at least one account is required")
	}
	accounts := map[string]bool{}
	for i, a := range c.Accounts {
		where := fmt.Sprintf("accounts[%d] (%s)", i, a.Name)
		if !nameRe.MatchString(a.Name) {
			add("%s: name must be lowercase letters, digits and dashes", where)
		}
		if accounts[a.Name] {
			add("%s: duplicate account name", where)
		}
		accounts[a.Name] = true
		if !accountIDRe.MatchString(a.ID) {
			add("%s: id must be a 12-digit AWS account ID (quote it in YAML)", where)
		}
		if !regionRe.MatchString(a.Region) {
			add("%s: region %q is not an AWS region", where, a.Region)
		}
		if c.Auth.Method == AuthSSO && a.Role == "" {
			add("%s: role (the SSO permission set) is required with sso sign-in", where)
		}
		if a.Role != "" && !roleRe.MatchString(a.Role) {
			add("%s: role %q has characters AWS does not allow", where, a.Role)
		}
	}

	seen := map[string]bool{}
	for i, r := range c.Resources {
		where := fmt.Sprintf("resources[%d] (%s)", i, r.Name)
		if !nameRe.MatchString(r.Name) {
			add("%s: name must be lowercase letters, digits and dashes", where)
		}
		if !accounts[r.Account] {
			add("%s: account %q is not listed under accounts", where, r.Account)
		}
		key := r.Account + "/" + r.Name
		if seen[key] {
			add("%s: duplicate resource name in account %s", where, r.Account)
		}
		seen[key] = true
		if r.Port < 0 || r.Port > 65535 || r.LocalPort < 0 || r.LocalPort > 65535 {
			add("%s: ports must be between 1 and 65535", where)
		}
		if r.Via != "" && !instanceRe.MatchString(r.Via) {
			add("%s: via %q is not an EC2 or managed instance ID", where, r.Via)
		}
		if r.Endpoint != "" && !hostRe.MatchString(r.Endpoint) {
			add("%s: endpoint must be a hostname without scheme or port", where)
		}

		switch r.Type {
		case TypeEC2:
			if !instanceRe.MatchString(r.InstanceID) {
				add("%s: instance_id %q is not an EC2 or managed instance ID", where, r.InstanceID)
			}
			if r.Mode != "" || r.Via != "" {
				add("%s: mode and via do not apply to ec2", where)
			}
		case TypeRDS:
			if r.Endpoint == "" {
				add("%s: endpoint is required for rds", where)
			}
			if r.Port == 0 {
				add("%s: port is required for rds", where)
			}
			switch r.DBAuth {
			case "", DBAuthIAM:
			case DBAuthSecret:
				if r.SecretID == "" {
					add("%s: secret_id is required when db_auth is secret", where)
				}
			default:
				add("%s: db_auth must be %q or %q", where, DBAuthIAM, DBAuthSecret)
			}
			checkMode(r, where, add)
		case TypeEKS:
			if r.Cluster == "" {
				add("%s: cluster is required for eks", where)
			}
			checkMode(r, where, add)
		default:
			add("%s: type must be ec2, rds or eks, got %q", where, r.Type)
		}
	}

	if len(errs) > 0 {
		return &ValidationError{Problems: errs}
	}
	return nil
}

func checkMode(r Resource, where string, add func(string, ...any)) {
	switch r.EffectiveMode() {
	case ModeDirect:
		if r.Via != "" {
			add("%s: via is only used with mode ssm-forward", where)
		}
	case ModeSSMForward:
		if r.Via == "" {
			add("%s: via (an SSM-managed instance in the VPC) is required for mode ssm-forward", where)
		}
	default:
		add("%s: mode must be %q or %q", where, ModeDirect, ModeSSMForward)
	}
}

// EffectiveMode returns the connection mode, defaulting to direct.
func (r Resource) EffectiveMode() string {
	if r.Mode == "" {
		return ModeDirect
	}
	return r.Mode
}

// ValidationError lists every problem found in a client file.
type ValidationError struct {
	Problems []string
}

func (e *ValidationError) Error() string {
	return "invalid client file:\n  - " + strings.Join(e.Problems, "\n  - ")
}
