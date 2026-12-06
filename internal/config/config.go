// Package config defines the per-client Wayfinder configuration file
// (client.yaml) and loads and validates it.
//
// A client file is the reviewed, versioned source of truth for one client:
// how engineers sign in, which AWS accounts exist, and which resources
// (EC2, RDS, EKS) they connect to. Engineers do not normally edit it.
package config

// SchemaVersion is the only client file version this build understands.
const SchemaVersion = 1

// Auth methods.
const (
	// AuthSSO signs in through the client's org SSO (AWS IAM Identity Center)
	// using `aws sso login`. No long-lived credentials are stored.
	AuthSSO = "sso"
	// AuthSTS uses temporary STS credentials the engineer copies from the
	// client's SSO portal (access key, secret key, session token). They are
	// kept only in Wayfinder's isolated, per-client credentials file and
	// expire on their own.
	AuthSTS = "sts"
)

// Resource types.
const (
	TypeEC2 = "ec2"
	TypeRDS = "rds"
	TypeEKS = "eks"
)

// Connection modes for RDS and EKS.
const (
	// ModeDirect means the laptop routes to the resource over the private
	// network and resolves its private DNS name.
	ModeDirect = "direct"
	// ModeSSMForward means traffic goes through an SSM port-forward session to
	// an SSM-managed instance (the "via" instance) inside the VPC.
	ModeSSMForward = "ssm-forward"
)

// RDS credential methods.
const (
	DBAuthIAM    = "iam"
	DBAuthSecret = "secret"
)

// Client is one client's configuration file.
type Client struct {
	Version   int        `yaml:"version" json:"version"`
	Client    string     `yaml:"client" json:"client"`
	Auth      Auth       `yaml:"auth" json:"auth"`
	Accounts  []Account  `yaml:"accounts" json:"accounts"`
	Resources []Resource `yaml:"resources" json:"resources"`

	// Path is the file the client was loaded from. Not part of the YAML.
	Path string `yaml:"-"`
}

// Auth says how engineers sign in to this client's AWS accounts.
type Auth struct {
	Method string `yaml:"method" json:"method"`
	// SSO settings, required when Method is "sso".
	SSO *SSO `yaml:"sso,omitempty" json:"sso,omitempty"`
}

// SSO holds IAM Identity Center settings.
type SSO struct {
	StartURL string `yaml:"start_url" json:"start_url"`
	Region   string `yaml:"region" json:"region"`
}

// Account is one AWS account and the role engineers use in it.
type Account struct {
	Name   string `yaml:"name" json:"name"`
	ID     string `yaml:"id" json:"id"`
	Region string `yaml:"region" json:"region"`
	// Role is the permission set (SSO) or role name engineers use.
	Role string `yaml:"role" json:"role"`
	// Env is a free label such as dev, test or prod. "prod" turns on
	// confirmation prompts.
	Env string `yaml:"env" json:"env"`
}

// IsProd reports whether connections to this account need confirmation.
func (a Account) IsProd() bool { return a.Env == "prod" || a.Env == "production" }

// Resource is something engineers connect to.
type Resource struct {
	Name    string `yaml:"name" json:"name"`
	Type    string `yaml:"type" json:"type"`
	Account string `yaml:"account" json:"account"`
	Group   string `yaml:"group,omitempty" json:"group,omitempty"`

	// EC2: the instance to open a shell on.
	InstanceID string `yaml:"instance_id,omitempty" json:"instance_id,omitempty"`

	// RDS: the database endpoint and port.
	Endpoint string `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	Port     int    `yaml:"port,omitempty" json:"port,omitempty"`
	Engine   string `yaml:"engine,omitempty" json:"engine,omitempty"`
	DBUser   string `yaml:"db_user,omitempty" json:"db_user,omitempty"`
	DBAuth   string `yaml:"db_auth,omitempty" json:"db_auth,omitempty"`
	SecretID string `yaml:"secret_id,omitempty" json:"secret_id,omitempty"`

	// EKS: the cluster name. Endpoint (above) is optional for EKS and is
	// looked up with `aws eks describe-cluster` when empty.
	Cluster string `yaml:"cluster,omitempty" json:"cluster,omitempty"`

	// RDS and EKS: how to reach the resource.
	Mode string `yaml:"mode,omitempty" json:"mode,omitempty"`
	// Via is the SSM-managed instance used for ssm-forward mode.
	Via string `yaml:"via,omitempty" json:"via,omitempty"`
	// LocalPort is the preferred local port for a tunnel. Zero picks one.
	LocalPort int `yaml:"local_port,omitempty" json:"local_port,omitempty"`
}

// Account returns the account with the given name.
func (c *Client) Account(name string) (Account, bool) {
	for _, a := range c.Accounts {
		if a.Name == name {
			return a, true
		}
	}
	return Account{}, false
}

// Resource returns the resource with the given name in the given account.
func (c *Client) Resource(account, name string) (Resource, bool) {
	for _, r := range c.Resources {
		if r.Account == account && r.Name == name {
			return r, true
		}
	}
	return Resource{}, false
}

// ResourcesIn returns the resources of one account, in file order.
func (c *Client) ResourcesIn(account string) []Resource {
	var out []Resource
	for _, r := range c.Resources {
		if r.Account == account {
			out = append(out, r)
		}
	}
	return out
}
