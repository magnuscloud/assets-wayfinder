// Package aws is the AWS provider: SSM Session Manager for shells and port
// forwarding, IAM Identity Center or pasted STS credentials for sign-in, and
// EKS over a private endpoint.
package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/magnuscloud/assets-wayfinder/internal/awsenv"
	"github.com/magnuscloud/assets-wayfinder/internal/check"
	"github.com/magnuscloud/assets-wayfinder/internal/config"
	"github.com/magnuscloud/assets-wayfinder/internal/execx"
	"github.com/magnuscloud/assets-wayfinder/internal/provider"
)

// Provider is the AWS provider.
type Provider struct {
	// Home is the Wayfinder home folder holding the per-client AWS files.
	Home   string
	Runner execx.Runner
	Net    Net
	// Getenv reads the engineer's environment (proxy settings). Defaults to
	// os.Getenv.
	Getenv func(string) string
}

var _ provider.Provider = (*Provider)(nil)

// Name implements provider.Provider.
func (p *Provider) Name() string { return "aws" }

const (
	secTools   = "Local tools"
	secNetwork = "Private network path to AWS APIs"
	secSignIn  = "Sign-in"
)

// Doctor implements provider.Provider. Checks follow the connection path in
// order, so the first failure is usually the one to fix:
// local tools, then DNS and reachability of the AWS APIs, then sign-in,
// then each resource.
func (p *Provider) Doctor(ctx context.Context, t provider.Target) *check.Report {
	r := &check.Report{Client: t.Client.Client, Account: t.Account.Name}
	resources := t.Client.ResourcesIn(t.Account.Name)
	if t.Resource != nil {
		resources = []config.Resource{*t.Resource}
	}

	p.checkTools(ctx, r, resources)

	paths, err := awsenv.WriteConfig(p.Home, t.Client)
	if err != nil {
		r.Add(check.Result{Section: secTools, Name: "Wayfinder AWS config", Status: check.Fail,
			Detail: err.Error(), Hint: "Check that your user can write to " + p.Home})
		return r
	}
	env := awsenv.Env(paths, t.Account)

	p.checkEndpoints(ctx, r, t, resources)
	signedIn := p.checkSignIn(ctx, r, t, env)

	for _, res := range resources {
		p.checkResource(ctx, r, t, res, env, signedIn)
	}
	return r
}

var cliVersionRe = regexp.MustCompile(`aws-cli/(\d+)\.(\d+)\.(\d+)`)

func (p *Provider) checkTools(ctx context.Context, r *check.Report, resources []config.Resource) {
	if _, err := p.Runner.LookPath("aws"); err != nil {
		r.Add(check.Result{Section: secTools, Name: "AWS CLI", Status: check.Fail, Detail: "not found",
			Hint: "Install AWS CLI v2 (the MSI installer on Windows) and open a new terminal"})
	} else if out, err := p.Runner.Run(ctx, nil, "aws", "--version"); err != nil || out.ExitCode != 0 {
		r.Add(check.Result{Section: secTools, Name: "AWS CLI", Status: check.Fail, Detail: "found, but `aws --version` failed"})
	} else {
		m := cliVersionRe.FindStringSubmatch(string(out.Stdout) + string(out.Stderr))
		switch {
		case m == nil:
			r.Add(check.Result{Section: secTools, Name: "AWS CLI", Status: check.Warn, Detail: "could not read the version"})
		case m[1] != "2":
			r.Add(check.Result{Section: secTools, Name: "AWS CLI", Status: check.Fail, Detail: "version " + m[0][8:],
				Hint: "Wayfinder needs AWS CLI v2 for SSO sign-in"})
		default:
			r.Add(check.Result{Section: secTools, Name: "AWS CLI", Status: check.Pass, Detail: "version " + m[0][8:]})
		}
	}

	if _, err := p.Runner.LookPath("session-manager-plugin"); err != nil {
		r.Add(check.Result{Section: secTools, Name: "Session Manager plugin", Status: check.Fail, Detail: "not found",
			Hint: "Install the AWS Session Manager plugin; it is needed for shells and tunnels"})
	} else {
		r.Add(check.Result{Section: secTools, Name: "Session Manager plugin", Status: check.Pass, Detail: "installed"})
	}

	needsKube := false
	for _, res := range resources {
		needsKube = needsKube || res.Type == config.TypeEKS
	}
	if needsKube {
		if _, err := p.Runner.LookPath("kubectl"); err != nil {
			r.Add(check.Result{Section: secTools, Name: "kubectl", Status: check.Fail, Detail: "not found",
				Hint: "Install kubectl within one minor version of your clusters"})
		} else {
			r.Add(check.Result{Section: secTools, Name: "kubectl", Status: check.Pass, Detail: "installed"})
		}
	}
}

func (p *Provider) proxy() string {
	get := p.Getenv
	if get == nil {
		get = os.Getenv
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy"} {
		if v := get(k); v != "" {
			return v
		}
	}
	return ""
}

func (p *Provider) checkEndpoints(ctx context.Context, r *check.Report, t provider.Target, resources []config.Resource) {
	proxy := p.proxy()
	if proxy != "" {
		r.Add(check.Result{Section: secNetwork, Name: "HTTPS proxy", Status: check.Pass,
			Detail: "set; the AWS CLI sends API calls through " + redactProxy(proxy)})
	}

	region := t.Account.Region
	services := []string{"sts", "ssm", "ssmmessages", "ec2messages"}
	for _, res := range resources {
		if res.Type == config.TypeEKS {
			services = append(services, "eks")
			break
		}
	}
	for _, svc := range services {
		host := fmt.Sprintf("%s.%s.amazonaws.com", svc, region)
		p.checkHost(ctx, r, secNetwork, host, 443, proxy != "", proxy == "",
			"Ask the client's network team for a VPC interface endpoint for "+svc+
				" and DNS forwarding to it (Route 53 Resolver inbound endpoint), or a proxy that allows it")
	}

	if t.Client.Auth.Method == config.AuthSSO {
		sso := t.Client.Auth.SSO
		hosts := []string{
			fmt.Sprintf("oidc.%s.amazonaws.com", sso.Region),
			fmt.Sprintf("portal.sso.%s.amazonaws.com", sso.Region),
		}
		if u, err := url.Parse(sso.StartURL); err == nil {
			hosts = append([]string{u.Hostname()}, hosts...)
		}
		for _, h := range hosts {
			// SSO sign-in is browser-based and usually goes through the
			// client's proxy, so problems here are warnings, not failures.
			p.checkHost(ctx, r, secSignIn, h, 443, true, false,
				"SSO sign-in needs this host. If your browser reaches it through a proxy, set HTTPS_PROXY for the AWS CLI too")
		}
	}
}

// checkHost resolves host and opens a TCP connection to it. With soft set,
// failures are warnings (for example when a proxy will carry the traffic).
// With wantPrivate set, a public IP is a warning, because client networks
// allow no traffic over the internet.
func (p *Provider) checkHost(ctx context.Context, r *check.Report, section, host string, port int, soft, wantPrivate bool, hint string) {
	failStatus := check.Fail
	if soft {
		failStatus = check.Warn
	}
	ips, err := p.Net.LookupIP(ctx, host)
	if err != nil || len(ips) == 0 {
		r.Add(check.Result{Section: section, Name: host, Status: failStatus, Detail: "DNS lookup failed", Hint: hint})
		return
	}
	kind := "public IP"
	if allPrivate(ips) {
		kind = "private IP"
	}
	if err := p.Net.Dial(ctx, host, port); err != nil {
		r.Add(check.Result{Section: section, Name: host, Status: failStatus,
			Detail: fmt.Sprintf("resolves to %s %s, but port %d is not reachable", kind, ips[0], port),
			Hint:   "Check the route from your network and the security group on the endpoint"})
		return
	}
	if wantPrivate && kind == "public IP" {
		r.Add(check.Result{Section: section, Name: host, Status: check.Warn,
			Detail: fmt.Sprintf("reachable, but resolves to public IP %s", ips[0]),
			Hint:   "Traffic would leave the private network. " + hint})
		return
	}
	r.Add(check.Result{Section: section, Name: host, Status: check.Pass,
		Detail: fmt.Sprintf("%s %s, port %d reachable", kind, ips[0], port)})
}

type callerIdentity struct {
	Account string `json:"Account"`
	Arn     string `json:"Arn"`
}

func (p *Provider) checkSignIn(ctx context.Context, r *check.Report, t provider.Target, env []string) bool {
	login := fmt.Sprintf("Sign in with `wayfinder login %s`", t.Account.Name)
	out, err := p.Runner.Run(ctx, env, "aws", "sts", "get-caller-identity", "--output", "json")
	if err != nil {
		r.Add(check.Result{Section: secSignIn, Name: "Credentials", Status: check.Skip, Detail: "AWS CLI not available"})
		return false
	}
	if out.ExitCode != 0 {
		msg := strings.TrimSpace(string(out.Stderr))
		res := check.Result{Section: secSignIn, Name: "Credentials", Status: check.Fail, Detail: firstLine(msg)}
		switch {
		case containsAny(msg, "expired", "ExpiredToken"):
			res.Detail = "your session has expired"
			res.Hint = login
		case containsAny(msg, "Unable to locate credentials", "Error loading SSO Token", "not found or is invalid"):
			res.Detail = "not signed in"
			res.Hint = login
		case containsAny(msg, "Could not connect to the endpoint URL", "Connect timeout", "Max retries exceeded"):
			res.Hint = "STS is not reachable; see the network checks above"
		default:
			res.Hint = login
		}
		r.Add(res)
		return false
	}
	var id callerIdentity
	if err := json.Unmarshal(out.Stdout, &id); err != nil {
		r.Add(check.Result{Section: secSignIn, Name: "Credentials", Status: check.Warn, Detail: "could not read the STS response"})
		return true
	}
	if id.Account != t.Account.ID {
		r.Add(check.Result{Section: secSignIn, Name: "Credentials", Status: check.Fail,
			Detail: fmt.Sprintf("signed in to account %s, but %s is %s", id.Account, t.Account.Name, t.Account.ID),
			Hint:   "The credentials belong to a different account. " + login})
		return false
	}
	r.Add(check.Result{Section: secSignIn, Name: "Credentials", Status: check.Pass, Detail: "signed in as " + id.Arn})
	return true
}

func (p *Provider) checkResource(ctx context.Context, r *check.Report, t provider.Target, res config.Resource, env []string, signedIn bool) {
	section := fmt.Sprintf("%s %s", strings.ToUpper(res.Type), res.Name)
	needsSignIn := func(name string) bool {
		if !signedIn {
			r.Add(check.Result{Section: section, Name: name, Status: check.Skip, Detail: "needs a working sign-in"})
		}
		return signedIn
	}

	switch res.Type {
	case config.TypeEC2:
		if needsSignIn("SSM agent") {
			p.checkManaged(ctx, r, section, "SSM agent on "+res.InstanceID, res.InstanceID, env)
		}

	case config.TypeRDS:
		if res.EffectiveMode() == config.ModeSSMForward {
			if needsSignIn("Tunnel instance") {
				p.checkManaged(ctx, r, section, "Tunnel instance "+res.Via, res.Via, env)
			}
			r.Add(check.Result{Section: section, Name: "Database port", Status: check.Skip,
				Detail: "reached through the tunnel instance; checked when the tunnel opens"})
			return
		}
		p.checkHost(ctx, r, section, res.Endpoint, res.Port, false, true,
			"Ask the client's network team for DNS forwarding to the VPC and a route from your network, or use mode ssm-forward")

	case config.TypeEKS:
		endpoint, private, public := res.Endpoint, true, false
		if needsSignIn("Cluster lookup") {
			if ep, priv, pub, ok := p.describeCluster(ctx, r, section, res, env); ok {
				endpoint, private, public = ep, priv, pub
			}
		}
		if !private {
			r.Add(check.Result{Section: section, Name: "Private endpoint", Status: check.Fail,
				Detail: "private endpoint access is turned off for this cluster",
				Hint:   "Ask the cluster owner to enable endpointPrivateAccess"})
		} else if public && signedIn {
			r.Add(check.Result{Section: section, Name: "Public endpoint", Status: check.Warn,
				Detail: "the cluster also has a public endpoint; Wayfinder still uses the private one"})
		}
		if res.EffectiveMode() == config.ModeSSMForward {
			if needsSignIn("Tunnel instance") {
				p.checkManaged(ctx, r, section, "Tunnel instance "+res.Via, res.Via, env)
			}
			return
		}
		if endpoint == "" {
			r.Add(check.Result{Section: section, Name: "API server", Status: check.Skip,
				Detail: "endpoint unknown until sign-in works (or set endpoint in the client file)"})
			return
		}
		p.checkHost(ctx, r, section, endpoint, 443, false, true,
			"Ask for DNS forwarding to the VPC, a route from your network, and port 443 from your range in the cluster security group, or use mode ssm-forward")
	}
}

type instanceInfo struct {
	InstanceInformationList []struct {
		InstanceID   string `json:"InstanceId"`
		PingStatus   string `json:"PingStatus"`
		AgentVersion string `json:"AgentVersion"`
	} `json:"InstanceInformationList"`
}

func (p *Provider) checkManaged(ctx context.Context, r *check.Report, section, name, instanceID string, env []string) {
	out, err := p.Runner.Run(ctx, env, "aws", "ssm", "describe-instance-information",
		"--filters", "Key=InstanceIds,Values="+instanceID, "--output", "json")
	if err != nil || out.ExitCode != 0 {
		res := check.Result{Section: section, Name: name, Status: check.Fail, Detail: "could not query SSM"}
		if out.ExitCode != 0 {
			res.Detail = firstLine(strings.TrimSpace(string(out.Stderr)))
			if containsAny(res.Detail, "AccessDenied", "not authorized") {
				res.Hint = "Your role needs ssm:DescribeInstanceInformation"
			}
		}
		r.Add(res)
		return
	}
	var info instanceInfo
	if err := json.Unmarshal(out.Stdout, &info); err != nil {
		r.Add(check.Result{Section: section, Name: name, Status: check.Warn, Detail: "could not read the SSM response"})
		return
	}
	if len(info.InstanceInformationList) == 0 {
		r.Add(check.Result{Section: section, Name: name, Status: check.Fail, Detail: "not registered with Systems Manager",
			Hint: "Check the instance is running, has the SSM agent, an instance profile with AmazonSSMManagedInstanceCore, " +
				"and can reach the ssm, ssmmessages and ec2messages endpoints from its subnet"})
		return
	}
	ii := info.InstanceInformationList[0]
	if ii.PingStatus != "Online" {
		r.Add(check.Result{Section: section, Name: name, Status: check.Fail, Detail: "SSM agent status is " + ii.PingStatus,
			Hint: "The agent has lost contact. Check the instance is running and its route to the SSM endpoints"})
		return
	}
	r.Add(check.Result{Section: section, Name: name, Status: check.Pass, Detail: "online, agent " + ii.AgentVersion})
}

type clusterInfo struct {
	Cluster struct {
		Endpoint           string `json:"endpoint"`
		Status             string `json:"status"`
		Version            string `json:"version"`
		ResourcesVpcConfig struct {
			EndpointPrivateAccess bool `json:"endpointPrivateAccess"`
			EndpointPublicAccess  bool `json:"endpointPublicAccess"`
		} `json:"resourcesVpcConfig"`
	} `json:"cluster"`
}

func (p *Provider) describeCluster(ctx context.Context, r *check.Report, section string, res config.Resource, env []string) (endpoint string, private, public, ok bool) {
	out, err := p.Runner.Run(ctx, env, "aws", "eks", "describe-cluster", "--name", res.Cluster, "--output", "json")
	if err != nil || out.ExitCode != 0 {
		detail := "could not describe the cluster"
		if out.ExitCode != 0 {
			detail = firstLine(strings.TrimSpace(string(out.Stderr)))
		}
		r.Add(check.Result{Section: section, Name: "Cluster lookup", Status: check.Fail, Detail: detail,
			Hint: "Check the cluster name and region, and that your role has eks:DescribeCluster"})
		return "", true, false, false
	}
	var ci clusterInfo
	if err := json.Unmarshal(out.Stdout, &ci); err != nil {
		r.Add(check.Result{Section: section, Name: "Cluster lookup", Status: check.Warn, Detail: "could not read the EKS response"})
		return "", true, false, false
	}
	c := ci.Cluster
	status := check.Pass
	if c.Status != "ACTIVE" {
		status = check.Warn
	}
	r.Add(check.Result{Section: section, Name: "Cluster lookup", Status: status,
		Detail: fmt.Sprintf("%s, Kubernetes %s", c.Status, c.Version)})
	host := strings.TrimPrefix(c.Endpoint, "https://")
	if res.Endpoint != "" {
		host = res.Endpoint
	}
	return host, c.ResourcesVpcConfig.EndpointPrivateAccess, c.ResourcesVpcConfig.EndpointPublicAccess, true
}

func allPrivate(ips []net.IP) bool {
	for _, ip := range ips {
		if !ip.IsPrivate() {
			return false
		}
	}
	return true
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

// redactProxy drops any user:password from a proxy URL before printing it.
func redactProxy(v string) string {
	u, err := url.Parse(v)
	if err != nil || u.Host == "" {
		return "the configured proxy"
	}
	u.User = nil
	return u.Scheme + "://" + u.Host
}
