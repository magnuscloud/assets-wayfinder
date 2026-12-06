// Package provider defines what every cloud provider implements. AWS is the
// first implementation; Azure (Bastion) and GCP (IAP) plug in behind the same
// interface, so the CLI and the local UI stay cloud-neutral.
package provider

import (
	"context"

	"github.com/magnuscloud/assets-wayfinder/internal/check"
	"github.com/magnuscloud/assets-wayfinder/internal/config"
)

// Target is what a command acts on: an account, and optionally one resource.
type Target struct {
	Client   *config.Client
	Account  config.Account
	Resource *config.Resource
}

// Provider is implemented once per cloud.
//
// Only Doctor exists today. The next steps add, in this order:
//
//	Login(ctx, Target) error                 // org SSO or pasted STS credentials
//	Shell(ctx, Target) error                 // interactive shell, no inbound ports
//	Tunnel(ctx, Target) (Tunnel, error)      // port-forward to a private host
//	Kube(ctx, Target) (KubeContext, error)   // isolated kubeconfig
type Provider interface {
	// Name is the provider's short name, such as "aws".
	Name() string
	// Doctor checks every step of the connection path for the target and
	// says which step is broken.
	Doctor(ctx context.Context, t Target) *check.Report
}
