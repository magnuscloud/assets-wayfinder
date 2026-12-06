// Package cli implements the wayfinder command line.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/magnuscloud/assets-wayfinder/internal/config"
	"github.com/magnuscloud/assets-wayfinder/internal/execx"
	"github.com/magnuscloud/assets-wayfinder/internal/provider"
	"github.com/magnuscloud/assets-wayfinder/internal/provider/aws"
)

// Version is set at build time with -ldflags "-X ...cli.Version=v0.1.0".
var Version = "dev"

// Env is everything the CLI touches outside itself, so tests can replace it.
type Env struct {
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	HomeDir        func() (string, error)
	Runner         execx.Runner
	Net            aws.Net
	// OpenBrowser opens the UI. Nil means print the link only.
	OpenBrowser func(url string) error
}

// DefaultEnv uses the real process environment.
func DefaultEnv() Env {
	return Env{
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
		Getenv:      os.Getenv,
		HomeDir:     os.UserHomeDir,
		Runner:      execx.OS{},
		Net:         aws.SystemNet{},
		OpenBrowser: openBrowser,
	}
}

const usage = `Wayfinder: private, keyless access to client cloud resources.

Usage:
  wayfinder <command> [arguments]

Commands:
  list [account]               Show accounts and resources from your client files
  doctor <account> [resource]  Check every step of the connection path
  ui [--port 9000] [--no-browser]
                               Start the local web UI on 127.0.0.1
  validate <file>...           Check client files (for platform teams)
  version                      Print the version

Coming next: login, ssh, db, kube.

Global flags (before the command):
  --home <dir>   Wayfinder folder (default: %%WAYFINDER_HOME%% or ~/.wayfinder)

Client files go in <home>/clients/*.yaml. See examples/acme.yaml.
`

// Run executes the command line and returns the process exit code.
func Run(ctx context.Context, e Env, args []string) int {
	global := flag.NewFlagSet("wayfinder", flag.ContinueOnError)
	global.SetOutput(e.Stderr)
	global.Usage = func() { fmt.Fprint(e.Stderr, usage) }
	home := global.String("home", "", "Wayfinder folder")
	if err := global.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	rest := global.Args()
	if len(rest) == 0 {
		fmt.Fprint(e.Stderr, usage)
		return 2
	}

	cmd, cmdArgs := rest[0], rest[1:]
	switch cmd {
	case "version", "--version":
		fmt.Fprintf(e.Stdout, "wayfinder %s\n", Version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(e.Stdout, usage)
		return 0
	case "validate":
		return runValidate(e, cmdArgs)
	case "list":
		return withHome(e, *home, func(h string) int { return runList(e, h, cmdArgs) })
	case "doctor":
		return withHome(e, *home, func(h string) int { return runDoctor(ctx, e, h, cmdArgs) })
	case "ui":
		return withHome(e, *home, func(h string) int { return runUI(ctx, e, h, cmdArgs) })
	case "login", "ssh", "db", "kube":
		fmt.Fprintf(e.Stderr, "wayfinder %s is not available yet. It is planned for the next release.\n", cmd)
		return 2
	default:
		fmt.Fprintf(e.Stderr, "unknown command %q\n\n", cmd)
		fmt.Fprint(e.Stderr, usage)
		return 2
	}
}

// ResolveHome picks the Wayfinder folder: the flag, then WAYFINDER_HOME, then
// ~/.wayfinder.
func ResolveHome(e Env, flagValue string) (string, error) {
	if flagValue != "" {
		return filepath.Abs(flagValue)
	}
	if v := e.Getenv("WAYFINDER_HOME"); v != "" {
		return filepath.Abs(v)
	}
	h, err := e.HomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot find your home folder: %w", err)
	}
	return filepath.Join(h, ".wayfinder"), nil
}

func withHome(e Env, flagValue string, f func(home string) int) int {
	h, err := ResolveHome(e, flagValue)
	if err != nil {
		fmt.Fprintln(e.Stderr, err)
		return 1
	}
	return f(h)
}

func loadClients(e Env, home string) (*config.Set, bool) {
	dir := filepath.Join(home, "clients")
	set, err := config.LoadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(e.Stderr, "No client files found. Put your client's file in %s\n", dir)
		return nil, false
	}
	if err != nil {
		fmt.Fprintln(e.Stderr, err)
		return nil, false
	}
	if len(set.Clients) == 0 {
		fmt.Fprintf(e.Stderr, "No client files found. Put your client's file in %s\n", dir)
		return nil, false
	}
	return set, true
}

func runValidate(e Env, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(e.Stderr, "usage: wayfinder validate <file>...")
		return 2
	}
	code := 0
	for _, f := range args {
		c, err := config.LoadFile(f)
		if err != nil {
			fmt.Fprintln(e.Stderr, err)
			code = 1
			continue
		}
		fmt.Fprintf(e.Stdout, "%s: OK (client %s, %d accounts, %d resources)\n", f, c.Client, len(c.Accounts), len(c.Resources))
	}
	return code
}

func runList(e Env, home string, args []string) int {
	set, ok := loadClients(e, home)
	if !ok {
		return 1
	}
	if len(args) > 1 {
		fmt.Fprintln(e.Stderr, "usage: wayfinder list [account]")
		return 2
	}
	for _, c := range set.Clients {
		for _, a := range c.Accounts {
			if len(args) == 1 && a.Name != args[0] {
				continue
			}
			env := a.Env
			if a.IsProd() {
				env = "PROD"
			}
			fmt.Fprintf(e.Stdout, "%s  (client %s, %s, %s, %s)\n", a.Name, c.Client, a.ID, a.Region, env)
			byType := map[string][]config.Resource{}
			for _, r := range c.ResourcesIn(a.Name) {
				byType[r.Type] = append(byType[r.Type], r)
			}
			types := make([]string, 0, len(byType))
			for t := range byType {
				types = append(types, t)
			}
			sort.Strings(types)
			for _, t := range types {
				fmt.Fprintf(e.Stdout, "  %s\n", strings.ToUpper(t))
				for _, r := range byType[t] {
					fmt.Fprintf(e.Stdout, "    %-24s %s\n", r.Name, describe(r))
				}
			}
			fmt.Fprintln(e.Stdout)
		}
	}
	if len(args) == 1 {
		if _, _, err := set.FindAccount(args[0]); err != nil {
			fmt.Fprintln(e.Stderr, err)
			return 1
		}
	}
	return 0
}

func describe(r config.Resource) string {
	var parts []string
	switch r.Type {
	case config.TypeEC2:
		parts = append(parts, r.InstanceID)
	case config.TypeRDS:
		parts = append(parts, fmt.Sprintf("%s:%d", r.Endpoint, r.Port), r.EffectiveMode())
	case config.TypeEKS:
		parts = append(parts, "cluster "+r.Cluster, r.EffectiveMode())
	}
	if r.Group != "" {
		parts = append(parts, "group: "+r.Group)
	}
	return strings.Join(parts, ", ")
}

func runDoctor(ctx context.Context, e Env, home string, args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(e.Stderr)
	asJSON := fs.Bool("json", false, "print results as JSON")
	if err := fs.Parse(reorderFlags(args)); err != nil {
		return 2
	}
	pos := fs.Args()
	if len(pos) < 1 || len(pos) > 2 {
		fmt.Fprintln(e.Stderr, "usage: wayfinder doctor [--json] <account> [resource]")
		return 2
	}
	set, ok := loadClients(e, home)
	if !ok {
		return 1
	}
	client, account, err := set.FindAccount(pos[0])
	if err != nil {
		fmt.Fprintln(e.Stderr, err)
		return 1
	}
	target := provider.Target{Client: client, Account: account}
	if len(pos) == 2 {
		res, ok := client.Resource(account.Name, pos[1])
		if !ok {
			fmt.Fprintf(e.Stderr, "no resource named %q in account %s\n", pos[1], account.Name)
			return 1
		}
		target.Resource = &res
	}

	p := &aws.Provider{Home: home, Runner: e.Runner, Net: e.Net, Getenv: e.Getenv}
	report := p.Doctor(ctx, target)
	if *asJSON {
		if err := report.WriteJSON(e.Stdout); err != nil {
			fmt.Fprintln(e.Stderr, err)
			return 1
		}
	} else {
		report.WriteText(e.Stdout)
	}
	if !report.OK() {
		return 1
	}
	return 0
}

// reorderFlags moves flags ahead of positional arguments, so both
// "doctor --json acme-prod" and "doctor acme-prod --json" work.
func reorderFlags(args []string) []string {
	var flags, pos []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}
