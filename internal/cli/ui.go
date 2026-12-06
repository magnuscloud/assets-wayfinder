package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/magnuscloud/assets-wayfinder/internal/check"
	"github.com/magnuscloud/assets-wayfinder/internal/config"
	"github.com/magnuscloud/assets-wayfinder/internal/provider"
	"github.com/magnuscloud/assets-wayfinder/internal/provider/aws"
	"github.com/magnuscloud/assets-wayfinder/internal/ui"
)

func runUI(ctx context.Context, e Env, home string, args []string) int {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	fs.SetOutput(e.Stderr)
	port := fs.Int("port", ui.DefaultPort, "local port")
	noBrowser := fs.Bool("no-browser", false, "print the link instead of opening a browser")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *port < 1 || *port > 65535 {
		fmt.Fprintln(e.Stderr, "--port must be between 1 and 65535")
		return 2
	}
	token, err := ui.NewToken()
	if err != nil {
		fmt.Fprintln(e.Stderr, err)
		return 1
	}
	p := &aws.Provider{Home: home, Runner: e.Runner, Net: e.Net, Getenv: e.Getenv}
	srv := &ui.Server{
		Port:  *port,
		Token: token,
		Load: func() (*config.Set, error) {
			dir := filepath.Join(home, "clients")
			set, err := config.LoadDir(dir)
			if errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("no client files found; put your client's file in %s and reload", dir)
			}
			return set, err
		},
		Doctor: func(ctx context.Context, t provider.Target) *check.Report {
			return p.Doctor(ctx, t)
		},
		Favorites: &ui.Favorites{Path: filepath.Join(home, "favorites.json")},
		Version:   Version,
	}
	l, err := srv.Listen()
	if err != nil {
		fmt.Fprintln(e.Stderr, err)
		return 1
	}
	fmt.Fprintf(e.Stdout, "Wayfinder UI is running. Open this link (it works only in this session):\n\n  %s\n\nPress Ctrl+C to stop.\n", srv.URL())
	if !*noBrowser && e.OpenBrowser != nil {
		if err := e.OpenBrowser(srv.URL()); err != nil {
			fmt.Fprintf(e.Stderr, "Could not open a browser (%v). Open the link above yourself.\n", err)
		}
	}
	if err := srv.Serve(ctx, l); err != nil {
		fmt.Fprintln(e.Stderr, err)
		return 1
	}
	return 0
}
