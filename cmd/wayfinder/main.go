// Command wayfinder gives engineers private, keyless access to client cloud
// resources (EC2, RDS, EKS) using the cloud's own tools.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/magnuscloud/assets-wayfinder/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Run(ctx, cli.DefaultEnv(), os.Args[1:])
	stop()
	os.Exit(code)
}
