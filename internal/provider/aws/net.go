package aws

import (
	"context"
	"net"
	"strconv"
	"time"
)

// Net is the network access doctor needs. Tests replace it.
type Net interface {
	LookupIP(ctx context.Context, host string) ([]net.IP, error)
	Dial(ctx context.Context, host string, port int) error
}

// SystemNet uses the operating system's resolver and TCP stack, so results
// match what the AWS CLI and kubectl will see.
type SystemNet struct {
	Timeout time.Duration
}

// LookupIP implements Net.
func (n SystemNet) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(ctx, n.timeout())
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// Dial implements Net.
func (n SystemNet) Dial(ctx context.Context, host string, port int) error {
	d := net.Dialer{Timeout: n.timeout()}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	return c.Close()
}

func (n SystemNet) timeout() time.Duration {
	if n.Timeout > 0 {
		return n.Timeout
	}
	return 4 * time.Second
}
