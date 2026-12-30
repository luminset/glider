package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/nadoo/glider/dns"
	"github.com/nadoo/glider/netset"
	"github.com/nadoo/glider/pkg/log"
	"github.com/nadoo/glider/proxy"
	"github.com/nadoo/glider/rule"
	"github.com/nadoo/glider/service"
)

var (
	version = "0.17.0"
	config  = parseConfig()
)

// versionLine renders the one-line startup banner. It uses log.Printf rather
// than log.F so every run identifies its build even with -verbose off; custom
// builds inject the suffix via -ldflags "-X main.version=0.17.0-NOHAFIXn".
func versionLine() string {
	suffix := ""
	if bi, ok := debug.ReadBuildInfo(); ok {
		var rev, modified string
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				modified = s.Value
			}
		}
		if rev != "" {
			if len(rev) > 12 {
				rev = rev[:12]
			}
			suffix += " commit=" + rev
		}
		if modified == "true" {
			suffix += " dirty"
		}
	}
	return fmt.Sprintf("glider %s (%s/%s, %s%s)", version, runtime.GOOS, runtime.GOARCH, runtime.Version(), suffix)
}

func main() {
	log.Printf("[startup] %s", versionLine())

	// global rule proxy
	pxy := rule.NewProxy(config.Forwards, &config.Strategy, config.rules)

	// ipset and nftables set manager (Linux only; build tags exclude the
	// backend elsewhere, so decide on the platform before calling NewManager).
	var netsetM *netset.Manager
	if netset.Supported() {
		var err error
		netsetM, err = netset.NewManager(config.rules)
		if err != nil {
			log.Printf("[netset] create manager error: %s", err)
		}
	} else if netset.HasSetConfig(config.rules) {
		log.F("[netset] ipset/nftset rules are Linux-only and ignored on %s", runtime.GOOS)
	}
	if netsetM != nil {
		defer func() {
			if err := netsetM.Close(); err != nil {
				log.Printf("[netset] close error: %s", err)
			}
		}()
	}

	// check and setup dns server
	if config.DNS != "" {
		d, err := dns.NewServer(config.DNS, pxy, &config.DNSConfig)
		if err != nil {
			log.Fatal(err)
		}

		// rules
		for _, r := range config.rules {
			if len(r.DNSServers) > 0 {
				for _, domain := range r.Domain {
					d.SetServers(domain, r.DNSServers)
				}
			}
		}

		// add a handler to update proxy rules when a domain resolved
		d.AddHandler(pxy.AddDomainIP)
		if netsetM != nil {
			d.AddHandler(netsetM.AddDomainIP)
		}

		d.Start()

		// custom resolver
		net.DefaultResolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: time.Second * 3}
				return d.DialContext(ctx, "udp", config.DNS)
			},
		}
	}

	for _, r := range config.rules {
		r.IP, r.CIDR, r.Domain = nil, nil, nil
	}

	// enable checkers
	pxy.Check()

	// run proxy servers
	for _, listen := range config.Listens {
		local, err := proxy.ServerFromURL(listen, pxy)
		if err != nil {
			log.Fatal(err)
		}
		// Label must not include the listen URL: it can carry proxy credentials.
		go proxy.ServeLoop("listener", func() { local.ListenAndServe() })
	}

	// run services
	for _, s := range config.Services {
		service, err := service.New(s)
		if err != nil {
			log.Fatal(err)
		}
		go proxy.ServeLoop("service", func() { service.Run() })
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
}
