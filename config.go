package main

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"time"

	"github.com/nadoo/conflag"

	"github.com/nadoo/glider/dns"
	"github.com/nadoo/glider/pkg/log"
	"github.com/nadoo/glider/proxy"
	"github.com/nadoo/glider/proxy/http"
	"github.com/nadoo/glider/rule"
)

var flag = conflag.New()

// Config is global config struct.
type Config struct {
	Verbose    bool
	LogFlags   int
	TCPBufSize int
	UDPBufSize int
	HeaderLog  string
	ErrorPage  string

	// privoxy custom-domain passthrough (independent, off by default)
	PrivoxyCompat  string
	PrivoxyAddr    string
	PrivoxyDomains []string
	PrivoxyTimeout int

	Listens []string

	Forwards []string
	Strategy rule.Strategy

	RuleFiles []string
	RulesDir  string

	DNS       string
	DNSConfig dns.Config

	rules []*rule.Config

	Services []string
}

func parseConfig() *Config {
	conf := &Config{}

	flag.SetOutput(os.Stdout)

	scheme := flag.String("scheme", "", "show help message of proxy scheme, use 'all' to see all schemes")
	example := flag.Bool("example", false, "show usage examples")
	showVersion := flag.Bool("version", false, "print version and exit")

	flag.BoolVar(&conf.Verbose, "verbose", false, "verbose mode")
	flag.IntVar(&conf.LogFlags, "logflags", 19, "do not change it if you do not know what it is, ref: https://pkg.go.dev/log#pkg-constants")
	flag.StringVar(&conf.HeaderLog, "headerlog", "off", "print http request/response headers in verbose mode: off|request|response|all (can also be set in glider.conf as headerlog=xxx)")
	flag.StringVar(&conf.ErrorPage, "errorpage", "off", "send styled html error pages (Frutiger Aero) on http proxy errors: off|on (can also be set in glider.conf as errorpage=on)")
	flag.StringVar(&conf.PrivoxyCompat, "privoxycompat", "off", "privoxy custom-domain compatibility: off|on. When on, requests can be sent to privoxy in proxy form (absolute URI, no CONNECT) so privoxy's own actions (e.g. a +redirect on a custom .da domain) apply. Two routing modes: (a) rule file, recommended: forward=privoxy://HOST:PORT + domain=da; (b) global passthrough: also set -privoxyaddr and -privoxydomain")
	flag.StringVar(&conf.PrivoxyAddr, "privoxyaddr", "", "privoxy address for the GLOBAL passthrough mode of -privoxycompat, format: host:port (an http:// prefix is accepted), e.g. 127.0.0.1:8118. Not needed when you route with forward=privoxy:// in a rule file")
	flag.StringSliceUniqVar(&conf.PrivoxyDomains, "privoxydomain", nil, "domain suffix routed to privoxy in the GLOBAL passthrough mode of -privoxycompat, e.g. da (matches da and *.da), can be specified multiple times. Leave empty when you route with forward=privoxy:// in a rule file")
	flag.IntVar(&conf.PrivoxyTimeout, "privoxytimeout", 10, "timeout(seconds) for connecting to privoxy in the global passthrough mode")
	flag.IntVar(&conf.TCPBufSize, "tcpbufsize", 32768, "tcp buffer size in Bytes")
	flag.IntVar(&conf.UDPBufSize, "udpbufsize", 2048, "udp buffer size in Bytes")
	flag.StringSliceUniqVar(&conf.Listens, "listen", nil, "listen url, see the URL section below")

	flag.StringSliceVar(&conf.Forwards, "forward", nil, "forward url, see the URL section below")
	flag.StringVar(&conf.Strategy.Strategy, "strategy", "rr", `rr: Round Robin mode
ha: High Availability mode
lha: Latency based High Availability mode
dh: Destination Hashing mode`)
	flag.StringVar(&conf.Strategy.Check, "check", "http://www.msftconnecttest.com/connecttest.txt#expect=200",
		`check=tcp[://HOST:PORT]: tcp port connect check
check=http://HOST[:PORT][/URI][#expect=REGEX_MATCH_IN_RESP_LINE]
check=https://HOST[:PORT][/URI][#expect=REGEX_MATCH_IN_RESP_LINE]
check=file://SCRIPT_PATH: run a check script, healthy when exitcode=0, env vars: FORWARDER_ADDR,FORWARDER_URL
check=disable: disable health check`)
	flag.StringVar(&conf.Strategy.FamilyRoute, "familyroute", "off",
		"EXPERIMENTAL: family-aware routing and per-family probing, off|on (default off). check4/check6/check4udp/check6udp are ignored until this is explicitly on")
	flag.StringVar(&conf.Strategy.FamilyFailFast, "familyfailfast", "off",
		"EXPERIMENTAL (requires familyroute=on and at least one check* key): learn family failures from real connections and answer a known-unusable family immediately so clients fall back to IPv4, off|on (default off)")
	flag.StringVar(&conf.Strategy.Check4, "check4", "",
		"EXPERIMENTAL (requires familyroute=on): IPv4 TCP capability check, e.g. tcp://1.1.1.1:443. Empty means IPv4 is never probed; a domain check is not reused because it can resolve AAAA")
	flag.StringVar(&conf.Strategy.Check6, "check6", "",
		"EXPERIMENTAL (requires familyroute=on): IPv6 TCP capability check, e.g. tcp://[2606:4700:4700::1111]:443. Empty means IPv6 is never probed")
	flag.StringVar(&conf.Strategy.Check4UDP, "check4udp", "",
		"EXPERIMENTAL (requires familyroute=on): IPv4 UDP capability check, HOST[:PORT] or udp://HOST[:PORT] of a UDP service that answers, port defaults to 53")
	flag.StringVar(&conf.Strategy.Check6UDP, "check6udp", "",
		"EXPERIMENTAL (requires familyroute=on): IPv6 UDP capability check, HOST[:PORT] or udp://HOST[:PORT] of a UDP service that answers, port defaults to 53")
	flag.IntVar(&conf.Strategy.CheckInterval, "checkinterval", 30, "fowarder check interval(seconds)")
	flag.IntVar(&conf.Strategy.CheckTimeout, "checktimeout", 10, "fowarder check timeout(seconds)")
	flag.IntVar(&conf.Strategy.CheckTolerance, "checktolerance", 0, "fowarder check tolerance(ms), switch only when new_latency < old_latency - tolerance, only used in lha mode")
	flag.IntVar(&conf.Strategy.CheckLatencySamples, "checklatencysamples", 10, "use the average latency of the latest N checks")
	flag.BoolVar(&conf.Strategy.CheckDisabledOnly, "checkdisabledonly", false, "check disabled fowarders only")
	flag.IntVar(&conf.Strategy.MaxFailures, "maxfailures", 10, "max failures to change forwarder status to disabled")
	flag.IntVar(&conf.Strategy.DialTimeout, "dialtimeout", 3, "dial timeout(seconds)")
	flag.IntVar(&conf.Strategy.RelayTimeout, "relaytimeout", 0, "relay timeout(seconds)")
	flag.StringVar(&conf.Strategy.IntFace, "interface", "", "source ip or source interface")

	flag.StringSliceUniqVar(&conf.RuleFiles, "rulefile", nil, "rule file path")
	flag.StringVar(&conf.RulesDir, "rules-dir", "", "rule file folder")

	// dns configs
	flag.StringVar(&conf.DNS, "dns", "", "local dns server listen address")
	flag.StringSliceUniqVar(&conf.DNSConfig.Servers, "dnsserver", []string{"8.8.8.8:53"}, "remote dns server address")
	flag.BoolVar(&conf.DNSConfig.AlwaysTCP, "dnsalwaystcp", false, "always use tcp to query upstream dns servers no matter there is a forwarder or not")
	flag.IntVar(&conf.DNSConfig.Timeout, "dnstimeout", 3, "timeout value used in multiple dnsservers switch(seconds)")
	flag.IntVar(&conf.DNSConfig.MaxTTL, "dnsmaxttl", 1800, "maximum TTL value for entries in the CACHE(seconds)")
	flag.IntVar(&conf.DNSConfig.MinTTL, "dnsminttl", 0, "minimum TTL value for entries in the CACHE(seconds)")
	flag.IntVar(&conf.DNSConfig.CacheSize, "dnscachesize", 4096, "max number of dns response in CACHE")
	flag.BoolVar(&conf.DNSConfig.CacheLog, "dnscachelog", false, "show query log of dns cache")
	flag.BoolVar(&conf.DNSConfig.NoAAAA, "dnsnoaaaa", false, "disable AAAA query")
	flag.StringSliceUniqVar(&conf.DNSConfig.Records, "dnsrecord", nil, "custom dns record, format: domain/ip")

	// service configs
	flag.StringSliceUniqVar(&conf.Services, "service", nil, "run specified services, format: SERVICE_NAME[,SERVICE_CONFIG]")

	flag.Usage = usage
	if err := flag.Parse(); err != nil {
		// flag.Usage()
		fmt.Fprintf(os.Stderr, "ERROR: %s\n", err)
		os.Exit(-1)
	}

	if *scheme != "" {
		fmt.Fprint(flag.Output(), proxy.Usage(*scheme))
		os.Exit(0)
	}

	if *example {
		fmt.Fprint(flag.Output(), examples)
		os.Exit(0)
	}

	if *showVersion {
		fmt.Fprintln(flag.Output(), "glider "+version)
		os.Exit(0)
	}

	// setup logger
	log.Set(conf.Verbose, conf.LogFlags)
	http.SetHeaderLogMode(conf.HeaderLog)
	http.SetErrorPageMode(conf.ErrorPage)
	http.SetPrivoxyCompat(conf.PrivoxyCompat, conf.PrivoxyAddr, conf.PrivoxyDomains,
		time.Duration(conf.PrivoxyTimeout)*time.Second)
	http.Version = version

	if len(conf.Listens) == 0 && conf.DNS == "" && len(conf.Services) == 0 {
		// flag.Usage()
		fmt.Fprintf(os.Stderr, "ERROR: listen url must be specified.\n")
		os.Exit(-1)
	}

	// tcpbufsize
	if conf.TCPBufSize > 0 {
		proxy.TCPBufSize = conf.TCPBufSize
	}

	// udpbufsize
	if conf.UDPBufSize > 0 {
		proxy.UDPBufSize = conf.UDPBufSize
	}

	loadRules(conf)
	return conf
}

// isAbsPath reports whether p is absolute in either the native (OS-specific)
// sense or the POSIX sense.
//
// glider configs are written on many platforms and are often copied between
// them, so both spellings have to be honoured. path.IsAbs alone does not
// recognise a Windows path at all: "D:\rules" and "\\server\share\rules" are
// not absolute to it, so such a value used to be joined onto the config
// directory ("D:\conf\D:\rules") and silently resolved to nothing. Conversely
// filepath.IsAbs alone does not recognise a POSIX-looking "/etc/glider/rules"
// on Windows, which would break configs written for a unix deployment.
func isAbsPath(p string) bool {
	return filepath.IsAbs(p) || path.IsAbs(p)
}

// resolveConfPath returns p unchanged when it is absolute, otherwise p resolved
// against the directory of the config file.
func resolveConfPath(p string) string {
	if isAbsPath(p) {
		return p
	}
	return filepath.Join(flag.ConfDir(), p)
}

func loadRules(conf *Config) {
	// rulefiles
	for _, ruleFile := range conf.RuleFiles {
		ruleFile = resolveConfPath(ruleFile)

		rule, err := rule.NewConfFromFile(ruleFile)
		if err != nil {
			log.Fatal(err)
		}

		conf.rules = append(conf.rules, rule)
	}

	if conf.RulesDir != "" {
		conf.RulesDir = resolveConfPath(conf.RulesDir)

		// The error must never be dropped: a mistyped or Windows-absolute
		// rules-dir used to resolve to a nonexistent folder, load zero rules and
		// leave every request on the default forwarder with no hint why.
		//
		// It is fatal rather than noisy-but-tolerated: continuing with no rule
		// loaded silently sends traffic that was meant to be routed through a
		// rule to the default forwarder (which may well be DIRECT), and a single
		// log line is far too easy to miss on a proxy that looks healthy.
		ruleFolderFiles, err := rule.ListDir(conf.RulesDir, ".rule")
		if err != nil {
			log.Fatalf("[rule] can not read rules-dir %q: %v", conf.RulesDir, err)
		}
		if len(ruleFolderFiles) == 0 {
			log.Printf("[rule] WARNING: rules-dir %q contains no *.rule file, no rule is loaded", conf.RulesDir)
		}

		for _, ruleFile := range ruleFolderFiles {
			rule, err := rule.NewConfFromFile(ruleFile)
			if err != nil {
				log.Fatal(err)
			}
			conf.rules = append(conf.rules, rule)
		}
	}
}

func usage() {
	fmt.Fprint(flag.Output(), usage1)
	flag.PrintDefaults()
	fmt.Fprintf(flag.Output(), usage2, proxy.ServerSchemes(), proxy.DialerSchemes(), version)
}

var usage1 = `
Usage: glider [-listen URL]... [-forward URL]... [OPTION]...

  e.g. glider -config /etc/glider/glider.conf
       glider -listen :8443 -forward socks5://serverA:1080 -forward socks5://serverB:1080 -verbose

OPTION:
`

var usage2 = `
URL:
   proxy: SCHEME://[USER:PASS@][HOST]:PORT
   chain: proxy,proxy[,proxy]...

    e.g. -listen socks5://:1080
         -listen tls://:443?cert=crtFilePath&key=keyFilePath,http://    (protocol chain)

    e.g. -forward socks5://server:1080
         -forward tls://server.com:443,http://                          (protocol chain)
         -forward socks5://serverA:1080,socks5://serverB:1080           (proxy chain)

SCHEME:
   listen : %s
   forward: %s

   Note: use 'glider -scheme all' or 'glider -scheme SCHEME' to see help info for the scheme.

--
Forwarder Options: FORWARD_URL#OPTIONS
   priority : the priority of that forwarder, the larger the higher, default: 0
   interface: the local interface or ip address used to connect remote server.

   e.g. -forward socks5://server:1080#priority=100
        -forward socks5://server:1080#interface=eth0
        -forward socks5://server:1080#priority=100&interface=192.168.1.99

Services:
   dhcpd: service=dhcpd,INTERFACE,START_IP,END_IP,LEASE_MINUTES[,MAC=IP,MAC=IP...]
          service=dhcpd-failover,INTERFACE,START_IP,END_IP,LEASE_MINUTES[,MAC=IP,MAC=IP...]
     e.g. service=dhcpd,eth1,192.168.1.100,192.168.1.199,720

--
Help:
   glider -help
   glider -scheme all
   glider -example

see README.md and glider.conf.example for more details.
--
glider %s, https://github.com/nadoo/glider (glider.proxy@gmail.com)
`

var examples = `
Examples:
  glider -config glider.conf
    -run glider with specified config file.
  
  glider -listen :8443 -verbose
    -listen on :8443, serve as http/socks5 proxy on the same port, in verbose mode.

  glider -listen socks5://:1080 -listen http://:8080 -verbose
    -multiple listeners: listen on :1080 as socks5 proxy server, and on :8080 as http proxy server.
  
  glider -listen :8443 -forward direct://#interface=eth0 -forward direct://#interface=eth1
    -multiple forwarders: listen on 8443 and forward requests via interface eth0 and eth1 in round robin mode.
  
  glider -listen tls://:443?cert=crtFilePath&key=keyFilePath,http:// -verbose
    -protocol chain: listen on :443 as a https(http over tls) proxy server.
  
  glider -listen http://:8080 -forward socks5://serverA:1080,socks5://serverB:1080
    -proxy chain: listen on :8080 as a http proxy server, forward all requests via forward chain.
  
  glider -listen :8443 -forward socks5://serverA:1080 -forward socks5://serverB:1080#priority=10 -forward socks5://serverC:1080#priority=10
    -forwarder priority: serverA will only be used when serverB and serverC are not available.
  
  glider -listen tcp://:80 -forward tcp://serverA:80
    -tcp tunnel: listen on :80 and forward all requests to serverA:80.
  
  glider -listen udp://:53 -forward socks5://serverA:1080,udp://8.8.8.8:53
    -udp tunnel: listen on :53 and forward all udp requests to 8.8.8.8:53 via remote socks5 server.
  
  glider -verbose -dns=:53 -dnsserver=8.8.8.8:53 -forward socks5://serverA:1080 -dnsrecord=abc.com/1.2.3.4
    -dns over proxy: listen on :53 as dns server, forward to 8.8.8.8:53 via socks5 server.
`
