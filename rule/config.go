package rule

import (
	"os"
	"strings"

	"github.com/nadoo/conflag"
)

// Config is config of rule.
type Config struct {
	RulePath string

	Forward  []string
	Strategy Strategy

	DNSServers []string
	IPSet      string
	NFTSet     string

	Domain []string
	IP     []string
	CIDR   []string
}

// Strategy configurations.
type Strategy struct {
	Strategy string
	Check    string
	// FamilyRoute is the master switch for the EXPERIMENTAL family-aware
	// routing and per-family probing. It is off by default: the four check*
	// keys below are ignored unless this is explicitly set to "on".
	FamilyRoute         string
	// FamilyFailFast is the EXPERIMENTAL fast-fallback switch, off by default.
	// It only takes effect inside family mode; see rule/fallback.go.
	FamilyFailFast      string
	Check4              string
	Check6              string
	Check4UDP           string
	Check6UDP           string
	CheckInterval       int
	CheckTimeout        int
	CheckTolerance      int
	CheckLatencySamples int
	CheckDisabledOnly   bool
	MaxFailures         int
	DialTimeout         int
	RelayTimeout        int
	IntFace             string
}

// NewConfFromFile returns a new config from file.
func NewConfFromFile(ruleFile string) (*Config, error) {
	p := &Config{RulePath: ruleFile}

	f := conflag.NewFromFile("rule", ruleFile)
	f.StringSliceUniqVar(&p.Forward, "forward", nil, "forward url, format: SCHEME://[USER|METHOD:PASSWORD@][HOST]:PORT?PARAMS[,SCHEME://[USER|METHOD:PASSWORD@][HOST]:PORT?PARAMS]")
	f.StringVar(&p.Strategy.Strategy, "strategy", "rr", "forward strategy, default: rr")
	f.StringVar(&p.Strategy.Check, "check", "http://www.msftconnecttest.com/connecttest.txt#expect=200", "check=tcp[://HOST:PORT]: tcp port connect check\ncheck=http://HOST[:PORT][/URI][#expect=STRING_IN_RESP_LINE]\ncheck=file://SCRIPT_PATH: run a check script, healthy when exitcode=0, environment variables: FORWARDER_ADDR\ncheck=disable: disable health check")
	f.StringVar(&p.Strategy.FamilyRoute, "familyroute", "off", "EXPERIMENTAL: family-aware routing and per-family probing, off|on (default off). The check4/check6/check4udp/check6udp keys are ignored until this is explicitly on")
	f.StringVar(&p.Strategy.FamilyFailFast, "familyfailfast", "off", "EXPERIMENTAL (requires familyroute=on and at least one check* key): learn address-family failures from real connections and answer a known-unusable family immediately, so the client can fall back to IPv4 instead of waiting for a timeout, off|on (default off)")
	f.StringVar(&p.Strategy.Check4, "check4", "", "EXPERIMENTAL (requires familyroute=on): IPv4 TCP capability check, e.g. tcp://1.1.1.1:443. Empty means IPv4 is never probed (a domain check is not reused because it can resolve AAAA); check4=disable turns the IPv4 probe off")
	f.StringVar(&p.Strategy.Check6, "check6", "", "EXPERIMENTAL (requires familyroute=on): IPv6 TCP capability check, e.g. tcp://[2606:4700:4700::1111]:443. Empty means IPv6 is never probed")
	f.StringVar(&p.Strategy.Check4UDP, "check4udp", "", "EXPERIMENTAL (requires familyroute=on): IPv4 UDP capability check, HOST[:PORT] or udp://HOST[:PORT] of a UDP service that answers, port defaults to 53")
	f.StringVar(&p.Strategy.Check6UDP, "check6udp", "", "EXPERIMENTAL (requires familyroute=on): IPv6 UDP capability check, HOST[:PORT] or udp://HOST[:PORT] of a UDP service that answers, port defaults to 53")
	f.IntVar(&p.Strategy.CheckInterval, "checkinterval", 30, "fowarder check interval(seconds)")
	f.IntVar(&p.Strategy.CheckTimeout, "checktimeout", 10, "fowarder check timeout(seconds)")
	f.IntVar(&p.Strategy.CheckLatencySamples, "checklatencysamples", 10, "use the average latency of the latest N checks")
	f.IntVar(&p.Strategy.CheckTolerance, "checktolerance", 0, "fowarder check tolerance(ms), switch only when new_latency < old_latency - tolerance, only used in lha mode")
	f.BoolVar(&p.Strategy.CheckDisabledOnly, "checkdisabledonly", false, "check disabled fowarders only")
	f.IntVar(&p.Strategy.MaxFailures, "maxfailures", 10, "max failures to change forwarder status to disabled")
	f.IntVar(&p.Strategy.DialTimeout, "dialtimeout", 3, "dial timeout(seconds)")
	f.IntVar(&p.Strategy.RelayTimeout, "relaytimeout", 0, "relay timeout(seconds)")
	f.StringVar(&p.Strategy.IntFace, "interface", "", "source ip or source interface")

	f.StringSliceUniqVar(&p.DNSServers, "dnsserver", nil, "remote dns server")
	f.StringVar(&p.IPSet, "ipset", "", "ipset NAME, will create 2 sets: NAME for ipv4 and NAME6 for ipv6")
	f.StringVar(&p.NFTSet, "nftset", "", "nftables set [[FAMILY/]TABLE/]NAME, defaults to FAMILY=inet and TABLE=glider; will create NAME for ipv4 and NAME6 for ipv6")

	f.StringSliceVar(&p.Domain, "domain", nil, "domain")
	f.StringSliceVar(&p.IP, "ip", nil, "ip")
	f.StringSliceVar(&p.CIDR, "cidr", nil, "cidr")

	err := f.Parse()
	if err != nil {
		return nil, err
	}

	return p, err
}

// ListDir returns file list named with suffix in dirPth.
func ListDir(dirPth string, suffix string) (files []string, err error) {
	files = make([]string, 0, 10)
	dir, err := os.ReadDir(dirPth)
	if err != nil {
		return nil, err
	}
	PthSep := string(os.PathSeparator)
	suffix = strings.ToLower(suffix)
	for _, fi := range dir {
		if fi.IsDir() {
			continue
		}
		if strings.HasSuffix(strings.ToLower(fi.Name()), suffix) {
			files = append(files, dirPth+PthSep+fi.Name())
		}
	}
	return files, nil
}
