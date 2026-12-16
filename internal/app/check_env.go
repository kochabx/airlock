package app

import (
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
)

func (d *checker) environment() {
	vars := map[string]string{}
	for _, ref := range d.cfg.SecretEnvRefs() {
		if _, ok := vars[ref.Env]; !ok {
			vars[ref.Env] = ref.Path
		}
	}
	delete(vars, "")
	if len(vars) == 0 {
		d.add("env", checkSkip, "no environment variables referenced", "")
		return
	}
	var missing []string
	for _, name := range slices.Sorted(maps.Keys(vars)) {
		if os.Getenv(name) == "" {
			missing = append(missing, name+" ("+vars[name]+")")
		}
	}
	if len(missing) > 0 {
		d.add(
			"env",
			checkFail,
			"not set: "+strings.Join(missing, ", "),
			"Export these variables (or mount them from a Secret) before starting the gateway.",
		)
		return
	}
	d.add("env", checkOK, fmt.Sprintf("%d variables set", len(vars)), "")
}

func (d *checker) files() {
	cfg := d.cfg
	base := filepath.Dir(cfg.Path)
	resolve := func(p string) string {
		if p == "" || filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(base, p)
	}
	read := map[string]string{
		"assetsFile":                   cfg.AssetsFile,
		"policy.publicKeyFile":         cfg.Policy.PublicKeyFile,
		"policy.mldsaPublicKeyFile":    cfg.Policy.MLDSAPublicKeyFile,
		"audit.forensicsPublicKeyFile": cfg.Audit.ForensicsPublicKeyFile,
	}
	for _, nt := range cfg.TLSConfigs() {
		read[nt.Path+".caFile"] = nt.TLS.CAFile
		read[nt.Path+".certFile"] = nt.TLS.CertFile
		read[nt.Path+".keyFile"] = nt.TLS.KeyFile
	}
	for _, key := range slices.Sorted(maps.Keys(read)) {
		p := resolve(read[key])
		if p == "" {
			continue
		}
		//nolint:gosec // G304: operator-configured file path checked for readability
		f, err := os.Open(p)
		if err == nil {
			_ = f.Close()
		}
		d.result(
			"file "+key,
			err,
			p,
			"Create the file or fix the path; relative paths resolve against the config directory.",
		)
	}
	write := map[string]string{
		"audit.file":          cfg.Audit.File,
		"logFile":             resolve(cfg.LogFile),
		"audit.forensicsFile": resolve(cfg.Audit.ForensicsFile),
	}
	if cfg.Storage.IsSQLite() {
		write["storage.path"] = resolve(cfg.Storage.Path)
	}
	for _, key := range slices.Sorted(maps.Keys(write)) {
		if p := write[key]; p != "" {
			dir := filepath.Dir(p)
			if key == "storage.path" {
				dir = existingAncestor(dir)
			}
			d.result(
				"path "+key,
				writableDir(dir),
				p,
				"Create the directory and give the gateway user write access.",
			)
		}
	}
	if fr := cfg.Audit.FlightRecorder; fr != nil {
		dir := resolve(fr.Directory)
		d.result(
			"path audit.flightRecorder",
			writableDir(dir),
			dir,
			"Create the directory and give the gateway user write access.",
		)
	}
}

func (d *checker) transport() {
	for _, name := range slices.Sorted(maps.Keys(d.cfg.Upstreams)) {
		s := d.cfg.Upstreams[name]
		if s.Transport == broker.TransportStdio {
			continue
		}
		endpoint, err := url.Parse(s.Endpoint)
		if err != nil || endpoint.Scheme != "http" || controlplane.Loopback(endpoint.Hostname()) {
			continue
		}
		d.add(
			"transport "+name,
			checkWarn,
			"plaintext http to "+endpoint.Host,
			"Use https (tls in airlock.yaml, or tls.{caFile,certFile,keyFile} on the upstream, for mTLS), or put the server behind the mTLS Gateway in deploy/kubernetes/mcp.",
		)
	}
	d.managementPlane()
	if r := d.cfg.Storage.Redis; r != nil && r.TLS == nil {
		if host, _, _ := net.SplitHostPort(r.Address); !controlplane.Loopback(host) {
			d.add(
				"transport redis",
				checkWarn,
				"plaintext connection to "+r.Address,
				"Set storage.redis.tls (and tls.{caFile,certFile,keyFile} for mTLS).",
			)
		}
	}
}

func (d *checker) managementPlane() {
	cfg := d.cfg
	if cfg.Listen == "" || cfg.AdminListen != "" {
		return
	}
	host, _, _ := net.SplitHostPort(cfg.Listen)
	production := broker.IsProduction(cfg.Environment) || !controlplane.Loopback(host)
	if !production {
		return
	}
	d.add(
		"management plane",
		checkWarn,
		"/admin, /approvals, /grants, /account and /ui share the agent port "+cfg.Listen,
		"Set adminListen (e.g. 0.0.0.0:9443 with TLS, or 127.0.0.1:8081) so agents cannot reach management routes; also applies to serve --ui.",
	)
}

func writableDir(dir string) error {
	f, err := os.CreateTemp(dir, ".airlock-check-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	return os.Remove(name)
}

func existingAncestor(dir string) string {
	for {
		if _, err := os.Stat(dir); err == nil || filepath.Dir(dir) == dir {
			return dir
		}
		dir = filepath.Dir(dir)
	}
}
