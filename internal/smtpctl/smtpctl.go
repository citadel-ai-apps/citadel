// Package smtpctl runs the platform's mail relay (design §9.7, D5): it renders
// the relay's config from ACTIVE smtp_relay grants, keeps the relay container
// on its fixed address on the egress network, and reads back what the
// running relay holds, for attestation (§14.5).
//
// It mirrors internal/egressctl, and the same three things are load-bearing:
//
//   - The config is generated from active grants and nothing else. A manifest's
//     smtpSenders is a request.
//   - It is not the only boundary. A tenant reaches the relay only through a
//     grant-tagged DOCKER-USER accept (internal/netpolicy); the relay then
//     admits only that tenant's granted senders.
//   - The upstream credentials never enter a tenant container. They are copied
//     into the relay's own read-only config directory, readable by the relay's
//     UID alone.
package smtpctl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/client"

	"github.com/citadel-ai-apps/citadel/internal/config"
	"github.com/citadel-ai-apps/citadel/internal/netpolicy"
	"github.com/citadel-ai-apps/citadel/internal/smtprelay"
)

const (
	// confMountDir is a directory mount, for the reason egressctl gives: an
	// atomic rewrite swaps the inode and a file bind mount keeps the old one.
	confMountDir = "/etc/citadel-smtp"
	// relayUID is the image's USER. Under userns-remap the config directory
	// is chowned to usernsBase+relayUID so the relay, and only the relay, can
	// read the upstream password.
	relayUID = 10001

	mgrTimeout = 5 * time.Second
)

var relayPidsLimit int64 = 128

const relayMemoryBytes = 128 << 20

// TenantSenders is one tenant's row in the relay config.
type TenantSenders struct {
	TenantID string
	IP       string
	Senders  []string
	GrantIDs []string
}

// EnsureResult reports what a pass changed.
type EnsureResult struct {
	Changed  bool
	Tampered *Tamper
}

// Tamper is a relay.json found on disk that is not the one last written.
type Tamper struct {
	FoundDigest  string
	WantDigest   string
	EvidencePath string
}

// Controller manages the relay.
type Controller struct {
	cfg        config.Config
	docker     client.APIClient
	log        *slog.Logger
	usernsBase int
	httpc      *http.Client
	chown      func(path string, uid, gid int) error

	mu          sync.Mutex
	lastWritten []byte
}

// New builds a controller. It does nothing until Ensure.
func New(cfg config.Config, docker client.APIClient, log *slog.Logger, usernsBase int) *Controller {

	return &Controller{cfg: cfg, docker: docker, log: log, usernsBase: usernsBase,
		httpc: &http.Client{Timeout: mgrTimeout}, chown: os.Chown}
}

// Enabled reports whether the platform relays tenant mail.
func (c *Controller) Enabled() bool { return c != nil && c.cfg.SMTPRelayEnabled() }

// RelayIP is the relay's fixed address on the egress network.
func (c *Controller) RelayIP() (netip.Addr, error) {

	pool, err := netip.ParsePrefix(c.cfg.EgressSubnet)
	if err != nil {

		return netip.Addr{}, fmt.Errorf("smtpctl: egress subnet: %w", err)
	}
	return netpolicy.SMTPRelayIP(pool)
}

// Port is the tenant-facing SMTP port.
func (c *Controller) Port() int { return c.cfg.SMTPRelay.ListenPort }

// Env is what every tenant container is given while the relay is on: where to
// point PocketBase's mailer. Ergonomics only, like HTTP_PROXY (INV-14): the
// platform never writes the tenant's PocketBase settings (INV-5), and without
// a grant the address is unreachable anyway.
func (c *Controller) Env() map[string]string {

	if !c.Enabled() {

		return nil
	}
	ip, err := c.RelayIP()
	if err != nil {

		return nil
	}
	return map[string]string{
		EnvHost: ip.String(),
		EnvPort: strconv.Itoa(c.Port()),
	}
}

// Env var names. internal/driver/docker refuses a rehearsal that carries them.
const (
	EnvHost = "CITADEL_SMTP_HOST"
	EnvPort = "CITADEL_SMTP_PORT"
)

func (c *Controller) confPath() string { return filepath.Join(c.cfg.SMTPDir(), smtprelay.ConfigName) }
func (c *Controller) lastPath() string { return filepath.Join(c.cfg.AuditDir(), "smtp-relay.last") }

// Ensure renders the config, keeps the container running on it, and reloads
// the relay when the config changed.
func (c *Controller) Ensure(ctx context.Context, tenants []TenantSenders) (EnsureResult, error) {

	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.ensureDir(); err != nil {

		return EnsureResult{}, err
	}
	secretChanged, err := c.syncPassword()
	if err != nil {

		return EnsureResult{}, err
	}
	if err := c.pullImage(ctx); err != nil {

		return EnsureResult{}, err
	}
	body, err := c.RenderBytes(tenants)
	if err != nil {

		return EnsureResult{}, err
	}
	res, err := c.write(body)
	if err != nil {

		return res, err
	}
	running, err := c.ensureContainer(ctx)
	if err != nil {

		return res, err
	}
	if (res.Changed || secretChanged) && running {

		if err := c.docker.ContainerKill(ctx, c.cfg.SMTPRelay.Container, "HUP"); err != nil {

			return res, fmt.Errorf("smtpctl: reload %s: %w", c.cfg.SMTPRelay.Container, err)
		}
		c.log.Info("smtp relay config reloaded", "digest", digestOf(body))
	}
	return res, nil
}

// Stop removes the relay container when the relay has been turned off.
func (c *Controller) Stop(ctx context.Context) error {

	err := c.docker.ContainerRemove(ctx, c.cfg.SMTPRelay.Container, container.RemoveOptions{Force: true})
	if err == nil || client.IsErrNotFound(err) {

		return nil
	}
	return fmt.Errorf("smtpctl: remove %s: %w", c.cfg.SMTPRelay.Container, err)
}

// RenderBytes renders relay.json for a tenant set. Deterministic: the same
// grants render the same bytes, so an unchanged set never reloads the relay.
func (c *Controller) RenderBytes(tenants []TenantSenders) ([]byte, error) {

	mgr, err := c.mgrAllow()
	if err != nil {

		return nil, err
	}
	s := c.cfg.SMTPRelay
	rows := make([]smtprelay.Tenant, 0, len(tenants))
	for _, t := range tenants {

		if len(t.Senders) == 0 || t.IP == "" {

			continue
		}
		senders := append([]string(nil), t.Senders...)
		sort.Strings(senders)
		senders = dedupe(senders)
		ids := append([]string(nil), t.GrantIDs...)
		sort.Strings(ids)
		rows = append(rows, smtprelay.Tenant{TenantID: t.TenantID, IP: t.IP, Senders: senders, GrantIDs: ids})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].TenantID < rows[j].TenantID })

	tlsMode := s.UpstreamTLS
	rc := smtprelay.Config{
		Hostname:      "relay." + c.cfg.AppsDomain,
		Listen:        ":" + strconv.Itoa(s.ListenPort),
		ManagerListen: ":" + strconv.Itoa(s.ManagerPort),
		ManagerAllow:  mgr.String(),
		Upstream: smtprelay.Upstream{
			Host: s.UpstreamHost, Port: s.UpstreamPort, TLS: tlsMode, Username: s.UpstreamUsername,
		},
		Limits: smtprelay.Limits{
			RecipientsPerHour: s.RecipientsPerHour,
			MaxRecipients:     s.MaxRecipients,
			MaxMessageBytes:   s.MaxMessageBytes,
			MaxConnsPerTenant: s.MaxConnsPerTenant,
		},
		Tenants: rows,
	}
	body, err := json.MarshalIndent(rc, "", "  ")
	if err != nil {

		return nil, err
	}
	body = append(body, '\n')
	// Refuse to hand the relay something it would refuse: it keeps its old
	// config on a bad reload, which would leave revoked senders in force.
	if _, err := smtprelay.Parse(body); err != nil {

		return nil, fmt.Errorf("smtpctl: rendered config does not validate: %w", err)
	}
	return body, nil
}

func dedupe(sorted []string) []string {

	out := sorted[:0]
	for i, s := range sorted {

		if i == 0 || s != sorted[i-1] {

			out = append(out, s)
		}
	}
	return out
}

// mgrAllow is the host's address on the egress bridge: the source the control
// plane presents when it reads the manager.
func (c *Controller) mgrAllow() (netip.Addr, error) {

	pool, err := netip.ParsePrefix(c.cfg.EgressSubnet)
	if err != nil {

		return netip.Addr{}, fmt.Errorf("smtpctl: egress subnet: %w", err)
	}
	return netpolicy.EgressGatewayIP(pool)
}

func (c *Controller) owner() int { return c.usernsBase + relayUID }

func (c *Controller) ensureDir() error {

	dir := c.cfg.SMTPDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {

		return fmt.Errorf("smtpctl: mkdir %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {

		return fmt.Errorf("smtpctl: chmod %s: %w", dir, err)
	}
	if err := c.chown(dir, c.owner(), c.owner()); err != nil {

		return fmt.Errorf("smtpctl: chown %s to %d: %w", dir, c.owner(), err)
	}
	return nil
}

// syncPassword copies the operator's password file into the relay's directory.
// The source must be readable by its owner alone: a password file the whole
// host can read is a credential already leaked.
func (c *Controller) syncPassword() (bool, error) {

	dst := filepath.Join(c.cfg.SMTPDir(), smtprelay.PasswordName)
	if c.cfg.SMTPRelay.UpstreamUsername == "" {

		err := os.Remove(dst)
		return err == nil, ignoreNotExist(err)
	}
	src := c.cfg.SMTPPasswordFile()
	fi, err := os.Stat(src)
	if err != nil {

		return false, fmt.Errorf("smtpctl: upstream password file: %w", err)
	}
	if fi.Mode().Perm()&0o077 != 0 {

		return false, fmt.Errorf("smtpctl: %s is mode %o; it must be readable by its owner only (chmod 600)", src, fi.Mode().Perm())
	}
	pw, err := os.ReadFile(src)
	if err != nil {

		return false, fmt.Errorf("smtpctl: read %s: %w", src, err)
	}
	if old, err := os.ReadFile(dst); err == nil && bytes.Equal(old, pw) {

		return false, nil
	}
	return true, c.atomicWrite(dst, pw)
}

func ignoreNotExist(err error) error {

	if err == nil || errors.Is(err, os.ErrNotExist) {

		return nil
	}
	return err
}

func (c *Controller) atomicWrite(path string, body []byte) error {

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o400); err != nil {

		return fmt.Errorf("smtpctl: write %s: %w", tmp, err)
	}
	if err := c.chown(tmp, c.owner(), c.owner()); err != nil {

		_ = os.Remove(tmp)
		return fmt.Errorf("smtpctl: chown %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {

		_ = os.Remove(tmp)
		return fmt.Errorf("smtpctl: rename %s: %w", tmp, err)
	}
	return nil
}

// write puts relay.json in place, detecting an edit made since the last write
// the same way egressctl does for the Squid allowlist: the edited copy is kept
// as evidence, then overwritten from grants, because a relay cannot be left
// signing mail for a sender nobody granted.
func (c *Controller) write(body []byte) (EnsureResult, error) {

	if c.lastWritten == nil {

		if prev, err := os.ReadFile(c.lastPath()); err == nil {

			c.lastWritten = prev

		} else if !errors.Is(err, os.ErrNotExist) {

			c.log.Error("cannot read the last-written smtp relay config", "err", err)
		}
	}
	path := c.confPath()
	old, readErr := os.ReadFile(path)
	if readErr == nil && bytes.Equal(old, body) {

		if !bytes.Equal(c.lastWritten, body) {

			c.remember(body)
		}
		return EnsureResult{}, nil
	}
	var res EnsureResult
	if readErr == nil && c.lastWritten != nil && !bytes.Equal(old, c.lastWritten) {

		res.Tampered = &Tamper{FoundDigest: digestOf(old), WantDigest: digestOf(c.lastWritten)}
		res.Tampered.EvidencePath = c.keepEvidence(old, res.Tampered.FoundDigest)
	}
	if err := c.atomicWrite(path, body); err != nil {

		return res, err
	}
	c.remember(body)
	res.Changed = true
	return res, nil
}

func (c *Controller) remember(body []byte) {

	c.lastWritten = body
	path := c.lastPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {

		c.log.Error("cannot keep the last-written smtp relay config; a restart will not detect an edit", "err", err)
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err == nil {

		if err := os.Rename(tmp, path); err == nil {

			return
		}
	}
	_ = os.Remove(tmp)
	c.log.Error("cannot keep the last-written smtp relay config; a restart will not detect an edit")
}

func (c *Controller) keepEvidence(found []byte, digest string) string {

	dir := filepath.Join(c.cfg.AuditDir(), "evidence")
	if err := os.MkdirAll(dir, 0o700); err != nil {

		c.log.Error("cannot keep the tampered smtp relay config as evidence", "err", err)
		return ""
	}
	path := filepath.Join(dir, "smtp-relay-"+strings.TrimPrefix(digest, "sha256:")+".json")
	if err := os.WriteFile(path, found, 0o600); err != nil {

		c.log.Error("cannot keep the tampered smtp relay config as evidence", "path", path, "err", err)
		return ""
	}
	return path
}

// ConfigDigest is the digest of relay.json on disk.
func (c *Controller) ConfigDigest() string {

	b, err := os.ReadFile(c.confPath())
	if err != nil {

		return ""
	}
	return digestOf(b)
}

func digestOf(b []byte) string {

	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (c *Controller) pullImage(ctx context.Context) error {

	if _, err := c.docker.ImageInspect(ctx, c.cfg.SMTPRelay.Image); err == nil {

		return nil
	}
	rc, err := c.docker.ImagePull(ctx, c.cfg.SMTPRelay.Image, image.PullOptions{})
	if err != nil {

		return fmt.Errorf("smtpctl: the relay image %s is not present and could not be pulled (run `make relay-image`): %w",
			c.cfg.SMTPRelay.Image, err)
	}
	defer rc.Close()
	_, err = io.Copy(io.Discard, rc)
	return err
}

func (c *Controller) bind() string { return c.cfg.SMTPDir() + ":" + confMountDir + ":ro" }

func (c *Controller) ensureContainer(ctx context.Context) (wasRunning bool, err error) {

	name := c.cfg.SMTPRelay.Container
	insp, err := c.docker.ContainerInspect(ctx, name)
	switch {

	case err == nil:
		if stale := c.staleReason(ctx, insp); stale != "" {

			c.log.Warn("recreating the smtp relay", "reason", stale, "container", name)

		} else if insp.State != nil && insp.State.Running {

			return true, nil

		} else if err := c.docker.ContainerStart(ctx, insp.ID, container.StartOptions{}); err == nil {

			return false, nil

		} else {

			c.log.Warn("recreating the smtp relay: it would not start", "container", name)
		}
		if err := c.docker.ContainerRemove(ctx, name, container.RemoveOptions{Force: true}); err != nil && !client.IsErrNotFound(err) {

			return false, err
		}
	case client.IsErrNotFound(err):
	default:
		return false, fmt.Errorf("smtpctl: inspect %s: %w", name, err)
	}

	ip, err := c.RelayIP()
	if err != nil {

		return false, err
	}
	created, err := c.docker.ContainerCreate(ctx,
		&container.Config{
			Image: c.cfg.SMTPRelay.Image,
			Labels: map[string]string{
				netpolicy.LabelManaged: "true",
				"v2p.role":             "smtp-relay",
			},
		},
		&container.HostConfig{
			Binds: []string{c.bind()},
			// Nothing added: the relay binds above 1024 as a non-root UID
			// and writes nothing to disk (INV-15).
			CapDrop:        []string{"ALL"},
			SecurityOpt:    []string{"no-new-privileges:true"},
			ReadonlyRootfs: true,
			Resources: container.Resources{
				PidsLimit: &relayPidsLimit,
				Memory:    relayMemoryBytes,
			},
			LogConfig: container.LogConfig{
				Type:   "json-file",
				Config: map[string]string{"max-size": "16m", "max-file": "3"},
			},
			RestartPolicy: container.RestartPolicy{Name: container.RestartPolicyDisabled},
			Runtime:       "runc",
			NetworkMode:   container.NetworkMode(c.cfg.EgressNetwork),
		},
		&network.NetworkingConfig{
			EndpointsConfig: map[string]*network.EndpointSettings{
				c.cfg.EgressNetwork: {
					IPAMConfig: &network.EndpointIPAMConfig{IPv4Address: ip.String()},
				},
			},
		}, nil, name)
	if err != nil {

		return false, fmt.Errorf("smtpctl: create %s: %w", name, err)
	}
	if err := c.docker.ContainerStart(ctx, created.ID, container.StartOptions{}); err != nil {

		return false, fmt.Errorf("smtpctl: start %s: %w", name, err)
	}
	return false, nil
}

func (c *Controller) staleReason(ctx context.Context, insp container.InspectResponse) string {

	want := c.cfg.SMTPRelay.Image
	if insp.Config != nil && insp.Config.Image != want {

		return fmt.Sprintf("running image %s, want %s", insp.Config.Image, want)
	}
	if img, err := c.docker.ImageInspect(ctx, want); err == nil && insp.Image != img.ID {

		return "running a different image id"
	}
	if insp.HostConfig != nil {

		if insp.HostConfig.PidsLimit == nil || !insp.HostConfig.ReadonlyRootfs {

			return "created without the relay's limits"
		}
		// INV-15 for a platform container: the relay documents that it adds
		// nothing, so anything added, and any published port (INV-12), was put
		// there outside the control plane.
		h := insp.HostConfig
		if len(h.CapAdd) > 0 || h.Privileged || len(h.PortBindings) > 0 ||
			h.NetworkMode.IsHost() || h.PidMode.IsHost() || h.IpcMode.IsHost() {

			return "running with a capability, privilege, published port or host namespace it was never given"
		}
		found := false
		for _, b := range insp.HostConfig.Binds {

			if b == c.bind() {

				found = true
			}
		}
		if !found {

			return "the rendered config is not the directory it has mounted"
		}
	}
	ip, err := c.RelayIP()
	if err != nil || insp.NetworkSettings == nil {

		return ""
	}
	if ep, ok := insp.NetworkSettings.Networks[c.cfg.EgressNetwork]; !ok {

		return "not attached to " + c.cfg.EgressNetwork

	} else if ep.IPAddress != ip.String() {

		return fmt.Sprintf("address %s, want %s", ep.IPAddress, ip)
	}
	return ""
}

// LiveConfig asks the RUNNING relay what it holds (§14.5): not the file on
// disk, which proves only what the platform intended.
func (c *Controller) LiveConfig(ctx context.Context) (smtprelay.LiveConfig, error) {

	var live smtprelay.LiveConfig
	err := c.mgrGet(ctx, "/config", &live)
	return live, err
}

// Stats reads the relay's per-tenant counters.
func (c *Controller) Stats(ctx context.Context) (map[string]smtprelay.TenantStats, error) {

	out := map[string]smtprelay.TenantStats{}
	err := c.mgrGet(ctx, "/stats", &out)
	return out, err
}

func (c *Controller) mgrGet(ctx context.Context, path string, into any) error {

	ip, err := c.RelayIP()
	if err != nil {

		return err
	}
	ctx, cancel := context.WithTimeout(ctx, mgrTimeout)
	defer cancel()
	url := "http://" + netip.AddrPortFrom(ip, uint16(c.cfg.SMTPRelay.ManagerPort)).String() + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {

		return err
	}
	resp, err := c.httpc.Do(req)
	if err != nil {

		return fmt.Errorf("smtpctl: read the relay manager: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {

		return fmt.Errorf("smtpctl: relay manager %s: %s", path, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(into)
}

// Settings is what a tenant enters in PocketBase's mail settings to use the
// relay (§9.7): the relay's address and port, no username, no TLS. ok is false
// while the relay is off.
func Settings(cfg config.Config) (host string, port int, ok bool) {

	if !cfg.SMTPRelayEnabled() {

		return "", 0, false
	}
	pool, err := netip.ParsePrefix(cfg.EgressSubnet)
	if err != nil {

		return "", 0, false
	}
	ip, err := netpolicy.SMTPRelayIP(pool)
	if err != nil {

		return "", 0, false
	}
	return ip.String(), cfg.SMTPRelay.ListenPort, true
}
