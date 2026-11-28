package docker

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/citadel-ai-apps/citadel/internal/driver"
)

// The io.max cap lands on the tenant's own data device, and a change to it is
// a spec difference (the container has to be recreated to apply it).
func TestIOLimitsRenderAndDiff(t *testing.T) {

	spec := baseSpec()
	spec.IO = driver.IOLimits{Device: "/dev/loop3", ReadBps: 10 << 20, WriteBps: 5 << 20, ReadIOps: 500, WriteIOps: 400}
	_, host, _, err := buildConfigs(spec)
	if err != nil {

		t.Fatal(err)
	}
	r := host.Resources
	if len(r.BlkioDeviceReadBps) != 1 || r.BlkioDeviceReadBps[0].Path != "/dev/loop3" || r.BlkioDeviceReadBps[0].Rate != 10<<20 ||
		len(r.BlkioDeviceWriteBps) != 1 || r.BlkioDeviceWriteBps[0].Rate != 5<<20 ||
		len(r.BlkioDeviceReadIOps) != 1 || r.BlkioDeviceReadIOps[0].Rate != 500 ||
		len(r.BlkioDeviceWriteIOps) != 1 || r.BlkioDeviceWriteIOps[0].Rate != 400 {

		t.Fatalf("io limits not rendered: %+v", r)
	}
	if d := ioDiff(r, r); d != "" {

		t.Errorf("identical limits differ: %s", d)
	}

	other := spec
	other.IO.Device = "/dev/loop4"
	_, host2, _, _ := buildConfigs(other)
	if d := ioDiff(host2.Resources, r); !strings.Contains(d, "io limits") {

		t.Errorf("a different device is not a diff: %q", d)
	}

	// Uncapped renders nothing, so existing containers see no diff.
	_, plain, _, _ := buildConfigs(baseSpec())
	if plain.Resources.BlkioDeviceReadBps != nil || plain.Resources.BlkioDeviceWriteIOps != nil {

		t.Errorf("uncapped spec rendered io limits: %+v", plain.Resources)
	}
}

func TestReadCgroupPressure(t *testing.T) {

	root := t.TempDir()
	cgroupRoot, procRoot = filepath.Join(root, "cg"), filepath.Join(root, "proc")
	t.Cleanup(func() { cgroupRoot, procRoot = "/sys/fs/cgroup", "/proc" })

	write := func(path, body string) {

		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {

			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {

			t.Fatal(err)
		}
	}
	write(filepath.Join(procRoot, "42", "cgroup"), "0::/system.slice/docker-abc.scope\n")
	cg := filepath.Join(cgroupRoot, "system.slice", "docker-abc.scope")
	write(filepath.Join(cg, "memory.events"), "low 0\nhigh 0\nmax 389206\noom 3\noom_kill 1\n")
	write(filepath.Join(cg, "io.stat"), "7:3 rbytes=1000 wbytes=10 rios=1 wios=1 dbytes=0 dios=0\n8:0 rbytes=24 wbytes=5 rios=1 wios=1\n")
	write(filepath.Join(cg, "memory.pressure"), "some avg10=90.00 avg60=80.00 avg300=70.00 total=1\nfull avg10=55.50 avg60=40.00 avg300=30.00 total=2\n")

	var st driver.Stats
	if err := readCgroupPressure(42, &st); err != nil {

		t.Fatal(err)
	}
	if !st.CgroupOK || st.MemMaxEvents != 389206 || st.ReadBytes != 1024 || st.WriteBytes != 15 || st.MemPressureFull10 != 55.5 {

		t.Fatalf("parsed %+v", st)
	}

	var none driver.Stats
	if err := readCgroupPressure(7, &none); err == nil || none.CgroupOK {

		t.Fatalf("a missing process must leave the counters unset: %+v %v", none, err)
	}
}
