package docker

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/citadel-ai-apps/citadel/internal/driver"
)

// cgroupRoot is where the unified (v2) hierarchy is mounted. A variable so
// tests can point it at a fixture.
var cgroupRoot = "/sys/fs/cgroup"

// procRoot is /proc, likewise overridable in tests.
var procRoot = "/proc"

// readCgroupPressure fills the pressure counters of st from the cgroup of the
// container whose init process is pid.
//
// The cgroup is found through the process rather than guessed from the
// container ID: its path depends on the cgroup driver (systemd scope or
// cgroupfs) and on the runtime, and runsc places its sandbox differently from
// runc. /proc/<pid>/cgroup is the fact in every case.
func readCgroupPressure(pid int, st *driver.Stats) error {

	if pid <= 0 {

		return fmt.Errorf("docker: no pid to locate the cgroup")
	}
	rel, err := cgroupOf(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup"))
	if err != nil {

		return err
	}
	dir := filepath.Join(cgroupRoot, filepath.Clean("/"+rel))

	ev, err := readKV(filepath.Join(dir, "memory.events"))
	if err != nil {

		return err
	}
	st.MemMaxEvents = ev["max"]
	if f, err := os.Open(filepath.Join(dir, "io.stat")); err == nil {

		st.ReadBytes, st.WriteBytes = parseIOStat(f)
		_ = f.Close()
	}
	if f, err := os.Open(filepath.Join(dir, "memory.pressure")); err == nil {

		st.MemPressureFull10 = parsePSIFull10(f)
		_ = f.Close()
	}
	st.CgroupOK = true
	return nil
}

// cgroupOf returns the v2 path ("0::<path>") from a /proc/<pid>/cgroup file.
func cgroupOf(path string) (string, error) {

	b, err := os.ReadFile(path)
	if err != nil {

		return "", err
	}
	for _, line := range strings.Split(string(b), "\n") {

		if p, ok := strings.CutPrefix(line, "0::"); ok {

			return p, nil
		}
	}
	return "", fmt.Errorf("docker: %s has no cgroup v2 entry", path)
}

// readKV parses a flat-keyed cgroup file ("key value" per line).
func readKV(path string) (map[string]uint64, error) {

	f, err := os.Open(path)
	if err != nil {

		return nil, err
	}
	defer f.Close()
	out := map[string]uint64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {

		k, v, ok := strings.Cut(sc.Text(), " ")
		if !ok {

			continue
		}
		if n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64); err == nil {

			out[k] = n
		}
	}
	return out, sc.Err()
}

// parseIOStat sums rbytes and wbytes over every device line of io.stat
// ("8:0 rbytes=1 wbytes=2 rios=3 ...").
func parseIOStat(r io.Reader) (read, write uint64) {

	sc := bufio.NewScanner(r)
	for sc.Scan() {

		for _, f := range strings.Fields(sc.Text()) {

			k, v, ok := strings.Cut(f, "=")
			if !ok {

				continue
			}
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {

				continue
			}
			switch k {

			case "rbytes":
				read += n
			case "wbytes":
				write += n
			}
		}
	}
	return read, write
}

// parsePSIFull10 returns avg10 from the "full" line of a PSI file
// ("full avg10=1.23 avg60=... avg300=... total=...").
func parsePSIFull10(r io.Reader) float64 {

	sc := bufio.NewScanner(r)
	for sc.Scan() {

		rest, ok := strings.CutPrefix(sc.Text(), "full ")
		if !ok {

			continue
		}
		for _, f := range strings.Fields(rest) {

			if v, ok := strings.CutPrefix(f, "avg10="); ok {

				n, _ := strconv.ParseFloat(v, 64)
				return n
			}
		}
	}
	return 0
}
