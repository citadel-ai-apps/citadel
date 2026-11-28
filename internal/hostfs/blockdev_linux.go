//go:build linux

package hostfs

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// BlockDeviceOf returns the /dev path of the block device a directory lives
// on: for a mounted tenant data dir, its loop device.
//
// The per-tenant IO cap (io.max) is set on this device. Every byte a tenant
// reads from or writes to pb_data goes through its own loop device, under runc
// and under runsc alike, so a cap here bounds exactly that tenant and nobody
// else.
func BlockDeviceOf(dir string) (string, error) {

	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {

		return "", err
	}
	maj, min := unix.Major(uint64(st.Dev)), unix.Minor(uint64(st.Dev))
	if maj == 0 {

		// Anonymous device (tmpfs, overlay, ...): not a block device, and
		// not something io.max can be set on.
		return "", fmt.Errorf("hostfs: %s is not on a block device (dev %d:%d)", dir, maj, min)
	}
	f, err := os.Open(fmt.Sprintf("/sys/dev/block/%d:%d/uevent", maj, min))
	if err != nil {

		return "", fmt.Errorf("hostfs: block device of %s: %w", dir, err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {

		if name, ok := strings.CutPrefix(sc.Text(), "DEVNAME="); ok && name != "" && !strings.Contains(name, "..") {

			return "/dev/" + name, nil
		}
	}
	if err := sc.Err(); err != nil {

		return "", err
	}
	return "", fmt.Errorf("hostfs: no DEVNAME for block device %d:%d of %s", maj, min, dir)
}
