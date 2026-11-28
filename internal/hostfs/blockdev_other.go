//go:build !linux

package hostfs

import "errors"

// BlockDeviceOf is unsupported off Linux: the control plane only runs on
// Linux, and a development build on a Mac never holds tenant data.
func BlockDeviceOf(string) (string, error) {

	return "", errors.New("hostfs: block devices are only resolved on linux")
}
