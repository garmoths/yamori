//go:build linux || darwin

package disk

import "syscall"

// Space returns the bytes an ordinary user may still write and the size of the disk under path.
func Space(path string) (free, total uint64, err error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil {
		return 0, 0, err
	}
	return s.Bavail * uint64(s.Bsize), s.Blocks * uint64(s.Bsize), nil
}
