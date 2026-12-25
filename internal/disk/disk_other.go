//go:build !linux && !darwin

package disk

import "errors"

func Space(string) (free, total uint64, err error) {
	return 0, 0, errors.New("not known on this system")
}
