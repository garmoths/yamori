package disk

import "testing"

func TestLow(t *testing.T) {
	const gb = 1 << 30
	for _, c := range []struct {
		free, total uint64
		want        bool
	}{{0, 0, false}, {2 * gb, 20 * gb, false}, {gb / 2, 20 * gb, true}, {6 * gb, 4000 * gb, false}, {4 * gb, 4000 * gb, true}} {
		if got := Low(c.free, c.total); got != c.want {
			t.Errorf("Low(%d, %d) = %v", c.free, c.total, got)
		}
	}
	if free, total, err := Space(t.TempDir()); err == nil && (total == 0 || free > total) {
		t.Errorf("%d of %d", free, total)
	}
}
