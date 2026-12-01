package core

import "testing"

// TestParamsBounds pins the edges of Params.valid(). Mutation testing showed
// that loosening the time ceiling or the memory floor went unnoticed, so each
// edge is checked on both sides.
func TestParamsBounds(t *testing.T) {
	cases := []struct {
		name string
		p    Params
		want bool
	}{
		{"max time accepted", Params{MemKiB: 1 << 20, Time: maxTime, Threads: 4}, true},
		{"time above max rejected", Params{MemKiB: 1 << 20, Time: maxTime + 1, Threads: 4}, false},
		{"time zero rejected", Params{MemKiB: 1 << 20, Time: 0, Threads: 4}, false},
		{"memory at 8 KiB per lane accepted", Params{MemKiB: 8 * 4, Time: 1, Threads: 4}, true},
		{"memory below 8 KiB per lane rejected", Params{MemKiB: 8*4 - 1, Time: 1, Threads: 4}, false},
		{"memory zero rejected", Params{MemKiB: 0, Time: 1, Threads: 1}, false},
		{"memory above max rejected", Params{MemKiB: maxMemKiB + 1, Time: 1, Threads: 4}, false},
		{"zero threads rejected", Params{MemKiB: 1 << 20, Time: 1, Threads: 0}, false},
	}
	for _, c := range cases {
		if got := c.p.valid(); got != c.want {
			t.Errorf("%s: valid() = %v, want %v", c.name, got, c.want)
		}
	}
}
