package main

// colorCache keeps one object per key (a GDI brush per colour) and makes a new one
// only when the cached one is gone. walk disposes a brush when the last window that
// uses it goes away, so "gone" is asked of the object itself (alive), not assumed.
type colorCache[K comparable, V any] struct {
	mk    func(K) (V, error)
	alive func(V) bool
	m     map[K]V
	made  int // objects made so far (tests count them)
}

func (c *colorCache[K, V]) get(k K) (V, error) {
	if v, ok := c.m[k]; ok && c.alive(v) {
		return v, nil
	}
	v, err := c.mk(k)
	if err != nil {
		return v, err
	}
	if c.m == nil {
		c.m = map[K]V{}
	}
	c.m[k] = v
	c.made++
	return v, nil
}
