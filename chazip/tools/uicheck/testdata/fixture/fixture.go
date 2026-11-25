// Package fixture is what uicheck's own test is run over: the shapes the walker has to
// get right. A line marked «want» below is one the checker must report.
package fixture

type widget struct{}

func (w *widget) SizeChanged() *event          {}
func (w *widget) RequestLayout()               {}
func (w *widget) SetLayout(l int)              {}
func (w *widget) SetBounds(b int)              {}
func (w *widget) SetMinMaxSizePixels(a, b int) {}

type event struct{}

func (e *event) Attach(f func()) {}

func safely(f func()) {}

var c *widget

var state struct{ laying bool }

func hook() {
	c.SizeChanged().Attach(func() { safely(deep1) }) // a literal, a function value
	c.SizeChanged().Attach(indirect)                 // a function by name
	c.SizeChanged().Attach(guarded)
	c.SizeChanged().Attach(silenced)
}

func deep1() { deep2() }

func deep2() { c.RequestLayout() } // want

func indirect() { c.SetLayout(1) } // want

// guarded latches a boolean of its own: it and everything under it are safe.
func guarded() {
	if state.laying {
		return
	}
	state.laying = true
	defer func() { state.laying = false }()
	c.SetBounds(1)
	under()
}

func under() { c.SetMinMaxSizePixels(0, 1) }

func silenced() { c.RequestLayout() } //uicheck:ok on purpose

// notAHandler is never attached to a size signal: its layout calls are its own business.
func notAHandler() { c.RequestLayout() }

// declarative is the other way a handler is hung: a field of a declarative struct.
type composite struct {
	OnSizeChanged func()
}

func page() composite {
	return composite{OnSizeChanged: func() { c.SetBounds(2) }} // want
}
