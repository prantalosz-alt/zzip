package main

// The page header (docs/ui-style.md): the title and «date · context» on the left, the
// page's pills on the right; when they do not fit next to the title (narrow window,
// A+), the pills go under it.

import (
	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

func (a *app) headerRow(acts []Widget) Composite {
	return Composite{
		AssignTo:      &a.hdrRow,
		Layout:        HBox{MarginsZero: true, Spacing: 16, Alignment: AlignHNearVNear},
		Children:      append([]Widget{a.hdr.widget()}, acts...),
		OnSizeChanged: func() { a.headerFit() },
	}
}

// headerFit puts the visible page's pills next to the title or under it.
//
// It runs from OnSizeChanged, and everything it does here (a new layout, a new maximum
// width) asks for another layout, which changes sizes again and comes straight back:
// so it is guarded against reentrancy, decides the mode with a dead band (headerMode)
// so the mode cannot oscillate, and writes nothing that is already set. SetLayout on a
// container is also the call that overflowed the stack in 2.6.0 (see the patch in
// deps/walk/layout.go): it is used only when the mode truly changes.
func (a *app) headerFit() {
	if a.hdrRow == nil || a.hdr == nil || a.hdr.cw == nil || a.hdrFitting {
		return
	}
	a.hdrFitting = true
	defer func() { a.hdrFitting = false }()
	var acts *walk.Composite
	for p, c := range a.hdrActs {
		if c != nil && p == a.page {
			acts = c
		}
	}
	sc := float64(a.hdrRow.DPI()) / 96
	b := newUIB(1, uiPage, sc, uiFS, uiM())
	actsW := 0
	if acts != nil {
		ch := acts.Children()
		for i := 0; i < ch.Len(); i++ {
			if pb, ok := ch.At(i).(*walk.PushButton); ok && pb.Visible() {
				w, _ := ownSize(plainLabel(pb.Text()), ownSpec{Icon: -1}, 0, sc, uiFS, uiM())
				actsW += int(w + 8*sc)
			}
		}
	}
	need := int(b.tw(dfTitle, plainLabel(T(pageNames[a.page]))) + 160*sc + float64(actsW))
	mode := headerMode(a.hdrRow.ClientBoundsPixels().Width, need, actsW, a.hdrWide)
	maxW := 0 // stacked: the pills keep their own width instead of filling the row
	if mode == 2 && actsW > 0 {
		maxW = actsW + 8
	}
	if acts != nil && (acts != a.hdrActsOn || maxW != a.hdrActsMax) { // already set: writing it again only asks for a layout
		a.hdrActsOn, a.hdrActsMax = acts, maxW
		acts.SetMinMaxSizePixels(walk.Size{}, walk.Size{Width: maxW})
	}
	if mode == a.hdrWide {
		return
	}
	a.hdrWide = mode
	// one repaint for the whole change, not one per widget the new layout moves
	a.hdrRow.SetSuspended(true)
	defer func() {
		a.hdrRow.SetSuspended(false) // repaints the row and lays it out once
		ch := a.hdrRow.Children()    // WM_SETREDRAW off and on again: ask the pills too
		for i := 0; i < ch.Len(); i++ {
			ch.At(i).Invalidate()
		}
	}()
	var l walk.Layout
	if mode == 2 {
		v := walk.NewVBoxLayout()
		v.SetSpacing(8)
		l = v
	} else {
		h := walk.NewHBoxLayout()
		h.SetSpacing(16)
		h.SetAlignment(walk.AlignHNearVNear)
		l = h
	}
	l.SetMargins(walk.Margins{})
	a.hdrRow.SetLayout(l)
}
