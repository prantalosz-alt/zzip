package main

import (
	"image"
	"image/draw"
	"image/png"
	"os"
	"testing"
)

func TestPreviewWidgets(t *testing.T) {
	sc := 1.0
	out := image.NewRGBA(image.Rect(0, 0, 760, 720))
	draw.Draw(out, out.Bounds(), image.NewUniform(cBg), image.Point{}, draw.Src)
	put := func(c *canvas, x, y int) {
		draw.Draw(out, c.img.Bounds().Add(image.Pt(x, y)), c.img, image.Point{}, draw.Src)
	}
	put(renderHeader(760, 100, lockState{t: 1.3}, sc), 0, 0)
	put(renderHeader(370, 100, lockState{t: 2, shackle: 1, spin: 1}, sc), 0, 105)
	put(renderHeader(370, 100, lockState{t: 2, tone: 1, flash: 0.8}, sc), 385, 105)
	put(renderProgress(700, 10, 0.62, false, 1.1, 0, cBg, sc), 20, 400)
	put(renderProgress(700, 10, 0, true, 0.7, 0, cBg, sc), 20, 420)
	put(renderProgress(700, 10, 1, false, 0, 1, cBg, sc), 20, 440)
	put(renderStrength(300, 8, 0.35, cBg, sc), 20, 470)
	put(renderStrength(300, 8, 1, cBg, sc), 400, 470)
	put(renderNav(220, 5*46, 5, 46, 1.4, 3, 1, []int{iconLock, iconUnlock, iconPeople, iconMail, iconSearch}, sc), 520, 280)
	put(renderSideFooter(220, footerHeight, true, true, footSettings, 1, sc), 20, 490-footerHeight+60)
	f, _ := os.Create("/tmp/widgets.png")
	png.Encode(f, out)
	f.Close()
}
