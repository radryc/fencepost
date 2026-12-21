//go:build windows

package main

import (
	"bytes"
	_ "embed"
	"fmt"
	"image"
	"image/png"
	"math"
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

//go:embed fencepost.png
var setupLogoPNG []byte

var (
	setupLogoOnce sync.Once
	setupLogoImg  image.Image
	setupLogoErr  error
)

func decodeSetupLogo() (image.Image, error) {
	setupLogoOnce.Do(func() {
		setupLogoImg, setupLogoErr = png.Decode(bytes.NewReader(setupLogoPNG))
	})
	return setupLogoImg, setupLogoErr
}

type uiColor struct {
	r, g, b uint8
}

func (c uiColor) colorRef() uint32 {
	return uint32(c.r) | uint32(c.g)<<8 | uint32(c.b)<<16
}

func lerpColor(a, b uiColor, t float64) uiColor {
	t = clamp01(t)
	return uiColor{
		r: uint8(math.Round(float64(a.r) + (float64(b.r)-float64(a.r))*t)),
		g: uint8(math.Round(float64(a.g) + (float64(b.g)-float64(a.g))*t)),
		b: uint8(math.Round(float64(a.b) + (float64(b.b)-float64(a.b))*t)),
	}
}

type uiRect struct {
	x, y, w, h int32
}

func (r uiRect) contains(px, py int32) bool {
	return px >= r.x && py >= r.y && px < r.x+r.w && py < r.y+r.h
}

func (r uiRect) right() int32 {
	return r.x + r.w
}

func (r uiRect) bottom() int32 {
	return r.y + r.h
}

type winRect struct {
	left, top, right, bottom int32
}

func (r uiRect) winRect() winRect {
	return winRect{
		left:   r.x,
		top:    r.y,
		right:  r.x + r.w,
		bottom: r.y + r.h,
	}
}

type bitmapInfoHeader struct {
	biSize          uint32
	biWidth         int32
	biHeight        int32
	biPlanes        uint16
	biBitCount      uint16
	biCompression   uint32
	biSizeImage     uint32
	biXPelsPerMeter int32
	biYPelsPerMeter int32
	biClrUsed       uint32
	biClrImportant  uint32
}

type bitmapInfo struct {
	bmiHeader bitmapInfoHeader
	bmiColors [1]uint32
}

type winIconInfo struct {
	fIcon    int32
	xHotspot uint32
	yHotspot uint32
	hbmMask  uintptr
	hbmColor uintptr
}

var (
	canvasGdi32  = windows.NewLazySystemDLL("gdi32.dll")
	canvasUser32 = windows.NewLazySystemDLL("user32.dll")

	procCreateCompatibleDC = canvasGdi32.NewProc("CreateCompatibleDC")
	procDeleteDC           = canvasGdi32.NewProc("DeleteDC")
	procSelectObject       = canvasGdi32.NewProc("SelectObject")
	procDeleteObject       = canvasGdi32.NewProc("DeleteObject")
	procCreateDIBSection   = canvasGdi32.NewProc("CreateDIBSection")
	procCreateBitmap       = canvasGdi32.NewProc("CreateBitmap")
	procCreateIconIndirect = canvasUser32.NewProc("CreateIconIndirect")
)

type dibCanvas struct {
	w, h   int
	hdc    uintptr
	hbm    uintptr
	oldObj uintptr
	pixels []byte
}

func newDIBCanvas(w, h int) (*dibCanvas, error) {
	if w <= 0 || h <= 0 {
		return nil, fmt.Errorf("invalid canvas dimensions %dx%d", w, h)
	}
	hdc, _, err := procCreateCompatibleDC.Call(0)
	if hdc == 0 {
		return nil, fmt.Errorf("CreateCompatibleDC: %w", err)
	}
	bi := bitmapInfo{
		bmiHeader: bitmapInfoHeader{
			biSize:      uint32(unsafe.Sizeof(bitmapInfoHeader{})),
			biWidth:     int32(w),
			biHeight:    -int32(h), // top-down DIB
			biPlanes:    1,
			biBitCount:  32,
			biSizeImage: uint32(w * h * 4),
		},
	}
	var bits unsafe.Pointer
	hbm, _, err := procCreateDIBSection.Call(
		hdc,
		uintptr(unsafe.Pointer(&bi)),
		0, // DIB_RGB_COLORS
		uintptr(unsafe.Pointer(&bits)),
		0,
		0,
	)
	if hbm == 0 || bits == nil {
		_, _, _ = procDeleteDC.Call(hdc)
		return nil, fmt.Errorf("CreateDIBSection: %w", err)
	}
	oldObj, _, _ := procSelectObject.Call(hdc, hbm)
	pixels := unsafe.Slice((*byte)(bits), w*h*4)
	return &dibCanvas{
		w:      w,
		h:      h,
		hdc:    hdc,
		hbm:    hbm,
		oldObj: oldObj,
		pixels: pixels,
	}, nil
}

func (c *dibCanvas) destroy() {
	if c == nil {
		return
	}
	if c.hdc != 0 && c.oldObj != 0 {
		_, _, _ = procSelectObject.Call(c.hdc, c.oldObj)
		c.oldObj = 0
	}
	if c.hbm != 0 {
		_, _, _ = procDeleteObject.Call(c.hbm)
		c.hbm = 0
	}
	if c.hdc != 0 {
		_, _, _ = procDeleteDC.Call(c.hdc)
		c.hdc = 0
	}
	c.pixels = nil
}

func (c *dibCanvas) clear(col uiColor) {
	b, g, r := col.b, col.g, col.r
	p := c.pixels
	for i := 0; i+3 < len(p); i += 4 {
		p[i+0] = b
		p[i+1] = g
		p[i+2] = r
		p[i+3] = 255
	}
}

func (c *dibCanvas) copyFrom(src []byte) {
	if len(src) == len(c.pixels) {
		copy(c.pixels, src)
	}
}

func (c *dibCanvas) blendPixel(x, y int, col uiColor, alpha float64) {
	if x < 0 || y < 0 || x >= c.w || y >= c.h || alpha <= 0 {
		return
	}
	if alpha > 1 {
		alpha = 1
	}
	idx := (y*c.w + x) * 4
	inv := 1.0 - alpha
	p := c.pixels
	p[idx+0] = byte(float64(p[idx+0])*inv + float64(col.b)*alpha + 0.5)
	p[idx+1] = byte(float64(p[idx+1])*inv + float64(col.g)*alpha + 0.5)
	p[idx+2] = byte(float64(p[idx+2])*inv + float64(col.r)*alpha + 0.5)
	p[idx+3] = 255
}

func (c *dibCanvas) clampBounds(x0, y0, x1, y1 int) (int, int, int, int) {
	if x0 < 0 {
		x0 = 0
	}
	if y0 < 0 {
		y0 = 0
	}
	if x1 > c.w {
		x1 = c.w
	}
	if y1 > c.h {
		y1 = c.h
	}
	return x0, y0, x1, y1
}

func roundedRectSDF(px, py, cx, cy, hw, hh, rad float64) float64 {
	dx := math.Abs(px-cx) - (hw - rad)
	dy := math.Abs(py-cy) - (hh - rad)
	ox := dx
	if ox < 0 {
		ox = 0
	}
	oy := dy
	if oy < 0 {
		oy = 0
	}
	m := dx
	if dy > m {
		m = dy
	}
	if m > 0 {
		m = 0
	}
	return math.Hypot(ox, oy) + m - rad
}

func (c *dibCanvas) fillRadialGlow(cx, cy, rx, ry float64, col uiColor, maxAlpha float64) {
	if rx <= 0 || ry <= 0 || maxAlpha <= 0 {
		return
	}
	x0, y0, x1, y1 := c.clampBounds(int(math.Floor(cx-rx)), int(math.Floor(cy-ry)), int(math.Ceil(cx+rx))+1, int(math.Ceil(cy+ry))+1)
	invRx := 1.0 / rx
	invRy := 1.0 / ry
	for y := y0; y < y1; y++ {
		ny := (float64(y) + 0.5 - cy) * invRy
		ny2 := ny * ny
		if ny2 >= 1.0 {
			continue
		}
		for x := x0; x < x1; x++ {
			nx := (float64(x) + 0.5 - cx) * invRx
			d2 := nx*nx + ny2
			if d2 >= 1.0 {
				continue
			}
			t := 1.0 - math.Sqrt(d2)
			a := t * t * maxAlpha
			c.blendPixel(x, y, col, a)
		}
	}
}

func (c *dibCanvas) fillRoundedRect(r uiRect, radius float64, col uiColor, alpha float64) {
	if r.w <= 0 || r.h <= 0 || alpha <= 0 {
		return
	}
	hw := float64(r.w) / 2.0
	hh := float64(r.h) / 2.0
	if radius > hw {
		radius = hw
	}
	if radius > hh {
		radius = hh
	}
	if radius < 0 {
		radius = 0
	}
	cx := float64(r.x) + hw
	cy := float64(r.y) + hh
	x0, y0, x1, y1 := c.clampBounds(int(r.x)-1, int(r.y)-1, int(r.x+r.w)+1, int(r.y+r.h)+1)
	for y := y0; y < y1; y++ {
		py := float64(y) + 0.5
		for x := x0; x < x1; x++ {
			px := float64(x) + 0.5
			d := roundedRectSDF(px, py, cx, cy, hw, hh, radius)
			cov := clamp01(0.5 - d)
			if cov > 0 {
				c.blendPixel(x, y, col, cov*alpha)
			}
		}
	}
}

func (c *dibCanvas) fillRoundedRectGradient(r uiRect, radius float64, left, right uiColor) {
	if r.w <= 0 || r.h <= 0 {
		return
	}
	hw := float64(r.w) / 2.0
	hh := float64(r.h) / 2.0
	if radius > hw {
		radius = hw
	}
	if radius > hh {
		radius = hh
	}
	if radius < 0 {
		radius = 0
	}
	cx := float64(r.x) + hw
	cy := float64(r.y) + hh
	span := float64(r.w)
	if span < 1 {
		span = 1
	}
	x0, y0, x1, y1 := c.clampBounds(int(r.x)-1, int(r.y)-1, int(r.x+r.w)+1, int(r.y+r.h)+1)
	for y := y0; y < y1; y++ {
		py := float64(y) + 0.5
		for x := x0; x < x1; x++ {
			px := float64(x) + 0.5
			d := roundedRectSDF(px, py, cx, cy, hw, hh, radius)
			cov := clamp01(0.5 - d)
			if cov > 0 {
				t := (px - float64(r.x)) / span
				c.blendPixel(x, y, lerpColor(left, right, t), cov)
			}
		}
	}
}

func (c *dibCanvas) fillRoundedRectShimmer(r uiRect, radius, shimX, halfW float64, col uiColor, maxAlpha float64) {
	if r.w <= 0 || r.h <= 0 || halfW <= 0 || maxAlpha <= 0 {
		return
	}
	hw := float64(r.w) / 2.0
	hh := float64(r.h) / 2.0
	if radius > hw {
		radius = hw
	}
	if radius > hh {
		radius = hh
	}
	if radius < 0 {
		radius = 0
	}
	cx := float64(r.x) + hw
	cy := float64(r.y) + hh
	x0, y0, x1, y1 := c.clampBounds(int(r.x)-1, int(r.y)-1, int(r.x+r.w)+1, int(r.y+r.h)+1)
	for y := y0; y < y1; y++ {
		py := float64(y) + 0.5
		for x := x0; x < x1; x++ {
			px := float64(x) + 0.5
			dist := math.Abs(px - shimX)
			if dist >= halfW {
				continue
			}
			d := roundedRectSDF(px, py, cx, cy, hw, hh, radius)
			cov := clamp01(0.5 - d)
			if cov > 0 {
				t := 1.0 - dist/halfW
				c.blendPixel(x, y, col, cov*t*t*maxAlpha)
			}
		}
	}
}

func (c *dibCanvas) strokeRoundedRect(r uiRect, radius, width float64, col uiColor, alpha float64) {
	if r.w <= 0 || r.h <= 0 || width <= 0 || alpha <= 0 {
		return
	}
	hw := float64(r.w) / 2.0
	hh := float64(r.h) / 2.0
	if radius > hw {
		radius = hw
	}
	if radius > hh {
		radius = hh
	}
	if radius < 0 {
		radius = 0
	}
	cx := float64(r.x) + hw
	cy := float64(r.y) + hh
	halfW := width / 2.0
	pad := int(math.Ceil(width)) + 1
	x0, y0, x1, y1 := c.clampBounds(int(r.x)-pad, int(r.y)-pad, int(r.x+r.w)+pad, int(r.y+r.h)+pad)
	for y := y0; y < y1; y++ {
		py := float64(y) + 0.5
		for x := x0; x < x1; x++ {
			px := float64(x) + 0.5
			d := roundedRectSDF(px, py, cx, cy, hw, hh, radius)
			// Center the stroke on the inner edge so borders sit flush inside the rect.
			ringDist := math.Abs(d+halfW) - halfW
			cov := clamp01(0.5 - ringDist)
			if cov > 0 {
				c.blendPixel(x, y, col, cov*alpha)
			}
		}
	}
}

func (c *dibCanvas) fillCircle(cx, cy, radius float64, col uiColor, alpha float64) {
	if radius <= 0 || alpha <= 0 {
		return
	}
	x0, y0, x1, y1 := c.clampBounds(int(math.Floor(cx-radius-1)), int(math.Floor(cy-radius-1)), int(math.Ceil(cx+radius+1)), int(math.Ceil(cy+radius+1)))
	for y := y0; y < y1; y++ {
		dy := float64(y) + 0.5 - cy
		for x := x0; x < x1; x++ {
			dx := float64(x) + 0.5 - cx
			d := math.Hypot(dx, dy) - radius
			cov := clamp01(0.5 - d)
			if cov > 0 {
				c.blendPixel(x, y, col, cov*alpha)
			}
		}
	}
}

func (c *dibCanvas) strokeArc(cx, cy, radius, thickness, startDeg, sweepDeg float64, col uiColor) {
	if radius <= 0 || thickness <= 0 || sweepDeg <= 0 {
		return
	}
	if sweepDeg > 360 {
		sweepDeg = 360
	}
	halfT := thickness / 2.0
	reach := radius + halfT + 2
	x0, y0, x1, y1 := c.clampBounds(int(math.Floor(cx-reach)), int(math.Floor(cy-reach)), int(math.Ceil(cx+reach)), int(math.Ceil(cy+reach)))
	startNorm := math.Mod(startDeg, 360)
	if startNorm < 0 {
		startNorm += 360
	}
	endRad := (startNorm + sweepDeg) * math.Pi / 180.0
	startRad := startNorm * math.Pi / 180.0
	sx, sy := cx+math.Cos(startRad)*radius, cy+math.Sin(startRad)*radius
	ex, ey := cx+math.Cos(endRad)*radius, cy+math.Sin(endRad)*radius
	for y := y0; y < y1; y++ {
		py := float64(y) + 0.5
		dy := py - cy
		for x := x0; x < x1; x++ {
			px := float64(x) + 0.5
			dx := px - cx
			dist := math.Hypot(dx, dy)
			ringD := math.Abs(dist-radius) - halfT
			if ringD > 1.0 {
				continue
			}
			ang := math.Atan2(dy, dx) * 180.0 / math.Pi
			rel := math.Mod(ang-startNorm, 360)
			if rel < 0 {
				rel += 360
			}
			var d float64
			if rel <= sweepDeg {
				d = ringD
			} else {
				capStart := math.Hypot(px-sx, py-sy) - halfT
				capEnd := math.Hypot(px-ex, py-ey) - halfT
				d = capStart
				if capEnd < d {
					d = capEnd
				}
			}
			cov := clamp01(0.5 - d)
			if cov > 0 {
				c.blendPixel(x, y, col, cov)
			}
		}
	}
}

func (c *dibCanvas) drawSegment(x0, y0, x1, y1, thickness float64, col uiColor, alpha float64) {
	if thickness <= 0 || alpha <= 0 {
		return
	}
	halfT := thickness / 2.0
	minX := int(math.Floor(math.Min(x0, x1) - halfT - 1))
	maxX := int(math.Ceil(math.Max(x0, x1) + halfT + 1))
	minY := int(math.Floor(math.Min(y0, y1) - halfT - 1))
	maxY := int(math.Ceil(math.Max(y0, y1) + halfT + 1))
	minX, minY, maxX, maxY = c.clampBounds(minX, minY, maxX, maxY)
	vx := x1 - x0
	vy := y1 - y0
	lenSq := vx*vx + vy*vy
	for y := minY; y < maxY; y++ {
		py := float64(y) + 0.5
		for x := minX; x < maxX; x++ {
			px := float64(x) + 0.5
			var t float64
			if lenSq > 0 {
				t = clamp01(((px-x0)*vx + (py-y0)*vy) / lenSq)
			}
			projX := x0 + vx*t
			projY := y0 + vy*t
			d := math.Hypot(px-projX, py-projY) - halfT
			cov := clamp01(0.5 - d)
			if cov > 0 {
				c.blendPixel(x, y, col, cov*alpha)
			}
		}
	}
}

func (c *dibCanvas) drawCheckmark(cx, cy, size, thickness float64, col uiColor) {
	x1, y1 := cx-size*0.38, cy+size*0.02
	x2, y2 := cx-size*0.10, cy+size*0.30
	x3, y3 := cx+size*0.40, cy-size*0.26
	c.drawSegment(x1, y1, x2, y2, thickness, col, 1.0)
	c.drawSegment(x2, y2, x3, y3, thickness, col, 1.0)
}

func (c *dibCanvas) drawCross(cx, cy, size, thickness float64, col uiColor) {
	d := size * 0.28
	c.drawSegment(cx-d, cy-d, cx+d, cy+d, thickness, col, 1.0)
	c.drawSegment(cx+d, cy-d, cx-d, cy+d, thickness, col, 1.0)
}

func (c *dibCanvas) drawHLine(x0, x1, y int32, col uiColor) {
	if y < 0 || int(y) >= c.h {
		return
	}
	if x0 < 0 {
		x0 = 0
	}
	if int(x1) > c.w {
		x1 = int32(c.w)
	}
	row := int(y) * c.w * 4
	p := c.pixels
	for x := int(x0); x < int(x1); x++ {
		idx := row + x*4
		p[idx+0] = col.b
		p[idx+1] = col.g
		p[idx+2] = col.r
		p[idx+3] = 255
	}
}

func (c *dibCanvas) drawRoundedImage(r uiRect, radius float64, src image.Image, border uiColor, borderAlpha float64) {
	if src == nil || r.w <= 0 || r.h <= 0 {
		return
	}
	bounds := src.Bounds()
	sw := bounds.Dx()
	sh := bounds.Dy()
	if sw <= 0 || sh <= 0 {
		return
	}
	hw := float64(r.w) / 2.0
	hh := float64(r.h) / 2.0
	if radius > hw {
		radius = hw
	}
	if radius > hh {
		radius = hh
	}
	cx := float64(r.x) + hw
	cy := float64(r.y) + hh
	dw := int(r.w)
	dh := int(r.h)
	for dy := 0; dy < dh; dy++ {
		py := int(r.y) + dy
		if py < 0 || py >= c.h {
			continue
		}
		sy0 := bounds.Min.Y + (dy*sh)/dh
		sy1 := bounds.Min.Y + ((dy+1)*sh)/dh
		if sy1 <= sy0 {
			sy1 = sy0 + 1
		}
		if sy1 > bounds.Max.Y {
			sy1 = bounds.Max.Y
		}
		for dx := 0; dx < dw; dx++ {
			px := int(r.x) + dx
			if px < 0 || px >= c.w {
				continue
			}
			d := roundedRectSDF(float64(px)+0.5, float64(py)+0.5, cx, cy, hw, hh, radius)
			cov := clamp01(0.5 - d)
			if cov <= 0 {
				continue
			}
			sx0 := bounds.Min.X + (dx*sw)/dw
			sx1 := bounds.Min.X + ((dx+1)*sw)/dw
			if sx1 <= sx0 {
				sx1 = sx0 + 1
			}
			if sx1 > bounds.Max.X {
				sx1 = bounds.Max.X
			}
			var sr, sg, sb, sa, count float64
			for sy := sy0; sy < sy1; sy++ {
				for sx := sx0; sx < sx1; sx++ {
					cr, cg, cb, ca := src.At(sx, sy).RGBA()
					sr += float64(cr) / 257.0
					sg += float64(cg) / 257.0
					sb += float64(cb) / 257.0
					sa += float64(ca) / 257.0
					count++
				}
			}
			if count == 0 {
				continue
			}
			alpha := cov * (sa / count) / 255.0
			col := uiColor{
				r: uint8(clamp255(sr / count)),
				g: uint8(clamp255(sg / count)),
				b: uint8(clamp255(sb / count)),
			}
			if borderAlpha > 0 {
				ring := clamp01(1.3 + d)
				if ring > 0 {
					col = lerpColor(col, border, ring*borderAlpha)
				}
			}
			c.blendPixel(px, py, col, alpha)
		}
	}
}

func (c *dibCanvas) savePNG(path string) error {
	img := image.NewNRGBA(image.Rect(0, 0, c.w, c.h))
	src := c.pixels
	dst := img.Pix
	for i := 0; i+3 < len(src); i += 4 {
		dst[i+0] = src[i+2]
		dst[i+1] = src[i+1]
		dst[i+2] = src[i+0]
		dst[i+3] = 255
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return png.Encode(f, img)
}

func createAppIcon(src image.Image, size int) (uintptr, error) {
	if src == nil || size <= 0 {
		return 0, fmt.Errorf("invalid icon source or size")
	}
	bi := bitmapInfo{
		bmiHeader: bitmapInfoHeader{
			biSize:     uint32(unsafe.Sizeof(bitmapInfoHeader{})),
			biWidth:    int32(size),
			biHeight:   -int32(size),
			biPlanes:   1,
			biBitCount: 32,
		},
	}
	var bits unsafe.Pointer
	hColor, _, err := procCreateDIBSection.Call(
		0,
		uintptr(unsafe.Pointer(&bi)),
		0,
		uintptr(unsafe.Pointer(&bits)),
		0,
		0,
	)
	if hColor == 0 || bits == nil {
		return 0, fmt.Errorf("CreateDIBSection: %w", err)
	}
	defer procDeleteObject.Call(hColor)

	pixels := unsafe.Slice((*byte)(bits), size*size*4)
	bounds := src.Bounds()
	sw, sh := bounds.Dx(), bounds.Dy()
	half := float64(size) / 2.0
	rad := float64(size) * 0.20
	for y := 0; y < size; y++ {
		sy0 := bounds.Min.Y + (y*sh)/size
		sy1 := bounds.Min.Y + ((y+1)*sh)/size
		if sy1 <= sy0 {
			sy1 = sy0 + 1
		}
		if sy1 > bounds.Max.Y {
			sy1 = bounds.Max.Y
		}
		for x := 0; x < size; x++ {
			sx0 := bounds.Min.X + (x*sw)/size
			sx1 := bounds.Min.X + ((x+1)*sw)/size
			if sx1 <= sx0 {
				sx1 = sx0 + 1
			}
			if sx1 > bounds.Max.X {
				sx1 = bounds.Max.X
			}
			var sr, sg, sb, sa, count float64
			for sy := sy0; sy < sy1; sy++ {
				for sx := sx0; sx < sx1; sx++ {
					cr, cg, cb, ca := src.At(sx, sy).RGBA()
					sr += float64(cr) / 257.0
					sg += float64(cg) / 257.0
					sb += float64(cb) / 257.0
					sa += float64(ca) / 257.0
					count++
				}
			}
			d := roundedRectSDF(float64(x)+0.5, float64(y)+0.5, half, half, half, half, rad)
			maskA := clamp01(0.5-d) * (sa / count) / 255.0
			r := sr / count
			g := sg / count
			b := sb / count
			ring := clamp01(1.1+d) * 0.35
			r = r*(1-ring) + 34*ring
			g = g*(1-ring) + 211*ring
			b = b*(1-ring) + 238*ring
			idx := (y*size + x) * 4
			pixels[idx+0] = byte(clamp255(b * maskA))
			pixels[idx+1] = byte(clamp255(g * maskA))
			pixels[idx+2] = byte(clamp255(r * maskA))
			pixels[idx+3] = byte(clamp255(maskA * 255.0))
		}
	}

	maskBytes := make([]byte, ((size+7)/8)*size)
	hMask, _, err := procCreateBitmap.Call(
		uintptr(size),
		uintptr(size),
		1,
		1,
		uintptr(unsafe.Pointer(&maskBytes[0])),
	)
	if hMask == 0 {
		return 0, fmt.Errorf("CreateBitmap: %w", err)
	}
	defer procDeleteObject.Call(hMask)

	ii := winIconInfo{
		fIcon:    1,
		hbmMask:  hMask,
		hbmColor: hColor,
	}
	hIcon, _, err := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	if hIcon == 0 {
		return 0, fmt.Errorf("CreateIconIndirect: %w", err)
	}
	return hIcon, nil
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func clamp255(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return math.Round(v)
}
