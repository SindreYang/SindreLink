package main

import (
	"context"
	"errors"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"github.com/SindreYang/SindreLink/internal/mesh"
)

func meshPanel(cfg mesh.ClientConfig) fyne.CanvasObject {
	code := widget.NewEntry()
	code.SetPlaceHolder("6 位数字入网码")
	status := widget.NewLabel("请输入管理员提供的入网码")
	status.Wrapping = fyne.TextWrapWord
	var b *widget.Button
	join := func() {
		if b.Disabled() {
			return
		}
		value := code.Text
		b.Disable()
		code.Disable()
		status.SetText("正在加入…")
		go func() {
			err := mesh.JoinManagedClient(context.Background(), cfg, value)
			fyne.Do(func() {
				if err == nil || errors.Is(err, mesh.ErrRegistered) {
					code.SetText("")
					status.SetText("已连接")
					return
				}
				code.Enable()
				b.Enable()
				status.SetText(err.Error())
			})
		}()
	}
	b = widget.NewButton("加入私有网络", join)
	code.OnSubmitted = func(string) { join() }
	return container.NewVBox(widget.NewLabelWithStyle("私有组网", fyne.TextAlignCenter, fyne.TextStyle{Bold: true}), code, b, status)
}
