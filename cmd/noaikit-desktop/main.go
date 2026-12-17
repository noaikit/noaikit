//go:build darwin || windows || desktop

package main

import (
	"bytes"
	"embed"
	"image"
	"image/color"
	"image/png"
	"log/slog"
	"runtime"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"github.com/noaikit/noaikit/internal/relock"
)

//go:embed assets
var assets embed.FS

type Native struct {
	window   *application.WebviewWindow
	recovery recoveryClipboard
}

func (n *Native) Choose() (string, error) {
	return application.Get().Dialog.OpenFile().CanChooseDirectories(true).CanChooseFiles(false).PromptForSingleSelection()
}
func (n *Native) Copy(key string, autoClear bool) bool {
	return application.InvokeSyncWithResult(func() bool { return n.recovery.copy(key, autoClear) })
}
func (n *Native) Print() error { return n.window.Print() }

func trayIcon() []byte {
	img := image.NewNRGBA(image.Rect(0, 0, 36, 36))
	ink := color.NRGBA{A: 255}
	if runtime.GOOS != "darwin" {
		ink = color.NRGBA{R: 35, G: 177, B: 139, A: 255}
	}
	for y := 2; y < 34; y++ {
		for x := 3; x < 33; x++ {
			radius := (x-18)*(x-18) + (y-12)*(y-12)
			shackle := y <= 14 && radius <= 100 && radius >= 36
			body := y >= 13 && x >= 5 && x <= 31 && !(x >= 16 && x <= 20 && y >= 19 && y <= 27)
			if shackle || body {
				img.SetNRGBA(x, y, ink)
			}
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		panic(err)
	}
	return out.Bytes()
}

func main() {
	relock.Handle()
	svc := &Service{}
	native := &Native{}
	app := application.New(application.Options{
		Name:       "NoAIKit",
		Assets:     application.AssetOptions{Handler: application.BundledAssetFileServer(assets), DisableLogging: true},
		Services:   []application.Service{application.NewService(svc), application.NewService(native)},
		Mac:        application.MacOptions{ActivationPolicy: application.ActivationPolicyAccessory},
		Logger:     slog.New(slog.DiscardHandler),
		OnShutdown: func() { native.recovery.clearIfCurrent(); svc.CloseViewer() },
	})
	native.recovery = recoveryClipboard{
		board: app.Clipboard,
		schedule: func(delay time.Duration, fn func()) *time.Timer {
			return time.AfterFunc(delay, func() { application.InvokeAsync(fn) })
		},
		notify: func(status string) { app.Event.Emit("clipboard-status", map[string]string{"message": status}) },
	}
	svc.progress = func(done, total int) { app.Event.Emit("progress", map[string]int{"done": done, "total": total}) }
	svc.expired = func() { app.Event.Emit("expired") }
	win := app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title: "NoAIKit", Width: 590, Height: 650, MinWidth: 480, MinHeight: 530,
		EnableFileDrop: true, DefaultContextMenuDisabled: true, DevToolsEnabled: false,
	})
	native.window = win
	win.OnWindowEvent(events.Common.WindowFilesDropped, func(e *application.WindowEvent) {
		app.Event.Emit("folders", map[string]any{"paths": e.Context().DroppedFiles()})
	})
	win.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		e.Cancel()
		win.Hide()
		svc.CloseViewer()
		app.Event.Emit("hidden")
	})
	tray := app.SystemTray.New()
	if runtime.GOOS == "darwin" {
		tray.SetTemplateIcon(trayIcon())
	} else {
		tray.SetIcon(trayIcon())
	}
	menu := app.NewMenu()
	menu.Add("Open NoAIKit").OnClick(func(*application.Context) { win.Show(); win.Focus() })
	menu.AddSeparator()
	menu.Add("Quit NoAIKit").OnClick(func(*application.Context) { app.Quit() })
	tray.SetMenu(menu)
	if err := app.Run(); err != nil {
		panic(err)
	}
}
