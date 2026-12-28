package main

import (
	"embed"
	"log"

	ipcclient "KiskaLE/RustDesk-ID/internal/ipc/client"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	backend := NewUIBackend()
	lockID := "fleetctl-ui-91bf5ebf-3a32-43e9-bd9c-cbcefb58d57c"
	if ipcclient.Elevated() {
		lockID += "-admin"
	}
	err := wails.Run(&options.App{
		Title:            "FleetCtrl",
		Width:            1180,
		Height:           760,
		MinWidth:         900,
		MinHeight:        620,
		DisableResize:    false,
		Frameless:        false,
		BackgroundColour: &options.RGBA{R: 238, G: 238, B: 244, A: 255},
		AssetServer:      &assetserver.Options{Assets: assets, Handler: appIconHandler(backend.ipc)},
		OnStartup:        backend.Startup,
		Bind:             []any{backend},
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: lockID,
			OnSecondInstanceLaunch: func(secondInstanceData options.SecondInstanceData) {
				wailsruntime.WindowUnminimise(backend.ctx)
				wailsruntime.WindowShow(backend.ctx)
			},
		},
		Windows: &windows.Options{
			DisableWindowIcon: false,
			Theme:             windows.SystemDefault,
			CustomTheme: &windows.ThemeSettings{
				// Match the Hub background and muted foreground in styles.css.
				DarkModeTitleBar:           windows.RGB(23, 23, 27),
				DarkModeTitleBarInactive:   windows.RGB(23, 23, 27),
				DarkModeTitleText:          windows.RGB(164, 168, 179),
				DarkModeTitleTextInactive:  windows.RGB(164, 168, 179),
				DarkModeBorder:             windows.RGB(23, 23, 27),
				DarkModeBorderInactive:     windows.RGB(23, 23, 27),
				LightModeTitleBar:          windows.RGB(238, 238, 244),
				LightModeTitleBarInactive:  windows.RGB(238, 238, 244),
				LightModeTitleText:         windows.RGB(104, 104, 117),
				LightModeTitleTextInactive: windows.RGB(104, 104, 117),
				LightModeBorder:            windows.RGB(238, 238, 244),
				LightModeBorderInactive:    windows.RGB(238, 238, 244),
			},
			Messages: &windows.Messages{
				InstallationRequired: "Pro spuštění FleetCtrl je potřeba WebView2 Runtime. Po potvrzení se stáhne a nainstaluje.",
				UpdateRequired:       "WebView2 Runtime je potřeba aktualizovat. Po potvrzení se aktualizace stáhne a nainstaluje.",
				MissingRequirements:  "Chybí součást systému",
				Webview2NotInstalled: "WebView2 Runtime není nainstalovaný",
				Error:                "Chyba",
				FailedToInstall:      "WebView2 Runtime se nepodařilo nainstalovat. Obraťte se na správce zařízení.",
				DownloadPage:         "FleetCtrl vyžaduje WebView2 Runtime. Potvrzením otevřete stránku ke stažení.",
				PressOKToInstall:     "Potvrzením zahájíte instalaci.",
				ContactAdmin:         "WebView2 Runtime je nutný ke spuštění FleetCtrl. Obraťte se na správce zařízení.",
				InvalidFixedWebview2: "Nastavený WebView2 Runtime není platný.",
				WebView2ProcessCrash: "Proces WebView2 se ukončil. Spusťte FleetCtrl znovu.",
			},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
