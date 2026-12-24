//go:build windows

package main

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"kcp-over-tcp-desktop/internal/app"
	"kcp-over-tcp-desktop/internal/platform"
	"kcp-over-tcp-desktop/internal/sysproxy"
)

const (
	wmNull        = 0x0000
	wmDestroy     = 0x0002
	wmCommand     = 0x0111
	wmContextMenu = 0x007B
	wmUser        = 0x0400
	wmTrayIcon    = wmUser + 1
	wmUpdateTray  = wmUser + 2
	wmLButtonUp   = 0x0202
	wmLButtonDbl  = 0x0203
	wmRButtonUp   = 0x0205

	nimAdd     = 0x00000000
	nimModify  = 0x00000001
	nimDelete  = 0x00000002
	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString       = 0x00000000
	mfGrayed       = 0x00000001
	mfChecked      = 0x00000008
	mfSeparator    = 0x00000800
	tpmBottomAlign = 0x0020
	tpmRightButton = 0x0002
	tpmReturnCmd   = 0x0100
	tpmNoNotify    = 0x0080

	idStatus     = 1000
	idOpen       = 1001
	idSysProxy   = 1002
	idModeRule   = 1003
	idModeGlobal = 1004
	idModeDirect = 1005
	idToggleCore = 1006
	idAutoStart  = 1007
	idLogs       = 1008
	idFolder     = 1009
	idExit       = 1010

	mutexName = `Local\kcp-over-tcp-desktop-singleton`
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procRegisterClassExW   = user32.NewProc("RegisterClassExW")
	procRegisterWindowMsgW = user32.NewProc("RegisterWindowMessageW")
	procCreateWindowExW    = user32.NewProc("CreateWindowExW")
	procDefWindowProcW     = user32.NewProc("DefWindowProcW")
	procDestroyWindow      = user32.NewProc("DestroyWindow")
	procPostQuitMessage    = user32.NewProc("PostQuitMessage")
	procPostMessageW       = user32.NewProc("PostMessageW")
	procGetMessageW        = user32.NewProc("GetMessageW")
	procTranslateMessage   = user32.NewProc("TranslateMessage")
	procDispatchMessageW   = user32.NewProc("DispatchMessageW")
	procCreatePopupMenu    = user32.NewProc("CreatePopupMenu")
	procAppendMenuW        = user32.NewProc("AppendMenuW")
	procTrackPopupMenu     = user32.NewProc("TrackPopupMenu")
	procDestroyMenu        = user32.NewProc("DestroyMenu")
	procSetForegroundWin   = user32.NewProc("SetForegroundWindow")
	procGetCursorPos       = user32.NewProc("GetCursorPos")
	procCreateIconIndirect = user32.NewProc("CreateIconIndirect")
	procDestroyIcon        = user32.NewProc("DestroyIcon")

	procShellNotifyIconW = shell32.NewProc("Shell_NotifyIconW")
	procCreateBitmap     = gdi32.NewProc("CreateBitmap")
	procDeleteObject     = gdi32.NewProc("DeleteObject")
	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
)

type wndClassExW struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}
type point struct{ X, Y int32 }
type msg struct {
	Hwnd    windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}
type notifyIconDataW struct {
	CbSize           uint32
	Hwnd             windows.Handle
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            windows.Handle
	SzTip            [128]uint16
}
type iconInfo struct {
	FIcon    int32
	XHotspot uint32
	YHotspot uint32
	HbmMask  windows.Handle
	HbmColor windows.Handle
}

var (
	trayURL        string
	trayListen     string
	trayCtrl       *app.Controller
	trayCancel     context.CancelFunc
	iconIdle       windows.Handle
	iconActive     windows.Handle
	wmTaskbarReset uint32
	lastTipKey     string
)

func acquireSingleInstance(uiURL string) (func(), bool) {
	p, err := syscall.UTF16PtrFromString(mutexName)
	if err != nil {
		return func() {}, false
	}
	h, err := windows.CreateMutex(nil, false, p)
	if err == windows.ERROR_ALREADY_EXISTS {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		_ = platform.OpenBrowserApp(uiURL)
		return func() {}, true
	}
	if err != nil {
		return func() {}, false
	}
	return func() { _ = windows.CloseHandle(h) }, false
}

func createShieldIcon(active bool) windows.Handle {
	const w, h = 16, 16
	pixels := make([]uint32, w*h)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			dx := x - 7
			if x > 7 {
				dx = x - 8
			}
			inside := (y >= 1 && y <= 8 && dx >= -6 && dx <= 6) || (y > 8 && y <= 14 && dx >= -(6-(y-8)) && dx <= 6-(y-8))
			if !inside {
				continue
			}
			isCheck := (y == 8 && x == 5) || (y == 9 && x == 6) || (y == 10 && x == 7) ||
				(y == 9 && x == 8) || (y == 8 && x == 9) || (y == 7 && x == 10) || (y == 6 && x == 11)
			if isCheck {
				pixels[y*w+x] = 0xFFFFFFFF
			} else if active {
				pixels[y*w+x] = (0xFF << 24) | (uint32(16+y) << 16) | (uint32(150+(15-y)*3) << 8) | uint32(105+(15-y)*2)
			} else {
				pixels[y*w+x] = (0xFF << 24) | (uint32(37+y*2) << 16) | (uint32(99+(15-y)*5) << 8) | 235
			}
		}
	}
	hColor, _, _ := procCreateBitmap.Call(w, h, 1, 32, uintptr(unsafe.Pointer(&pixels[0])))
	mask := make([]byte, w*h/8)
	hMask, _, _ := procCreateBitmap.Call(w, h, 1, 1, uintptr(unsafe.Pointer(&mask[0])))
	ii := iconInfo{FIcon: 1, HbmMask: windows.Handle(hMask), HbmColor: windows.Handle(hColor)}
	hIcon, _, _ := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	if hColor != 0 {
		_, _, _ = procDeleteObject.Call(hColor)
	}
	if hMask != 0 {
		_, _, _ = procDeleteObject.Call(hMask)
	}
	return windows.Handle(hIcon)
}

func buildNotifyData(hwnd windows.Handle) (notifyIconDataW, string) {
	rt := trayCtrl.Router.Status()
	sp := sysproxy.Get()
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.Hwnd = hwnd
	nid.UID = 1
	nid.UFlags = nifMessage | nifIcon | nifTip
	nid.UCallbackMessage = wmTrayIcon
	if rt.Running && iconActive != 0 {
		nid.HIcon = iconActive
	} else {
		nid.HIcon = iconIdle
	}
	stateTxt := "已停止"
	if rt.Running {
		stateTxt = "运行中"
	}
	spTxt := "系统代理关"
	if sp.Enabled {
		spTxt = "系统代理开"
	}
	tipText := fmt.Sprintf("kcp-over-tcp Desktop · %s · %s (%s)", stateTxt, spTxt, rt.Mode)
	tip, _ := syscall.UTF16FromString(tipText)
	copy(nid.SzTip[:len(nid.SzTip)-1], tip)
	return nid, tipText
}

func handleCmd(hwnd windows.Handle, cmd uintptr) {
	switch cmd {
	case idOpen:
		go platform.OpenBrowserApp(trayURL)
	case idLogs:
		go platform.OpenBrowserApp(strings.TrimRight(trayURL, "/") + "/?tab=logs")
	case idSysProxy:
		go func() {
			sp := sysproxy.Get()
			if err := trayCtrl.ApplySystemProxy(!sp.Enabled); err != nil {
				trayCtrl.Logs.Add("desktop", "toggle sysproxy failed: "+err.Error())
			}
		}()
	case idModeRule:
		go func() { _ = trayCtrl.SetMode("rule") }()
	case idModeGlobal:
		go func() { _ = trayCtrl.SetMode("global") }()
	case idModeDirect:
		go func() { _ = trayCtrl.SetMode("direct") }()
	case idToggleCore:
		go func() {
			if trayCtrl.Router.Status().Running {
				trayCtrl.StopAll()
			} else {
				_ = trayCtrl.StartAll()
			}
		}()
	case idAutoStart:
		go func() {
			env := trayCtrl.EnvInfo(true)
			_ = platform.SetAutoStart(!env.AutoStartEnabled, trayCtrl.DataDir, trayListen)
			trayCtrl.InvalidateEnv()
		}()
	case idFolder:
		go func() { _ = platform.OpenFolder(trayCtrl.DataDir) }()
	case idExit:
		if trayCancel != nil {
			trayCancel()
		}
		_, _, _ = procDestroyWindow.Call(uintptr(hwnd))
	}
}

func showMenu(hwnd windows.Handle) {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	add := func(flags, id uintptr, text string) {
		p, _ := syscall.UTF16PtrFromString(text)
		_, _, _ = procAppendMenuW.Call(menu, flags, id, uintptr(unsafe.Pointer(p)))
	}
	sep := func() { _, _, _ = procAppendMenuW.Call(menu, mfSeparator, 0, 0) }

	rt := trayCtrl.Router.Status()
	ds := trayCtrl.Settings()
	sp := sysproxy.Get()
	env := trayCtrl.EnvInfo(false)

	lbl := "状态：已停止"
	if rt.Running {
		lbl = fmt.Sprintf("状态：运行中（%s）", ds.Mode)
	}
	add(mfString|mfGrayed, idStatus, lbl)
	sep()
	add(mfString, idOpen, "打开管理面板")
	add(mfString, idLogs, "查看实时日志")
	sep()
	spFlags := uintptr(mfString)
	if sp.Enabled {
		spFlags |= mfChecked
	}
	add(spFlags, idSysProxy, "系统代理")
	modeFlag := func(m string) uintptr {
		if ds.Mode == m {
			return mfString | mfChecked
		}
		return mfString
	}
	add(modeFlag("rule"), idModeRule, "模式：规则分流")
	add(modeFlag("global"), idModeGlobal, "模式：全局代理")
	add(modeFlag("direct"), idModeDirect, "模式：直连")
	sep()
	if rt.Running {
		add(mfString, idToggleCore, "停止服务")
	} else {
		add(mfString, idToggleCore, "启动服务")
	}
	autoFlags := uintptr(mfString)
	if env.AutoStartEnabled {
		autoFlags |= mfChecked
	}
	add(autoFlags, idAutoStart, "开机自启")
	add(mfString, idFolder, "打开配置目录")
	sep()
	add(mfString, idExit, "退出")

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWin.Call(uintptr(hwnd))
	cmd, _, _ := procTrackPopupMenu.Call(menu, tpmBottomAlign|tpmRightButton|tpmReturnCmd|tpmNoNotify, uintptr(pt.X), uintptr(pt.Y), 0, uintptr(hwnd), 0)
	_, _, _ = procPostMessageW.Call(uintptr(hwnd), wmNull, 0, 0)
	if cmd != 0 {
		handleCmd(hwnd, cmd)
	}
}

func wndProc(hwnd windows.Handle, message uint32, wParam, lParam uintptr) uintptr {
	if wmTaskbarReset != 0 && message == wmTaskbarReset {
		nid, _ := buildNotifyData(hwnd)
		_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
		return 0
	}
	switch message {
	case wmUpdateTray:
		nid, key := buildNotifyData(hwnd)
		if key != lastTipKey {
			lastTipKey = key
			_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
		}
		return 0
	case wmTrayIcon:
		switch lParam & 0xFFFF {
		case wmLButtonUp, wmLButtonDbl:
			go platform.OpenBrowserApp(trayURL)
		case wmRButtonUp, wmContextMenu:
			showMenu(hwnd)
		}
		return 0
	case wmCommand:
		handleCmd(hwnd, wParam&0xFFFF)
		return 0
	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(message), wParam, lParam)
	return ret
}

func runEventLoop(ctx context.Context, cancel context.CancelFunc, uiURL, listen string, ctrl *app.Controller) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	trayURL = uiURL
	trayListen = listen
	trayCtrl = ctrl
	trayCancel = cancel

	tbMsg, _ := syscall.UTF16PtrFromString("TaskbarCreated")
	tbRet, _, _ := procRegisterWindowMsgW.Call(uintptr(unsafe.Pointer(tbMsg)))
	wmTaskbarReset = uint32(tbRet)

	hInst, _, _ := procGetModuleHandleW.Call(0)
	clsName, _ := syscall.UTF16PtrFromString("KcpOverTcpDesktopTray")
	iconIdle = createShieldIcon(false)
	iconActive = createShieldIcon(true)
	if iconIdle != 0 {
		defer procDestroyIcon.Call(uintptr(iconIdle))
	}
	if iconActive != 0 {
		defer procDestroyIcon.Call(uintptr(iconActive))
	}
	wc := wndClassExW{Size: uint32(unsafe.Sizeof(wndClassExW{})), WndProc: syscall.NewCallback(wndProc), Instance: windows.Handle(hInst), Icon: iconIdle, ClassName: clsName}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	winName, _ := syscall.UTF16PtrFromString("kcp-over-tcp-desktop")
	hp, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(clsName)), uintptr(unsafe.Pointer(winName)), 0, 0, 0, 0, 0, 0, 0, hInst, 0)
	hwnd := windows.Handle(hp)
	if hwnd == 0 {
		<-ctx.Done()
		return
	}

	nid, key := buildNotifyData(hwnd)
	lastTipKey = key
	_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	defer procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))

	go func() {
		tk := time.NewTicker(2 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				_, _, _ = procPostMessageW.Call(uintptr(hwnd), wmUpdateTray, 0, 0)
			}
		}
	}()

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}
