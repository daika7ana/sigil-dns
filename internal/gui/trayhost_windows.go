//go:build gui && windows

package gui

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/go-gui-org/go-gui/gui/backend/sni"

	"github.com/daika7ana/sigil-dns/internal/ipc"
)

// The tray icon lives in this small process, not in the GUI.  A go-gui window
// creates an OpenGL context, and on a GPU driver that costs ~200 MB of private
// memory even while the window is hidden; the host has no window and no GL, so
// the idle tray costs ~25-30 MB.  The GUI starts it with --tray and quits when the
// window closes; Open relaunches the GUI.
//
// The host's hidden control window is its single-instance guard and exit
// channel.  It stays top-level because the GUI finds it with FindWindowW,
// which cannot see a message-only window.  Elevated like the GUI, so UIPI
// stops a lower-integrity WM_CLOSE.
const (
	trayHostClass = "SigilDNS.TrayHost"

	// trayHostPoll is the lightweight SCM status cadence; trayHostVerify bounds
	// how often a steady-state running service is re-verified over the status
	// pipe.  State or PID transitions always trigger an immediate pipe check.
	trayHostPoll   = 2 * time.Second
	trayHostVerify = 60 * time.Second

	// trayHostGCPercent and trayHostMemoryLimit keep the idle tray process's
	// Go heap small and nudge the background scavenger to decommit unused
	// spans back to Windows.
	trayHostGCPercent   = 25
	trayHostMemoryLimit = 24 << 20

	// trayHostActionTimeout bounds Clear DNS cache in the tray callback, so a
	// stuck service cannot block the tray thread for the client's 2 min.
	trayHostActionTimeout = 10 * time.Second

	// trayHostShellWait/trayHostShellPoll bound the wait for the shell's
	// notification area: the logon task usually starts before Explorer creates
	// it, and an icon added then is never shown.
	trayHostShellWait = 60 * time.Second
	trayHostShellPoll = 250 * time.Millisecond

	// trayHostCreateWait/trayHostCreateWindow bound the icon retries: a host
	// that gives up leaves no trace (no console), and the wait must stay under
	// stopTrayHost's 1 s hand-over.
	trayHostCreateWait   = 500 * time.Millisecond
	trayHostCreateWindow = 60 * time.Second

	// trayHostRetryTries/trayHostRetryWait bound the hand-over between a
	// dying host and its replacement: the new process waits for the old
	// mutex, and the GUI waits for the old control window.
	trayHostRetryTries = 20
	trayHostRetryWait  = 50 * time.Millisecond

	// trayHostStartTimeout bounds the GUI's wait for the new host's icon, so a
	// dead start fails the toggle instead of leaving the switch on with no icon.
	trayHostStartTimeout = 9 * time.Second

	// trayHostStillActive is the STILL_ACTIVE exit code of a live process.
	trayHostStillActive = 259

	wmClose   = 0x0010
	wmDestroy = 0x0002

	errClassAlreadyExists = 1410
	errAlreadyExists      = 183 // ERROR_ALREADY_EXISTS

	// trayHostMutexName is session-local, so each signed-in user can run a
	// tray host.  The mutex is the single-instance guard: it closes the race
	// where the GUI and the logon task start a host at the same moment.
	trayHostMutexName = `Local\SigilDNS.TrayHost`

	// trayHostReadyProp marks the control window once the icon exists, so the
	// GUI never reports a tray that has only its window.
	trayHostReadyProp = "SigilDnsTrayReady"
)

var (
	procRegisterClassExW = user32.NewProc("RegisterClassExW")
	procCreateWindowExW  = user32.NewProc("CreateWindowExW")
	procDefWindowProcW   = user32.NewProc("DefWindowProcW")
	procDestroyWindow    = user32.NewProc("DestroyWindow")
	procGetMessageW      = user32.NewProc("GetMessageW")
	procPeekMessageW     = user32.NewProc("PeekMessageW")
	procTranslateMessage = user32.NewProc("TranslateMessage")
	procDispatchMessageW = user32.NewProc("DispatchMessageW")
	procPostQuitMessage  = user32.NewProc("PostQuitMessage")
	procPostMessageW     = user32.NewProc("PostMessageW")
	procSetPropW         = user32.NewProc("SetPropW")
	procGetPropW         = user32.NewProc("GetPropW")
	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
	procCreateMutexW     = kernel32.NewProc("CreateMutexW")
	procCloseHandle      = kernel32.NewProc("CloseHandle")
)

// wndClassExW mirrors WNDCLASSEXW.
type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

// msgW mirrors MSG.
type msgW struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      pointW
}

type pointW struct{ x, y int32 }

// trayHostWndProc ends the message loop on WM_DESTROY.
var trayHostWndProc = syscall.NewCallback(func(hwnd, msg, wparam, lparam uintptr) uintptr {
	if msg == wmDestroy {
		procPostQuitMessage.Call(0)

		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, msg, wparam, lparam)

	return r
})

// waitForShellTray waits up to timeout for the shell's notification area, and
// returns early on an exit request: it runs before the message loop.
func waitForShellTray(hwnd uintptr, timeout time.Duration) {
	name, err := syscall.UTF16PtrFromString("Shell_TrayWnd")
	if err != nil {
		return
	}
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); {
		if exitRequested(hwnd) {
			return
		}
		if h, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(name)), 0); h != 0 {
			return
		}
		time.Sleep(trayHostShellPoll)
	}
}

// exitRequested reports a queued WM_CLOSE without consuming it, so the caller
// can still exit on it after the wait returns.
func exitRequested(hwnd uintptr) bool {
	var msg msgW
	r, _, _ := procPeekMessageW.Call(
		uintptr(unsafe.Pointer(&msg)), hwnd, wmClose, wmClose, 0) // PM_NOREMOVE

	return r != 0
}

// RunTrayHost runs the tray icon process until its Exit action or a WM_CLOSE
// from the GUI's tray switch.  A second launch is a no-op: the session mutex is
// already held.
func RunTrayHost() (err error) {
	detachConsole()

	owned, err := acquireTrayHost()
	if err != nil {
		return err
	}
	if !owned {
		return nil // another host owns the icon
	}
	defer procCloseHandle.Call(trayHostMutex)

	debug.SetGCPercent(trayHostGCPercent)
	debug.SetMemoryLimit(trayHostMemoryLimit)

	// One message loop on one OS thread, as Win32 requires.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hwnd, err := createTrayHostWindow()
	if err != nil {
		return err
	}
	defer procDestroyWindow.Call(hwnd)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	src := newSource()
	host := &trayHost{src: src}
	icon := &trayHostIcon{onAction: func(action string) { host.action(hwnd, action) }}

	waitForShellTray(hwnd, trayHostShellWait)

	deadline := time.Now().Add(trayHostCreateWindow)
	for {
		if exitRequested(hwnd) {
			return nil
		}
		if err = icon.add(trayStatusText(snapshot{})); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("tray host: %w", err)
		}
		time.Sleep(trayHostCreateWait)
	}
	// Stop the poller before the icon goes: a late update must not re-create it.
	defer func() { cancel(); icon.remove() }()

	// The window exists before the icon does; marking it only now lets the
	// GUI tell a started host from one that failed and is about to exit.
	prop, _ := syscall.UTF16PtrFromString(trayHostReadyProp)
	procSetPropW.Call(hwnd, uintptr(unsafe.Pointer(prop)), 1)

	go pollTrayHost(ctx, src, serviceProcess, time.Now, trayHostPoll, func(status string) {
		icon.update(status)
	})

	var msg msgW
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			return nil // WM_QUIT, or a message-loop error
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

// trayHostIcon owns the live tray icon: the shell can refuse one while it
// rebuilds, so startup retries the create.
type trayHostIcon struct {
	mu       sync.Mutex
	tray     sni.Tray
	id       int
	live     bool // the current id is in the shell's notification area
	closed   bool // the host is exiting; a late poll must not re-add the icon
	status   string
	onAction func(string)
}

// add creates the icon at status.
func (i *trayHostIcon) add(status string) error {
	i.mu.Lock()
	defer i.mu.Unlock()

	i.status = status

	return i.create()
}

// create adds the icon at the current status.  The caller holds i.mu.
func (i *trayHostIcon) create() error {
	i.live = false
	id, err := i.tray.Create(trayConfig(i.status), i.onAction)
	if err != nil {
		return err
	}
	i.id, i.live = id, true

	return nil
}

// update refreshes the tooltip.
func (i *trayHostIcon) update(status string) {
	i.mu.Lock()
	defer i.mu.Unlock()

	if i.closed {
		return
	}
	i.status = status
	i.tray.Update(i.id, trayConfig(status))
}

func (i *trayHostIcon) remove() {
	i.mu.Lock()
	defer i.mu.Unlock()

	i.closed = true
	if !i.live {
		return
	}
	i.tray.Remove(i.id)
	i.live = false
}

// trayHost handles tray menu actions using the shared status source.
type trayHost struct {
	src statusSource
}

// scmQuery queries the service's SCM state without dialing the status pipe.
type scmQuery func() (pid uint32, running, installed bool, state string, err error)

// pollTrayHost keeps the status row current with lightweight SCM checks every
// pollInterval, dialing the status pipe only on transitions into Running, PID
// changes, unverified state, or the periodic trayHostVerify re-verification.
func pollTrayHost(ctx context.Context, src statusSource, query scmQuery, now func() time.Time, pollInterval time.Duration, update func(string)) {
	if query == nil {
		query = serviceProcess
	}
	if now == nil {
		now = time.Now
	}
	if pollInterval <= 0 {
		pollInterval = trayHostPoll
	}

	var (
		last        string
		verifiedPID uint32
		lastVerify  time.Time
	)

	emit := func(snap snapshot) {
		if status := trayStatusText(snap); status != last {
			last = status
			update(status)
		}
	}

	read := func() {
		pid, running, installed, state, err := query()
		if err != nil {
			verifiedPID = 0
			lastVerify = time.Time{}
			emit(snapshot{trust: trustUnverified})
			return
		}
		if !installed {
			verifiedPID = 0
			lastVerify = time.Time{}
			emit(snapshot{trust: trustVerified, scmState: "not installed"})
			return
		}
		if !running {
			verifiedPID = 0
			lastVerify = time.Time{}
			emit(snapshot{trust: trustVerified, installed: true, scmState: state})
			return
		}

		t := now()
		if pid != 0 && pid == verifiedPID && !lastVerify.IsZero() {
			if elapsed := t.Sub(lastVerify); elapsed >= 0 && elapsed < trayHostVerify {
				emit(snapshot{trust: trustVerified, running: true, installed: true, scmState: state})
				return
			}
		}

		snap := readLiveOnce(ctx, src)
		if snap.trust == trustVerified && snap.running && pid != 0 {
			verifiedPID = pid
			lastVerify = t
		} else {
			verifiedPID = 0
			lastVerify = time.Time{}
		}
		emit(snap)
	}

	read() // a real state straight away, not "Unknown"

	tick := time.NewTicker(pollInterval)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			read()
		}
	}
}

func (h *trayHost) openLog() {
	ctx, cancel := context.WithTimeout(context.Background(), trayHostActionTimeout)
	defer cancel()

	if path := logPathFor(ctx, h.src); path != "" {
		_ = openPath(path)
	}
}

// logPathFor resolves the effective log path on demand via a full read,
// returning "" when the summary is unavailable or unverified.
func logPathFor(ctx context.Context, src statusSource) string {
	if src == nil {
		return ""
	}
	snap := readOnce(ctx, src)
	if snap.summary == nil {
		return ""
	}

	return snap.summary.LogPath
}

// action runs one menu choice on sni's tray thread.  It never raises a window
// unless Open was chosen.
func (h *trayHost) action(hwnd uintptr, action string) {
	switch action {
	case "", trayActionOpen:
		if findWindowByTitle(windowTitle) != 0 {
			focusExistingWindow()
			return
		}
		_ = launchGUI()
	case trayActionLog:
		go h.openLog()
	case trayActionFlush:
		// This callback runs on the thread that owns the tray menu.  The IPC
		// call can block for the whole timeout, so clear off that thread and
		// keep the icon responsive.
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), trayHostActionTimeout)
			defer cancel()
			_ = ipc.NewClient("").ClearCache(ctx)
		}()
	case trayActionExit:
		// Close the window too when it is open, so Exit stops the whole app
		// rather than leaving a window with no icon.
		if win := findWindowByTitle(windowTitle); win != 0 {
			procPostMessageW.Call(win, wmClose, 0, 0)
		}
		procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}
}

// launchGUI opens the window process.  The tray host is elevated, so the child
// inherits the token and no UAC prompt appears.
func launchGUI() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// Never set HideWindow here: STARTF_USESHOWWINDOW/SW_HIDE overrides the
	// child's first ShowWindow (go-gui's own startup show), so the window stays
	// hidden until a second tray click finds and shows it.  The GUI binary is
	// windowless anyway.
	cmd := exec.Command(exe)
	if err := cmd.Start(); err != nil {
		return err
	}

	return cmd.Process.Release()
}

// trayHostMutex is the acquired single-instance mutex; the process holds it
// for its lifetime, so the OS releases it even after a crash.
var trayHostMutex uintptr

// acquireTrayHost takes the session-local single-instance mutex, waiting briefly
// for a host that is still exiting.  An error means the mutex could not be
// created, not that another host owns it.
func acquireTrayHost() (owned bool, err error) {
	name, err := syscall.UTF16PtrFromString(trayHostMutexName)
	if err != nil {
		return false, err
	}
	for tries := 0; tries < trayHostRetryTries; tries++ {
		h, _, callErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(name)))
		if h == 0 {
			return false, fmt.Errorf("tray host: create mutex: %w", callErr)
		}
		if e, ok := callErr.(syscall.Errno); ok && e == errAlreadyExists {
			procCloseHandle.Call(h)
			if tries == trayHostRetryTries-1 {
				return false, nil
			}
			time.Sleep(trayHostRetryWait)
			continue
		}
		trayHostMutex = h

		return true, nil
	}

	return false, nil
}

// trayHostRunning reports whether the control window exists.
func trayHostRunning() bool {
	return trayHostWindow() != 0
}

// trayHostWindow finds the host's hidden top-level control window, which is
// also why FindWindowW can see it.
func trayHostWindow() (hwnd uintptr) {
	class, err := syscall.UTF16PtrFromString(trayHostClass)
	if err != nil {
		return 0
	}
	h, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(class)), 0)
	if h == 0 {
		return 0
	}

	// A dying host can still own the window for one message-loop turn, so
	// treat a window whose process is gone as absent.
	var pid uint32
	procGetWindowThreadPID.Call(h, uintptr(unsafe.Pointer(&pid)))
	if !trayHostAlive(pid) {
		return 0
	}

	return h
}

// trayHostReady reports whether the host's icon exists.  The control window
// alone is created before the icon, so only the property the host sets after
// `tray.Create` means the tray is usable.
func trayHostReady() bool {
	hwnd := trayHostWindow()
	if hwnd == 0 {
		return false
	}
	prop, err := syscall.UTF16PtrFromString(trayHostReadyProp)
	if err != nil {
		return false
	}
	h, _, _ := procGetPropW.Call(hwnd, uintptr(unsafe.Pointer(prop)))

	return h != 0
}

// trayHostAlive reports whether pid is a live process.  Access denied still
// means the process exists.
func trayHostAlive(pid uint32) bool {
	const processQueryLimitedInformation = 0x1000

	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, pid)
	if err != nil {
		return err == syscall.ERROR_ACCESS_DENIED
	}
	defer func() { _ = syscall.CloseHandle(h) }()

	var code uint32
	if err = syscall.GetExitCodeProcess(h, &code); err != nil {
		return false
	}

	return code == trayHostStillActive
}

// startTrayHost launches the host unless one is running and waits (up to
// trayHostStartTimeout) for its icon, because the caller reverts the tray
// setting when the start fails.
func startTrayHost() error {
	deadline := time.Now().Add(trayHostStartTimeout)

	var cmd *exec.Cmd
	if !trayHostRunning() {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		cmd = exec.Command(exe, "--tray")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if err := cmd.Start(); err != nil {
			return err
		}
		// The host outlives this process; release the handle (the failure path
		// below still kills it before this runs).
		defer func() { _ = cmd.Process.Release() }()
	}

	for time.Now().Before(deadline) {
		if trayHostReady() {
			return nil
		}
		time.Sleep(trayHostRetryWait)
	}

	if trayHostReady() {
		// A newer start won the race just before the deadline; do not kill
		// the host it is about to report as running.
		return nil
	}

	// Alive but not ready is a slow start, not a failed one: the GUI stops
	// waiting, the host keeps trying.
	if trayHostWindow() != 0 {
		return nil
	}

	if cmd != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}

	return fmt.Errorf("tray host: icon did not appear within %v", trayHostStartTimeout)
}

// stopTrayHost asks the host to exit.  It is a no-op when none is running.
func stopTrayHost() {
	hwnd := trayHostWindow()
	if hwnd == 0 {
		return
	}
	procPostMessageW.Call(hwnd, wmClose, 0, 0)

	// The host destroys this window before it releases its mutex and exits.
	// Wait for the window so a quick off/on toggle does not see the dying host
	// and skip the start; a replacement launched after the window is gone waits
	// for the mutex in acquireTrayHost.
	for i := 0; i < trayHostRetryTries && trayHostWindow() != 0; i++ {
		time.Sleep(trayHostRetryWait)
	}
}

// createTrayHostWindow creates the host's hidden top-level control window;
// FindWindowW, which the GUI uses to find the host, cannot see a
// message-only one.
func createTrayHostWindow() (hwnd uintptr, err error) {
	hinst, _, _ := procGetModuleHandleW.Call(0)
	class, err := syscall.UTF16PtrFromString(trayHostClass)
	if err != nil {
		return 0, err
	}

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   trayHostWndProc,
		hInstance:     hinst,
		lpszClassName: class,
	}
	if r, _, callErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		if e, ok := callErr.(syscall.Errno); !ok || e != errClassAlreadyExists {
			return 0, fmt.Errorf("tray host: register window class: %w", callErr)
		}
	}

	h, _, callErr := procCreateWindowExW.Call(
		0, uintptr(unsafe.Pointer(class)), 0, 0,
		0, 0, 0, 0, 0, 0, hinst, 0)
	if h == 0 {
		return 0, fmt.Errorf("tray host: create window: %w", callErr)
	}

	return h, nil
}
