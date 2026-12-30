package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	serviceName = "NetMonitorDNS"
	pipeName    = `\\.\pipe\NetMonitorDNS`
	private     = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" // nur System und Administratoren
)

func dataDir() string {
	p, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		p = `C:\ProgramData`
	}
	return filepath.Join(p, "NetMonitor", "dns")
}

// secureDir legt den Ordner so an, dass kein einfaches Konto Regeln oder Verlauf lesen oder ändern kann.
func secureDir(dir string) error {
	trusted := func(p string) bool {
		s, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if err != nil {
			return false
		}
		o, _, err := s.Owner()
		a, _ := windows.GetFileAttributes(windows.StringToUTF16Ptr(p))
		return err == nil && a&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 && (o.IsWellKnown(windows.WinBuiltinAdministratorsSid) || o.IsWellKnown(windows.WinLocalSystemSid))
	}
	for _, p := range []string{filepath.Dir(dir), dir} { // ein untergeschobener Ordner wird beiseitegelegt
		if _, err := os.Lstat(p); err == nil && !trusted(p) {
			if err = os.Rename(p, fmt.Sprintf("%s.alt-%d", p, time.Now().Unix())); err != nil {
				return err
			}
		}
	}
	sd, err := windows.SecurityDescriptorFromString(private)
	if err != nil {
		return err
	}
	for _, p := range []string{filepath.Dir(dir), dir} {
		sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
		sa.Length = uint32(unsafe.Sizeof(*sa))
		if err = windows.CreateDirectory(windows.StringToUTF16Ptr(p), sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return err
		}
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

type service struct{}

func (service) Execute(_ []string, r <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending, WaitHint: 30000}
	if err := secureDir(dataDir()); err != nil {
		return true, 1
	}
	a := newApp(dataDir(), "")
	l, err := winio.ListenPipe(pipeName, &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)", InputBufferSize: 64 << 10, OutputBufferSize: 64 << 10})
	if err != nil { // jemand anders besitzt die Pipe
		_ = a.sw.restore()
		return true, 2
	}
	go a.serveIPC(l)
	a.run()
	const accepts = svc.AcceptStop | svc.AcceptShutdown
	st <- svc.Status{State: svc.Running, Accepts: accepts}
	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			st <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			st <- svc.Status{State: svc.StopPending, WaitHint: 30000}
			l.Close()
			a.close()
			return false, 0
		}
	}
	return false, 0
}

func open(access uint32) (*mgr.Mgr, *mgr.Service, error) {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, nil, err
	}
	m := &mgr.Mgr{Handle: h}
	x, err := windows.OpenService(h, windows.StringToUTF16Ptr(serviceName), access)
	if err != nil {
		_ = m.Disconnect()
		return nil, nil, err
	}
	return m, &mgr.Service{Name: serviceName, Handle: x}, nil
}
func autostart() bool {
	m, s, err := open(windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return false
	}
	defer m.Disconnect()
	defer s.Close()
	c, err := s.Config()
	return err == nil && c.StartType == mgr.StartAutomatic
}
func setAutostart(on bool) error {
	m, s, err := open(windows.SERVICE_ALL_ACCESS)
	if err != nil {
		return fail("service", err)
	}
	defer m.Disconnect()
	defer s.Close()
	c, err := s.Config()
	if err == nil {
		c.StartType = mgr.StartManual
		if on {
			c.StartType = mgr.StartAutomatic
		}
		err = s.UpdateConfig(c)
	}
	if err != nil {
		return fail("service", err)
	}
	return nil
}
func waitFor(s *mgr.Service, want svc.State) error {
	for range 160 {
		q, err := s.Query()
		if err != nil {
			return err
		}
		if q.State == want {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("service timeout")
}
func install() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err = secureDir(dataDir()); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	c := mgr.Config{DisplayName: "NetMonitor DNS", Description: "Lokaler DNS-Dienst von NetMonitor", StartType: mgr.StartAutomatic, ErrorControl: mgr.ErrorNormal}
	s, err := m.OpenService(serviceName)
	if err == nil { // vorhanden: nur den Pfad erneuern
		old, e := s.Config()
		if e != nil {
			return e
		}
		old.BinaryPathName = `"` + exe + `" run`
		err = s.UpdateConfig(old)
	} else {
		s, err = m.CreateService(serviceName, exe, c, "run")
	}
	if err != nil {
		return err
	}
	defer s.Close()
	// Nach einem Absturz zweimal neu starten; gelingt es nicht, bekommt Windows seine alten DNS-Server zurück.
	_ = s.SetRecoveryCommand(`"` + exe + `" restore`)
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 2 * time.Second}, {Type: mgr.ServiceRestart, Delay: 5 * time.Second}, {Type: mgr.RunCommand, Delay: time.Second}}, 3600)
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
	return start(s)
}
func start(s *mgr.Service) error {
	if q, err := s.Query(); err == nil && q.State == svc.Running {
		return nil
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return waitFor(s, svc.Running)
}
func halt() (was bool, err error) {
	m, s, err := open(windows.SERVICE_STOP | windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer m.Disconnect()
	defer s.Close()
	if q, e := s.Query(); e == nil && q.State == svc.Stopped {
		return false, nil
	}
	if _, err = s.Control(svc.Stop); err != nil {
		return true, err
	}
	return true, waitFor(s, svc.Stopped)
}

func main() {
	runtime.GOMAXPROCS(min(4, runtime.NumCPU()))
	lowMemory()
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	flagFile := filepath.Join(dataDir(), "resume")
	var err error
	switch cmd {
	case "run":
		err = svc.Run(serviceName, service{})
	case "install":
		err = install()
	case "halt": // vor einem Update
		var was bool
		if was, err = halt(); was && err == nil {
			_ = os.WriteFile(flagFile, nil, 0o600)
		}
		if err != nil {
			err = errors.Join(err, newSwitcher(dataDir()).restore())
		}
	case "resume": // nach einem Update
		if _, e := os.Stat(flagFile); e == nil {
			os.Remove(flagFile)
			err = install()
		}
	case "restore":
		err = newSwitcher(dataDir()).restore()
	case "uninstall", "purge":
		_, err = halt()
		if e := newSwitcher(dataDir()).restore(); e != nil {
			err = errors.Join(err, e)
			break // das Protokoll wird zum Zurückstellen noch gebraucht
		}
		_ = lanFirewall(false)
		_ = allowIn(apiRule, "api-rule", nil, 0)
		if m, s, e := open(windows.SERVICE_ALL_ACCESS); e == nil {
			err = errors.Join(err, s.Delete())
			s.Close()
			_ = m.Disconnect()
		}
		if err == nil && cmd == "purge" {
			err = errors.Join(os.RemoveAll(dataDir()), os.RemoveAll(archiveDir(dataDir())))
		}
	case "console": // zum Entwickeln: eigener Port, eigene Pipe, keine Änderung an Windows
		f := flag.NewFlagSet("console", flag.ExitOnError)
		dir, port, pipe := f.String("dir", "", ""), f.String("port", "5399", ""), f.String("pipe", "NetMonitorDNSDev", "")
		_ = f.Parse(os.Args[2:])
		if *dir == "" || *port == "" {
			err = errors.New("dir and port required")
			break
		}
		u, e := user.Current()
		if e != nil {
			err = e
			break
		}
		a := newApp(*dir, *port)
		l, e := winio.ListenPipe(`\\.\pipe\`+*pipe, &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;" + u.Uid + ")"})
		if e != nil {
			err = e
			break
		}
		go a.serveIPC(l)
		a.run()
		fmt.Println("ready")
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt)
		<-c
		l.Close()
		a.close()
	default:
		err = errors.New("usage: run | install | uninstall | purge | halt | resume | restore")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
