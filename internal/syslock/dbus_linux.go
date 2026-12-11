//go:build linux

package syslock

import (
	"context"
	"os"
	"strings"
	"sync"

	"github.com/godbus/dbus/v5"
)

const (
	login1Dest          = "org.freedesktop.login1"
	login1ManagerIface  = "org.freedesktop.login1.Manager"
	login1ManagerPath   = dbus.ObjectPath("/org/freedesktop/login1")
	login1SessionIface  = "org.freedesktop.login1.Session"
	dbusPropertiesIface = "org.freedesktop.DBus.Properties"
	unitySessionIface   = "com.canonical.Unity.Session"
)

var screenSaverInterfaces = []string{
	"org.freedesktop.ScreenSaver",
	"org.gnome.ScreenSaver",
	"org.cinnamon.ScreenSaver",
	"org.xfce.ScreenSaver",
	"org.mate.ScreenSaver",
}

func watchPlatform(ctx context.Context, opts Options, trigger func(Reason)) {
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		watchSystemBus(ctx, opts, trigger)
	}()

	if opts.LockOnScreenLock {
		wg.Add(1)
		go func() {
			defer wg.Done()
			watchSessionBus(ctx, opts, trigger)
		}()
	}

	wg.Wait()
}

func watchSystemBus(ctx context.Context, opts Options, trigger func(Reason)) {
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		if opts.Logger != nil {
			opts.Logger.Debug("system D-Bus unavailable; skipping login1 watcher", "error", err)
		}
		return
	}
	defer func() { _ = conn.Close() }()

	if opts.LockOnSleep {
		if err := conn.AddMatchSignal(
			dbus.WithMatchInterface(login1ManagerIface),
			dbus.WithMatchMember("PrepareForSleep"),
		); err != nil && opts.Logger != nil {
			opts.Logger.Debug("failed to subscribe to login1 PrepareForSleep", "error", err)
		}
	}
	if opts.LockOnScreenLock {
		if err := conn.AddMatchSignal(
			dbus.WithMatchInterface(login1SessionIface),
			dbus.WithMatchMember("Lock"),
		); err != nil && opts.Logger != nil {
			opts.Logger.Debug("failed to subscribe to login1 Session.Lock", "error", err)
		}
		if err := conn.AddMatchSignal(
			dbus.WithMatchInterface(dbusPropertiesIface),
			dbus.WithMatchMember("PropertiesChanged"),
			dbus.WithMatchArg(0, login1SessionIface),
		); err != nil && opts.Logger != nil {
			opts.Logger.Debug("failed to subscribe to login1 LockedHint changes", "error", err)
		}
	}

	ch := make(chan *dbus.Signal, 16)
	conn.Signal(ch)
	defer conn.RemoveSignal(ch)

	uid := uint32(os.Getuid())
	isOwn := func(path dbus.ObjectPath) bool {
		return sessionBelongsToUID(conn, path, uid)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case sig, ok := <-ch:
			if !ok || sig == nil {
				return
			}
			if reason, lock := classifySystemSignal(sig, opts, isOwn); lock {
				trigger(reason)
			}
		}
	}
}

func watchSessionBus(ctx context.Context, opts Options, trigger func(Reason)) {
	conn, err := dbus.ConnectSessionBus(dbus.WithContext(ctx))
	if err != nil {
		if opts.Logger != nil {
			opts.Logger.Debug("session D-Bus unavailable; skipping ScreenSaver watcher", "error", err)
		}
		return
	}
	defer func() { _ = conn.Close() }()

	for _, iface := range screenSaverInterfaces {
		if err := conn.AddMatchSignal(
			dbus.WithMatchInterface(iface),
			dbus.WithMatchMember("ActiveChanged"),
		); err != nil && opts.Logger != nil {
			opts.Logger.Debug("failed to subscribe to ScreenSaver ActiveChanged", "interface", iface, "error", err)
		}
	}
	if err := conn.AddMatchSignal(
		dbus.WithMatchInterface(unitySessionIface),
		dbus.WithMatchMember("Locked"),
	); err != nil && opts.Logger != nil {
		opts.Logger.Debug("failed to subscribe to Unity Session.Locked", "error", err)
	}

	ch := make(chan *dbus.Signal, 16)
	conn.Signal(ch)
	defer conn.RemoveSignal(ch)

	for {
		select {
		case <-ctx.Done():
			return
		case sig, ok := <-ch:
			if !ok || sig == nil {
				return
			}
			if reason, lock := classifySessionSignal(sig, opts); lock {
				trigger(reason)
			}
		}
	}
}

func classifySystemSignal(sig *dbus.Signal, opts Options, isOwnSession func(dbus.ObjectPath) bool) (Reason, bool) {
	if sig == nil {
		return "", false
	}

	switch sig.Name {
	case login1ManagerIface + ".PrepareForSleep":
		if !opts.LockOnSleep || len(sig.Body) < 1 {
			return "", false
		}
		goingToSleep, ok := sig.Body[0].(bool)
		if ok && goingToSleep {
			return ReasonSleep, true
		}
		return "", false

	case login1SessionIface + ".Lock":
		if !opts.LockOnScreenLock {
			return "", false
		}
		if isOwnSession != nil && !isOwnSession(sig.Path) {
			return "", false
		}
		return ReasonScreenLock, true

	case dbusPropertiesIface + ".PropertiesChanged":
		if !opts.LockOnScreenLock || len(sig.Body) < 2 {
			return "", false
		}
		iface, ok := sig.Body[0].(string)
		if !ok || iface != login1SessionIface {
			return "", false
		}
		changed, ok := sig.Body[1].(map[string]dbus.Variant)
		if !ok {
			return "", false
		}
		lockedVariant, exists := changed["LockedHint"]
		if !exists {
			return "", false
		}
		locked, ok := lockedVariant.Value().(bool)
		if !ok || !locked {
			return "", false
		}
		if isOwnSession != nil && !isOwnSession(sig.Path) {
			return "", false
		}
		return ReasonScreenLock, true
	}

	return "", false
}

func classifySessionSignal(sig *dbus.Signal, opts Options) (Reason, bool) {
	if sig == nil || !opts.LockOnScreenLock {
		return "", false
	}

	if sig.Name == unitySessionIface+".Locked" {
		if len(sig.Body) > 0 {
			if locked, ok := sig.Body[0].(bool); ok && !locked {
				return "", false
			}
		}
		return ReasonScreenLock, true
	}

	dot := strings.LastIndexByte(sig.Name, '.')
	if dot <= 0 {
		return "", false
	}
	iface := sig.Name[:dot]
	member := sig.Name[dot+1:]
	if member != "ActiveChanged" {
		return "", false
	}
	for _, known := range screenSaverInterfaces {
		if iface == known && len(sig.Body) >= 1 {
			if active, ok := sig.Body[0].(bool); ok && active {
				return ReasonScreenLock, true
			}
			return "", false
		}
	}

	return "", false
}

func sessionBelongsToUID(conn *dbus.Conn, sessionPath dbus.ObjectPath, uid uint32) bool {
	if conn == nil || sessionPath == "" {
		return false
	}
	obj := conn.Object(login1Dest, sessionPath)
	if variant, err := obj.GetProperty(login1SessionIface + ".User"); err == nil {
		if fields, ok := variant.Value().([]any); ok && len(fields) >= 1 {
			if gotUID, ok := fields[0].(uint32); ok {
				return gotUID == uid
			}
		}
	}

	var sessions [][]any
	mgr := conn.Object(login1Dest, login1ManagerPath)
	if err := mgr.Call(login1ManagerIface+".ListSessions", 0).Store(&sessions); err == nil {
		for _, entry := range sessions {
			if len(entry) >= 5 {
				gotUID, okUID := entry[1].(uint32)
				gotPath, okPath := entry[4].(dbus.ObjectPath)
				if okUID && okPath && gotPath == sessionPath {
					return gotUID == uid
				}
			}
		}
	}
	return false
}
