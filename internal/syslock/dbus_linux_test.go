//go:build linux

package syslock

import (
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestClassifySystemSignal(t *testing.T) {
	ownPath := dbus.ObjectPath("/org/freedesktop/login1/session/_31")
	otherPath := dbus.ObjectPath("/org/freedesktop/login1/session/_99")
	isOwn := func(p dbus.ObjectPath) bool { return p == ownPath }

	fullOpts := Options{LockOnScreenLock: true, LockOnSleep: true}

	tests := []struct {
		name     string
		sig      *dbus.Signal
		opts     Options
		wantLock bool
		wantWhy  Reason
	}{
		{
			name: "PrepareForSleep true triggers sleep",
			sig: &dbus.Signal{
				Name: "org.freedesktop.login1.Manager.PrepareForSleep",
				Body: []any{true},
			},
			opts:     fullOpts,
			wantLock: true,
			wantWhy:  ReasonSleep,
		},
		{
			name: "PrepareForSleep false (resume) does not trigger",
			sig: &dbus.Signal{
				Name: "org.freedesktop.login1.Manager.PrepareForSleep",
				Body: []any{false},
			},
			opts:     fullOpts,
			wantLock: false,
		},
		{
			name: "PrepareForSleep ignored when LockOnSleep disabled",
			sig: &dbus.Signal{
				Name: "org.freedesktop.login1.Manager.PrepareForSleep",
				Body: []any{true},
			},
			opts:     Options{LockOnScreenLock: true, LockOnSleep: false},
			wantLock: false,
		},
		{
			name: "Session.Lock on own session triggers screen_lock",
			sig: &dbus.Signal{
				Path: ownPath,
				Name: "org.freedesktop.login1.Session.Lock",
			},
			opts:     fullOpts,
			wantLock: true,
			wantWhy:  ReasonScreenLock,
		},
		{
			name: "Session.Lock on another user's session is ignored",
			sig: &dbus.Signal{
				Path: otherPath,
				Name: "org.freedesktop.login1.Session.Lock",
			},
			opts:     fullOpts,
			wantLock: false,
		},
		{
			name: "PropertiesChanged LockedHint=true on own session triggers screen_lock",
			sig: &dbus.Signal{
				Path: ownPath,
				Name: "org.freedesktop.DBus.Properties.PropertiesChanged",
				Body: []any{
					"org.freedesktop.login1.Session",
					map[string]dbus.Variant{"LockedHint": dbus.MakeVariant(true)},
					[]string{},
				},
			},
			opts:     fullOpts,
			wantLock: true,
			wantWhy:  ReasonScreenLock,
		},
		{
			name: "PropertiesChanged LockedHint=false does not trigger",
			sig: &dbus.Signal{
				Path: ownPath,
				Name: "org.freedesktop.DBus.Properties.PropertiesChanged",
				Body: []any{
					"org.freedesktop.login1.Session",
					map[string]dbus.Variant{"LockedHint": dbus.MakeVariant(false)},
					[]string{},
				},
			},
			opts:     fullOpts,
			wantLock: false,
		},
		{
			name: "PropertiesChanged LockedHint=true on other session ignored",
			sig: &dbus.Signal{
				Path: otherPath,
				Name: "org.freedesktop.DBus.Properties.PropertiesChanged",
				Body: []any{
					"org.freedesktop.login1.Session",
					map[string]dbus.Variant{"LockedHint": dbus.MakeVariant(true)},
					[]string{},
				},
			},
			opts:     fullOpts,
			wantLock: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			why, lock := classifySystemSignal(tc.sig, tc.opts, isOwn)
			if lock != tc.wantLock || why != tc.wantWhy {
				t.Fatalf("classifySystemSignal = (%q, %v), want (%q, %v)", why, lock, tc.wantWhy, tc.wantLock)
			}
		})
	}
}

func TestClassifySessionSignal(t *testing.T) {
	enabled := Options{LockOnScreenLock: true}

	for _, iface := range screenSaverInterfaces {
		t.Run(iface+"_true", func(t *testing.T) {
			why, lock := classifySessionSignal(&dbus.Signal{
				Name: iface + ".ActiveChanged",
				Body: []any{true},
			}, enabled)
			if !lock || why != ReasonScreenLock {
				t.Fatalf("got (%q, %v), want (%q, true)", why, lock, ReasonScreenLock)
			}
		})
		t.Run(iface+"_false", func(t *testing.T) {
			if _, lock := classifySessionSignal(&dbus.Signal{
				Name: iface + ".ActiveChanged",
				Body: []any{false},
			}, enabled); lock {
				t.Fatal("expected unlock ActiveChanged(false) not to trigger lock")
			}
		})
	}

	why, lock := classifySessionSignal(&dbus.Signal{
		Name: "com.canonical.Unity.Session.Locked",
	}, enabled)
	if !lock || why != ReasonScreenLock {
		t.Fatalf("Unity Session.Locked = (%q, %v), want (screen_lock, true)", why, lock)
	}

	if _, lock := classifySessionSignal(&dbus.Signal{
		Name: "org.freedesktop.ScreenSaver.ActiveChanged",
		Body: []any{true},
	}, Options{LockOnScreenLock: false}); lock {
		t.Fatal("expected ScreenSaver signal ignored when LockOnScreenLock=false")
	}
}
