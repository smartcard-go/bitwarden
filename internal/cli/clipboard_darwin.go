//go:build darwin

package cli

import (
	"context"
	"errors"
	"sync"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

type darwinAppKit struct {
	once      sync.Once
	err       error
	available bool

	clsPool  objc.Class
	clsPB    objc.Class
	clsItem  objc.Class
	clsStr   objc.Class
	clsData  objc.Class
	clsArray objc.Class

	selAlloc             objc.SEL
	selInit              objc.SEL
	selDrain             objc.SEL
	selRelease           objc.SEL
	selGeneralPasteboard objc.SEL
	selClearContents     objc.SEL
	selData              objc.SEL
	selStringWithUTF8    objc.SEL
	selSetStringForType  objc.SEL
	selSetDataForType    objc.SEL
	selArrayWithObject   objc.SEL
	selWriteObjects      objc.SEL
	selStringForType     objc.SEL
	selUTF8String        objc.SEL
	typeUTF8PlainText    string
	typeConcealed        string
	typeTransient        string
}

var appKitState darwinAppKit

func (d *darwinAppKit) init() {
	d.once.Do(func() {
		if _, err := purego.Dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", purego.RTLD_LAZY|purego.RTLD_GLOBAL); err != nil {
			d.err = err
			return
		}
		d.clsPool = objc.GetClass("NSAutoreleasePool")
		d.clsPB = objc.GetClass("NSPasteboard")
		d.clsItem = objc.GetClass("NSPasteboardItem")
		d.clsStr = objc.GetClass("NSString")
		d.clsData = objc.GetClass("NSData")
		d.clsArray = objc.GetClass("NSArray")
		if d.clsPB == 0 || d.clsItem == 0 || d.clsStr == 0 || d.clsData == 0 || d.clsArray == 0 {
			d.err = errors.New("darwin clipboard: AppKit pasteboard classes unavailable")
			return
		}

		d.selAlloc = objc.RegisterName("alloc")
		d.selInit = objc.RegisterName("init")
		d.selDrain = objc.RegisterName("drain")
		d.selRelease = objc.RegisterName("release")
		d.selGeneralPasteboard = objc.RegisterName("generalPasteboard")
		d.selClearContents = objc.RegisterName("clearContents")
		d.selData = objc.RegisterName("data")
		d.selStringWithUTF8 = objc.RegisterName("stringWithUTF8String:")
		d.selSetStringForType = objc.RegisterName("setString:forType:")
		d.selSetDataForType = objc.RegisterName("setData:forType:")
		d.selArrayWithObject = objc.RegisterName("arrayWithObject:")
		d.selWriteObjects = objc.RegisterName("writeObjects:")
		d.selStringForType = objc.RegisterName("stringForType:")
		d.selUTF8String = objc.RegisterName("UTF8String")

		d.typeUTF8PlainText = "public.utf8-plain-text"
		d.typeConcealed = "org.nspasteboard.ConcealedType"
		d.typeTransient = "org.nspasteboard.TransientType"
		d.available = true
	})
}

func (d *darwinAppKit) nsString(s string) objc.ID {
	return objc.Send[objc.ID](objc.ID(d.clsStr), d.selStringWithUTF8, s)
}

type darwinPasteboard struct{}

func newDarwinClipboard() (Clipboard, bool) {
	appKitState.init()
	if !appKitState.available || appKitState.err != nil {
		return nil, false
	}
	return darwinPasteboard{}, true
}

func detectPlatformClipboard() (Clipboard, bool) {
	return newDarwinClipboard()
}

func (darwinPasteboard) Name() string {
	return "NSPasteboard (concealed)"
}

func (darwinPasteboard) Copy(_ context.Context, text string) error {
	appKitState.init()
	if appKitState.err != nil {
		return appKitState.err
	}

	if appKitState.clsPool != 0 {
		pool := objc.ID(appKitState.clsPool).Send(appKitState.selAlloc).Send(appKitState.selInit)
		defer pool.Send(appKitState.selDrain)
	}

	pb := objc.ID(appKitState.clsPB).Send(appKitState.selGeneralPasteboard)
	if pb == 0 {
		return errors.New("darwin clipboard: generalPasteboard returned nil")
	}
	pb.Send(appKitState.selClearContents)
	if text == "" {
		return nil
	}

	item := objc.ID(appKitState.clsItem).Send(appKitState.selAlloc).Send(appKitState.selInit)
	if item == 0 {
		return errors.New("darwin clipboard: NSPasteboardItem allocation failed")
	}
	defer item.Send(appKitState.selRelease)

	nsPlain := appKitState.nsString(appKitState.typeUTF8PlainText)
	nsConcealed := appKitState.nsString(appKitState.typeConcealed)
	nsTransient := appKitState.nsString(appKitState.typeTransient)
	nsValue := appKitState.nsString(text)
	emptyData := objc.ID(appKitState.clsData).Send(appKitState.selData)

	item.Send(appKitState.selSetStringForType, nsValue, nsPlain)
	item.Send(appKitState.selSetDataForType, emptyData, nsConcealed)
	item.Send(appKitState.selSetDataForType, emptyData, nsTransient)

	arr := objc.ID(appKitState.clsArray).Send(appKitState.selArrayWithObject, item)
	if !objc.Send[bool](pb, appKitState.selWriteObjects, arr) {
		return errors.New("darwin clipboard: NSPasteboard writeObjects failed")
	}
	return nil
}

func (darwinPasteboard) Read(_ context.Context) (string, error) {
	appKitState.init()
	if appKitState.err != nil {
		return "", appKitState.err
	}

	if appKitState.clsPool != 0 {
		pool := objc.ID(appKitState.clsPool).Send(appKitState.selAlloc).Send(appKitState.selInit)
		defer pool.Send(appKitState.selDrain)
	}

	pb := objc.ID(appKitState.clsPB).Send(appKitState.selGeneralPasteboard)
	if pb == 0 {
		return "", errors.New("darwin clipboard: generalPasteboard returned nil")
	}
	strObj := pb.Send(appKitState.selStringForType, appKitState.nsString(appKitState.typeUTF8PlainText))
	if strObj == 0 {
		return "", nil
	}
	return objc.Send[string](strObj, appKitState.selUTF8String), nil
}
