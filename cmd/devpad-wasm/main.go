//go:build js && wasm

package main

import (
	"syscall/js"
	"time"
	_ "time/tzdata"
	_ "unsafe"

	"github.com/sagox/devpad/internal/wasmbridge"
)

// In js/wasm, time.LoadLocation tries platformZoneSources via syscall.Open
// before falling back to embedded time/tzdata. Inside a synchronous js.FuncOf
// callback, syscall.Open deadlocks waiting on the JS event loop. Clearing
// platformZoneSources forces LoadLocation directly onto embedded tzdata.
//
//go:linkname platformZoneSources time.platformZoneSources
var platformZoneSources []string

func main() {
	platformZoneSources = nil

	global := js.Global()

	callFn := js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 || args[0].Type() != js.TypeString {
			return js.ValueOf(map[string]any{
				"status": 400,
				"body":   `{"error":"missing endpoint path"}`,
			})
		}

		path := args[0].String()
		bodyJSON := "{}"
		if len(args) >= 2 {
			argType := args[1].Type()
			if argType == js.TypeString {
				bodyJSON = args[1].String()
			} else if argType != js.TypeUndefined && argType != js.TypeNull {
				bodyJSON = args[1].String()
			}
		}

		status, resp := wasmbridge.Dispatch(path, bodyJSON, time.Now().UTC())
		return js.ValueOf(map[string]any{
			"status": status,
			"body":   resp,
		})
	})
	defer callFn.Release()

	global.Set("__DEVPAD_WASM_CALL__", callFn)
	global.Set("__DEVPAD_WASM_READY__", true)

	if eventCtor := global.Get("CustomEvent"); eventCtor.Type() == js.TypeFunction {
		global.Call("dispatchEvent", eventCtor.New("devpad:wasm-ready"))
	} else if doc := global.Get("document"); !doc.IsUndefined() && !doc.IsNull() {
		ev := doc.Call("createEvent", "Event")
		ev.Call("initEvent", "devpad:wasm-ready", false, false)
		global.Call("dispatchEvent", ev)
	}

	select {}
}
