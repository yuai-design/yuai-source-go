package yuai

/*
#cgo LDFLAGS: -lyuai
#include <stdlib.h>
#include <stdint.h>

typedef struct YuaiVmHandle YuaiVmHandle;

extern uint8_t* yuai_compile(const uint8_t* src_ptr, size_t src_len, size_t* out_len);
extern YuaiVmHandle* yuai_vm_init_with_target(
    const uint8_t* bundle_ptr, size_t bundle_len,
    const char* route_json, const char* target_json,
    char** out_batch_json
);
extern YuaiVmHandle* yuai_vm_restore(
    const uint8_t* bundle_ptr, size_t bundle_len,
    const uint8_t* snap_ptr, size_t snap_len
);
extern char* yuai_vm_dispatch(YuaiVmHandle* vm, const char* input_json);
extern char* yuai_vm_set_target(YuaiVmHandle* vm, const char* target_json);
extern char* yuai_vm_tree_json(const YuaiVmHandle* vm);
extern char* yuai_vm_stats_json(const YuaiVmHandle* vm);
extern uint8_t* yuai_vm_snapshot(const YuaiVmHandle* vm, size_t* out_len);
extern void yuai_vm_free(YuaiVmHandle* vm);
extern uint8_t* yuai_snapshot_sign(
    const uint8_t* snap_ptr, size_t snap_len,
    const uint8_t* secret_ptr, size_t secret_len,
    size_t* out_len
);
extern uint8_t* yuai_snapshot_verify(
    const uint8_t* signed_ptr, size_t signed_len,
    const uint8_t* secret_ptr, size_t secret_len,
    size_t* out_len
);
extern void yuai_string_free(char* ptr);
extern void yuai_bytes_free(uint8_t* ptr, size_t len);
*/
import "C"
import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unsafe"
)

type Route struct {
	Path   string            `json:"path"`
	Params map[string]string `json:"params"`
}

type Target struct {
	Port         string   `json:"port"`
	Form         string   `json:"form"`
	Scheme       string   `json:"scheme"`
	Width        uint32   `json:"width"`
	Capabilities []string `json:"capabilities"`
}

func DefaultWebTarget() Target {
	return Target{
		Port:         "web",
		Form:         "desktop",
		Scheme:       "light",
		Width:        1280,
		Capabilities: []string{"hover", "pointer", "rich_layout"},
	}
}

type Handler func(args map[string]any) (any, error)

type SourceBinding struct {
	Queries  map[string]Handler
	Streams  map[string]Handler
	Commands map[string]Handler
}

func NewSource() *SourceBinding {
	return &SourceBinding{
		Queries:  map[string]Handler{},
		Streams:  map[string]Handler{},
		Commands: map[string]Handler{},
	}
}

func (s *SourceBinding) Query(name string, fn Handler) *SourceBinding {
	s.Queries[name] = fn
	return s
}

func (s *SourceBinding) Stream(name string, fn Handler) *SourceBinding {
	s.Streams[name] = fn
	return s
}

func (s *SourceBinding) Command(name string, fn Handler) *SourceBinding {
	s.Commands[name] = fn
	return s
}

type Node struct {
	ID            uint32            `json:"id"`
	Kind          string            `json:"kind"`
	Tag           string            `json:"tag,omitempty"`
	Text          string            `json:"text,omitempty"`
	StyleID       string            `json:"style_id,omitempty"`
	ExtraStyleIDs []string          `json:"extra_style_ids,omitempty"`
	StyleProps    map[string]string `json:"style_props,omitempty"`
	Attrs         map[string]string `json:"attrs,omitempty"`
	Props         map[string]any    `json:"props,omitempty"`
	Events        []string          `json:"events,omitempty"`
	Children      []Node            `json:"children,omitempty"`
}

type Listener struct {
	ListenerID string `json:"listener_id"`
	Kind       string `json:"kind"`
	Spec       string `json:"spec,omitempty"`
}

type TreeSnapshot struct {
	Nodes           []Node                                  `json:"nodes"`
	Styles          map[string]map[string]string            `json:"styles"`
	StyleStates     map[string]map[string]map[string]string `json:"style_states"`
	Theme           map[string]string                       `json:"theme"`
	ActiveListeners []Listener                              `json:"active_listeners"`
}

func (ts *TreeSnapshot) ResolveStyles(n Node) map[string]string {
	merged := map[string]string{}
	if n.StyleID != "" {
		for k, v := range ts.Styles[n.StyleID] {
			merged[k] = v
		}
	}
	for _, extra := range n.ExtraStyleIDs {
		for k, v := range ts.Styles[extra] {
			merged[k] = v
		}
	}
	for k, v := range n.StyleProps {
		if idx := strings.LastIndex(k, "--"); idx >= 0 {
			k = k[idx+2:]
		}
		merged[k] = v
	}
	return merged
}

// Compile compiles `.yuai` source code into `.ybc` bytecode bytes.
func Compile(source string) ([]byte, error) {
	raw := []byte(source)
	if len(raw) == 0 {
		return nil, errors.New("empty source")
	}
	var outLen C.size_t
	ptr := C.yuai_compile((*C.uint8_t)(unsafe.Pointer(&raw[0])), C.size_t(len(raw)), &outLen)
	if ptr == nil {
		return nil, errors.New("failed to compile yuai source")
	}
	defer C.yuai_bytes_free(ptr, outLen)
	return C.GoBytes(unsafe.Pointer(ptr), C.int(outLen)), nil
}

// SignSnapshot signs `.ysnap` bytes with HMAC-SHA256.
func SignSnapshot(snapshot, secret []byte) ([]byte, error) {
	if len(snapshot) == 0 || len(secret) == 0 {
		return nil, errors.New("snapshot and secret must be non-empty")
	}
	var outLen C.size_t
	ptr := C.yuai_snapshot_sign(
		(*C.uint8_t)(unsafe.Pointer(&snapshot[0])), C.size_t(len(snapshot)),
		(*C.uint8_t)(unsafe.Pointer(&secret[0])), C.size_t(len(secret)),
		&outLen,
	)
	if ptr == nil {
		return nil, errors.New("failed to sign snapshot")
	}
	defer C.yuai_bytes_free(ptr, outLen)
	return C.GoBytes(unsafe.Pointer(ptr), C.int(outLen)), nil
}

// VerifySnapshot verifies an HMAC-SHA256 signed snapshot.
func VerifySnapshot(signed, secret []byte) ([]byte, error) {
	if len(signed) == 0 || len(secret) == 0 {
		return nil, errors.New("signed snapshot and secret must be non-empty")
	}
	var outLen C.size_t
	ptr := C.yuai_snapshot_verify(
		(*C.uint8_t)(unsafe.Pointer(&signed[0])), C.size_t(len(signed)),
		(*C.uint8_t)(unsafe.Pointer(&secret[0])), C.size_t(len(secret)),
		&outLen,
	)
	if ptr == nil {
		return nil, errors.New("invalid or forged snapshot signature")
	}
	defer C.yuai_bytes_free(ptr, outLen)
	return C.GoBytes(unsafe.Pointer(ptr), C.int(outLen)), nil
}

// Host drives the Yuai bytecode VM from Go against registered external data sources.
type Host struct {
	bundle  []byte
	sources map[string]*SourceBinding
	vm      *C.YuaiVmHandle
}

func NewHost(bundle []byte, route Route, target Target, sources map[string]*SourceBinding) (*Host, error) {
	if len(bundle) == 0 {
		return nil, errors.New("empty bundle")
	}
	if route.Path == "" {
		route.Path = "/"
	}
	if route.Params == nil {
		route.Params = map[string]string{}
	}
	routeBytes, err := json.Marshal(route)
	if err != nil {
		return nil, err
	}
	targetBytes, err := json.Marshal(target)
	if err != nil {
		return nil, err
	}
	cRoute := C.CString(string(routeBytes))
	defer C.free(unsafe.Pointer(cRoute))
	cTarget := C.CString(string(targetBytes))
	defer C.free(unsafe.Pointer(cTarget))

	var outBatch *C.char
	handle := C.yuai_vm_init_with_target(
		(*C.uint8_t)(unsafe.Pointer(&bundle[0])),
		C.size_t(len(bundle)),
		cRoute,
		cTarget,
		&outBatch,
	)
	if handle == nil {
		return nil, errors.New("failed to initialize Yuai VM")
	}

	h := &Host{
		bundle:  bundle,
		sources: sources,
		vm:      handle,
	}
	if outBatch != nil {
		batchStr := C.GoString(outBatch)
		C.yuai_string_free(outBatch)
		h.resolveBatch(batchStr)
	}
	return h, nil
}

func (h *Host) Close() {
	if h.vm != nil {
		C.yuai_vm_free(h.vm)
		h.vm = nil
	}
}

func (h *Host) SendUserEvent(nodeID uint32, event string, payload any) error {
	return h.dispatchMap(map[string]any{
		"type":    "user_event",
		"node_id": nodeID,
		"event":   event,
		"payload": payload,
	})
}

func (h *Host) SendHostEvent(listenerID string, payload any) error {
	return h.dispatchMap(map[string]any{
		"type":        "host_event",
		"listener_id": listenerID,
		"payload":     payload,
	})
}

// PushStreamDelta dispatches a `stream_delta` input event to the local VM.
func (h *Host) PushStreamDelta(demandID, op string, value any) error {
	if op == "" {
		op = "delta"
	}
	return h.dispatchMap(map[string]any{
		"type":      "stream_delta",
		"demand_id": demandID,
		"op":        op,
		"value":     value,
	})
}

func (h *Host) SetTarget(target Target) error {
	if h.vm == nil {
		return errors.New("host closed")
	}
	tb, err := json.Marshal(target)
	if err != nil {
		return err
	}
	cTarget := C.CString(string(tb))
	defer C.free(unsafe.Pointer(cTarget))
	out := C.yuai_vm_set_target(h.vm, cTarget)
	if out != nil {
		batchStr := C.GoString(out)
		C.yuai_string_free(out)
		h.resolveBatch(batchStr)
	}
	return nil
}

func (h *Host) TreeSnapshot() (*TreeSnapshot, error) {
	if h.vm == nil {
		return nil, errors.New("host closed")
	}
	ptr := C.yuai_vm_tree_json(h.vm)
	if ptr == nil {
		return nil, errors.New("failed to read tree_json")
	}
	raw := C.GoString(ptr)
	C.yuai_string_free(ptr)
	var snap TreeSnapshot
	if err := json.Unmarshal([]byte(raw), &snap); err != nil {
		return nil, err
	}
	return &snap, nil
}

func (h *Host) Snapshot() ([]byte, error) {
	if h.vm == nil {
		return nil, errors.New("host closed")
	}
	var outLen C.size_t
	ptr := C.yuai_vm_snapshot(h.vm, &outLen)
	if ptr == nil {
		return nil, errors.New("failed to create snapshot")
	}
	defer C.yuai_bytes_free(ptr, outLen)
	return C.GoBytes(unsafe.Pointer(ptr), C.int(outLen)), nil
}

// HandoffEnvelope is the `yuai-wire/v1` server-to-client VM handoff payload.
type HandoffEnvelope struct {
	Version    int    `json:"version"`
	BundleURL  string `json:"bundle_url"`
	BundleHash string `json:"bundle_hash,omitempty"`
	Snapshot   string `json:"snapshot"`
	BridgeURL  string `json:"bridge_url"`
	Mode       string `json:"mode"`
}

// BridgeRequest represents a single `yuai-wire/v1` Source Bridge request.
type BridgeRequest struct {
	Op        string         `json:"op"`
	DemandID  string         `json:"demand_id,omitempty"`
	Kind      string         `json:"kind,omitempty"`
	CommandID uint32         `json:"command_id,omitempty"`
	Source    string         `json:"source,omitempty"`
	Query     string         `json:"query,omitempty"`
	Command   string         `json:"command,omitempty"`
	Args      map[string]any `json:"args,omitempty"`
}

// BridgeBatchRequest wraps a batch of `BridgeRequest` items.
type BridgeBatchRequest struct {
	Requests []BridgeRequest `json:"requests"`
}

// BridgeResponse represents a single `yuai-wire/v1` Source Bridge response event.
type BridgeResponse struct {
	Type      string   `json:"type"`
	DemandID  string   `json:"demand_id,omitempty"`
	Op        string   `json:"op,omitempty"`
	CommandID uint32   `json:"command_id,omitempty"`
	Ok        bool     `json:"ok"`
	Value     any      `json:"value"`
	Demands   []string `json:"demands,omitempty"`
}

// FormatSSEFrame encodes a `BridgeResponse` as an SSE frame (`event: yuai`).
func FormatSSEFrame(resp BridgeResponse) (string, error) {
	b, err := json.Marshal(resp)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("event: yuai\ndata: %s\n\n", string(b)), nil
}

// StreamHub is a thread-safe broadcast hub for real-time `BridgeResponse` push streaming.
type StreamHub struct {
	mu      sync.Mutex
	nextID  uint64
	clients map[uint64]chan BridgeResponse
}

// NewStreamHub creates a new StreamHub.
func NewStreamHub() *StreamHub {
	return &StreamHub{
		clients: make(map[uint64]chan BridgeResponse),
	}
}

// Subscribe registers a new client and returns its ID and receive-only channel.
func (hub *StreamHub) Subscribe() (uint64, <-chan BridgeResponse) {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	hub.nextID++
	id := hub.nextID
	ch := make(chan BridgeResponse, 64)
	hub.clients[id] = ch
	return id, ch
}

// Unsubscribe removes a client and closes its channel.
func (hub *StreamHub) Unsubscribe(id uint64) {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	if ch, ok := hub.clients[id]; ok {
		delete(hub.clients, id)
		close(ch)
	}
}

func (hub *StreamHub) broadcast(resp BridgeResponse) int {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	delivered := 0
	for _, ch := range hub.clients {
		select {
		case ch <- resp:
			delivered++
		default:
		}
	}
	return delivered
}

// PushStreamDelta broadcasts a `stream_delta` response to all subscribed clients.
func (hub *StreamHub) PushStreamDelta(demandID, op string, value any) int {
	if op == "" {
		op = "delta"
	}
	return hub.broadcast(BridgeResponse{
		Type:     "stream_delta",
		DemandID: demandID,
		Op:       op,
		Value:    value,
	})
}

// Invalidate broadcasts an `invalidate` response to all subscribed clients.
func (hub *StreamHub) Invalidate(demands []string) int {
	return hub.broadcast(BridgeResponse{
		Type:    "invalidate",
		Demands: demands,
	})
}

// BridgeBatchResponse wraps a batch of `BridgeResponse` items.
type BridgeBatchResponse struct {
	Responses []BridgeResponse `json:"responses"`
}

// Handoff snapshots the VM, signs it with HMAC-SHA256, base64-encodes it, and
// returns a `yuai-wire/v1` HandoffEnvelope.
func (h *Host) Handoff(secret []byte, bundleURL, bridgeURL, mode string) (*HandoffEnvelope, error) {
	if mode == "" {
		mode = "hydrate"
	}
	snap, err := h.Snapshot()
	if err != nil {
		return nil, err
	}
	signed, err := SignSnapshot(snap, secret)
	if err != nil {
		return nil, err
	}
	return &HandoffEnvelope{
		Version:   1,
		BundleURL: bundleURL,
		Snapshot:  base64.StdEncoding.EncodeToString(signed),
		BridgeURL: bridgeURL,
		Mode:      mode,
	}, nil
}

// HandleBridgeBatch dispatches `yuai-wire/v1` bridge requests against registered sources.
func (h *Host) HandleBridgeBatch(requests []BridgeRequest) BridgeBatchResponse {
	responses := make([]BridgeResponse, 0, len(requests))
	for _, req := range requests {
		args := req.Args
		if args == nil {
			args = map[string]any{}
		}
		switch req.Op {
		case "subscribe", "refresh":
			var fn Handler
			if src := h.sources[req.Source]; src != nil {
				if req.Kind == "stream" {
					fn = src.Streams[req.Query]
					if fn == nil {
						fn = src.Queries[req.Query]
					}
				} else {
					fn = src.Queries[req.Query]
					if fn == nil {
						fn = src.Streams[req.Query]
					}
				}
			}
			if fn == nil {
				responses = append(responses, BridgeResponse{
					Type:     "data_result",
					DemandID: req.DemandID,
					Ok:       false,
					Value:    fmt.Sprintf("Unbound query %s.%s", req.Source, req.Query),
				})
				continue
			}
			res, err := fn(args)
			if err != nil {
				responses = append(responses, BridgeResponse{
					Type:     "data_result",
					DemandID: req.DemandID,
					Ok:       false,
					Value:    err.Error(),
				})
			} else {
				responses = append(responses, BridgeResponse{
					Type:     "data_result",
					DemandID: req.DemandID,
					Ok:       true,
					Value:    res,
				})
			}
		case "command":
			var fn Handler
			if src := h.sources[req.Source]; src != nil {
				fn = src.Commands[req.Command]
			}
			if fn == nil {
				responses = append(responses, BridgeResponse{
					Type:      "command_result",
					CommandID: req.CommandID,
					Ok:        false,
					Value:     fmt.Sprintf("Unbound command %s.%s", req.Source, req.Command),
				})
				continue
			}
			res, err := fn(args)
			if err != nil {
				responses = append(responses, BridgeResponse{
					Type:      "command_result",
					CommandID: req.CommandID,
					Ok:        false,
					Value:     err.Error(),
				})
			} else {
				responses = append(responses, BridgeResponse{
					Type:      "command_result",
					CommandID: req.CommandID,
					Ok:        true,
					Value:     res,
				})
			}
		}
	}
	return BridgeBatchResponse{Responses: responses}
}

// HandleBridgeBatchJSON accepts either `{"requests":[...]}` or `[...]` JSON
// and returns marshaled `{"responses":[...]}` JSON.
func (h *Host) HandleBridgeBatchJSON(payload []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(payload))
	var reqs []BridgeRequest
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &reqs); err != nil {
			return nil, err
		}
	} else {
		var env BridgeBatchRequest
		if err := json.Unmarshal([]byte(trimmed), &env); err != nil {
			return nil, err
		}
		reqs = env.Requests
	}
	return json.Marshal(h.HandleBridgeBatch(reqs))
}

func (h *Host) dispatchRaw(inputJSON string) string {
	cIn := C.CString(inputJSON)
	defer C.free(unsafe.Pointer(cIn))
	out := C.yuai_vm_dispatch(h.vm, cIn)
	if out == nil {
		return ""
	}
	s := C.GoString(out)
	C.yuai_string_free(out)
	return s
}

func (h *Host) dispatchMap(m map[string]any) error {
	if h.vm == nil {
		return errors.New("host closed")
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	batch := h.dispatchRaw(string(b))
	if batch != "" {
		h.resolveBatch(batch)
	}
	return nil
}

func (h *Host) resolveBatch(initialJSON string) {
	current := initialJSON
	for round := 0; round < 8; round++ {
		var batch struct {
			Commands []struct {
				CommandID uint32         `json:"command_id"`
				Source    string         `json:"source"`
				Command   string         `json:"command"`
				Args      map[string]any `json:"args"`
			} `json:"commands"`
			Demands []struct {
				Op       string         `json:"op"`
				DemandID string         `json:"demand_id"`
				Kind     string         `json:"kind"`
				Source   string         `json:"source"`
				Query    string         `json:"query"`
				Args     map[string]any `json:"args"`
			} `json:"demands"`
		}
		if err := json.Unmarshal([]byte(current), &batch); err != nil {
			break
		}

		next := ""
		for _, cmd := range batch.Commands {
			ok := false
			var val any
			if src := h.sources[cmd.Source]; src != nil && src.Commands[cmd.Command] != nil {
				res, err := src.Commands[cmd.Command](cmd.Args)
				if err != nil {
					val = err.Error()
				} else {
					ok = true
					val = res
				}
			} else {
				val = fmt.Sprintf("Unbound command %s.%s", cmd.Source, cmd.Command)
			}
			b, _ := json.Marshal(map[string]any{
				"type":       "command_result",
				"command_id": cmd.CommandID,
				"ok":         ok,
				"value":      val,
			})
			next = h.dispatchRaw(string(b))
		}

		for _, d := range batch.Demands {
			if d.Op != "subscribe" && d.Op != "refresh" {
				continue
			}
			src := h.sources[d.Source]
			if src == nil {
				continue
			}
			var fn Handler
			if d.Kind == "stream" {
				fn = src.Streams[d.Query]
				if fn == nil {
					fn = src.Queries[d.Query]
				}
			} else {
				fn = src.Queries[d.Query]
			}
			if fn == nil {
				continue
			}
			res, err := fn(d.Args)
			ok := err == nil
			var val any = res
			if err != nil {
				val = err.Error()
			}
			b, _ := json.Marshal(map[string]any{
				"type":      "data_result",
				"demand_id": d.DemandID,
				"ok":        ok,
				"value":     val,
			})
			next = h.dispatchRaw(string(b))
		}

		if next == "" {
			break
		}
		current = next
	}
}
