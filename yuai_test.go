package yuai

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func collectText(nodes []Node) string {
	var parts []string
	for _, n := range nodes {
		if n.Kind == "text" {
			parts = append(parts, n.Text)
		} else {
			if sub := collectText(n.Children); sub != "" {
				parts = append(parts, sub)
			}
		}
	}
	return strings.Join(parts, " ")
}

func findTagID(nodes []Node, tag string) (uint32, bool) {
	for _, n := range nodes {
		if n.Tag == tag {
			return n.ID, true
		}
		if id, ok := findTagID(n.Children, tag); ok {
			return id, true
		}
	}
	return 0, false
}

func TestEndToEndGoSourceHostAndSigning(t *testing.T) {
	src := `
use generic.*
source Greeter {
  query greeting(name: String) : String
  command rename(next: String) : Result(String, String) invalidates [greeting]
}

component Main {
  fun render {
    <Column>
      {when Greeter.greeting(name: "Go") {
        Ready(msg) => <Text>{msg}</Text>
      }}
      <Button onClick={Greeter.rename(next: "Gopher")}>"Rename"</Button>
    </Column>
  }
}
`
	bundle, err := Compile(src)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}

	prefix := "Hello"
	sources := map[string]*SourceBinding{
		"Greeter": NewSource().
			Query("greeting", func(args map[string]any) (any, error) {
				return prefix + " " + args["name"].(string), nil
			}).
			Command("rename", func(args map[string]any) (any, error) {
				prefix = "Hi " + args["next"].(string)
				return prefix, nil
			}),
	}

	host, err := NewHost(bundle, Route{Path: "/"}, DefaultWebTarget(), sources)
	if err != nil {
		t.Fatalf("NewHost failed: %v", err)
	}
	defer host.Close()

	tree, err := host.TreeSnapshot()
	if err != nil {
		t.Fatalf("TreeSnapshot failed: %v", err)
	}
	if txt := collectText(tree.Nodes); !strings.Contains(txt, "Hello Go") {
		t.Fatalf("expected Hello Go, got %q", txt)
	}

	btnID, ok := findTagID(tree.Nodes, "Button")
	if !ok {
		t.Fatalf("Button not found")
	}
	if err := host.SendUserEvent(btnID, "click", nil); err != nil {
		t.Fatalf("SendUserEvent failed: %v", err)
	}
	tree2, _ := host.TreeSnapshot()
	if txt := collectText(tree2.Nodes); !strings.Contains(txt, "Hi Gopher Go") {
		t.Fatalf("expected Hi Gopher Go after invalidation, got %q", txt)
	}

	snap, err := host.Snapshot()
	if err != nil || len(snap) == 0 {
		t.Fatalf("Snapshot failed: %v", err)
	}
	signed, err := SignSnapshot(snap, []byte("secret-key"))
	if err != nil {
		t.Fatalf("SignSnapshot failed: %v", err)
	}
	verified, err := VerifySnapshot(signed, []byte("secret-key"))
	if err != nil || len(verified) != len(snap) {
		t.Fatalf("VerifySnapshot failed: %v", err)
	}

	env, err := host.Handoff([]byte("secret-key"), "/assets/app.ybc", "/_yuai/bridge", "")
	if err != nil {
		t.Fatalf("Handoff failed: %v", err)
	}
	if env.Version != 1 || env.BundleURL != "/assets/app.ybc" || env.BridgeURL != "/_yuai/bridge" || env.Mode != "hydrate" {
		t.Fatalf("unexpected handoff envelope: %+v", env)
	}
	decodedSigned, err := base64.StdEncoding.DecodeString(env.Snapshot)
	if err != nil {
		t.Fatalf("base64 decode failed: %v", err)
	}
	if _, err := VerifySnapshot(decodedSigned, []byte("secret-key")); err != nil {
		t.Fatalf("VerifySnapshot on handoff failed: %v", err)
	}

	reqJSON := `{"requests":[` +
		`{"op":"subscribe","demand_id":"d-1","source":"Greeter","query":"greeting","args":{"name":"Client"}},` +
		`{"op":"command","command_id":7,"source":"Greeter","command":"rename","args":{"next":"Wire"}},` +
		`{"op":"refresh","demand_id":"d-1","source":"Greeter","query":"greeting","args":{"name":"Client"}},` +
		`{"op":"unsubscribe","demand_id":"d-1"}` +
		`]}`
	respJSON, err := host.HandleBridgeBatchJSON([]byte(reqJSON))
	if err != nil {
		t.Fatalf("HandleBridgeBatchJSON failed: %v", err)
	}
	var batchResp BridgeBatchResponse
	if err := json.Unmarshal(respJSON, &batchResp); err != nil {
		t.Fatalf("unmarshal bridge response failed: %v", err)
	}
	if len(batchResp.Responses) != 3 {
		t.Fatalf("expected 3 responses, got %d: %s", len(batchResp.Responses), string(respJSON))
	}
	if batchResp.Responses[0].Type != "data_result" || !batchResp.Responses[0].Ok || batchResp.Responses[0].Value != "Hi Gopher Client" {
		t.Fatalf("unexpected response[0]: %+v", batchResp.Responses[0])
	}
	if batchResp.Responses[1].Type != "command_result" || batchResp.Responses[1].CommandID != 7 || !batchResp.Responses[1].Ok || batchResp.Responses[1].Value != "Hi Wire" {
		t.Fatalf("unexpected response[1]: %+v", batchResp.Responses[1])
	}
	if batchResp.Responses[2].Type != "data_result" || !batchResp.Responses[2].Ok || batchResp.Responses[2].Value != "Hi Wire Client" {
		t.Fatalf("unexpected response[2]: %+v", batchResp.Responses[2])
	}

	// Real-time push streaming: PushStreamDelta, FormatSSEFrame, StreamHub
	if err := host.PushStreamDelta("d-1", "append", map[string]any{"msg": "live"}); err != nil {
		t.Fatalf("PushStreamDelta failed: %v", err)
	}

	hub := NewStreamHub()
	id1, ch1 := hub.Subscribe()
	id2, ch2 := hub.Subscribe()

	if n := hub.PushStreamDelta("d-1", "append", "hello"); n != 2 {
		t.Fatalf("expected 2 deliveries, got %d", n)
	}
	msg1 := <-ch1
	msg2 := <-ch2
	if msg1.Type != "stream_delta" || msg1.DemandID != "d-1" || msg1.Op != "append" || msg1.Value != "hello" {
		t.Fatalf("unexpected stream_delta msg: %+v", msg1)
	}
	if msg2.Type != "stream_delta" {
		t.Fatalf("unexpected msg2: %+v", msg2)
	}

	sse, err := FormatSSEFrame(msg1)
	if err != nil {
		t.Fatalf("FormatSSEFrame failed: %v", err)
	}
	if !strings.HasPrefix(sse, "event: yuai\ndata: ") || !strings.HasSuffix(sse, "\n\n") {
		t.Fatalf("unexpected SSE frame: %q", sse)
	}

	hub.Unsubscribe(id2)
	if n := hub.Invalidate([]string{"d-1", "d-2"}); n != 1 {
		t.Fatalf("expected 1 delivery after unsubscribe, got %d", n)
	}
	inv := <-ch1
	if inv.Type != "invalidate" || len(inv.Demands) != 2 || inv.Demands[0] != "d-1" {
		t.Fatalf("unexpected invalidate msg: %+v", inv)
	}
	hub.Unsubscribe(id1)
}
