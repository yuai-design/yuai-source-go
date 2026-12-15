package yuai

import (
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
}
