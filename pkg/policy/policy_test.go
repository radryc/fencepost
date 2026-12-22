package policy

import (
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/radryc/fencepost/pkg/api"
)

func mustNode(id, hostname, ipv4, owner string, tags ...string) api.NodeView {
	return api.NodeView{ID: id, Hostname: hostname, IPv4: ipv4, IPv6: "", OwnerUID: owner, Tags: tags}
}

func TestCompileAndEvaluateACLs(t *testing.T) {
	raw := json.RawMessage(`{
		"groups": {"group:sre": ["admin@example.com"]},
		"tagOwners": {"tag:strata-cluster": ["group:sre"]},
		"acls": [
			{"action": "accept", "src": ["tag:client"], "dst": ["tag:server:443,8000-8080"]},
			{"action": "accept", "src": ["group:sre"], "dst": ["tag:server:*"]},
			{"action": "deny", "src": ["tag:guest"], "dst": ["*:*"]},
			{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]}
		]
	}`)
	self := mustNode("self", "server", "100.120.0.2", "", "tag:server")
	peers := []api.NodeView{
		mustNode("client", "laptop", "100.120.0.1", "", "tag:client"),
		mustNode("admin", "adminbox", "100.120.0.3", "admin@example.com"),
		mustNode("guest", "guestbox", "100.120.0.4", "guest@example.com", "tag:guest"),
		mustNode("member", "bob", "100.120.0.5", "bob@example.com"),
		mustNode("stranger", "stranger", "100.120.0.6", ""),
	}
	compiled, err := Compile(raw, self, peers)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	selfIP := netip.MustParseAddr("100.120.0.2")
	cases := []struct {
		name   string
		src    string
		dst    string
		proto  uint8
		port   uint16
		accept bool
	}{
		{"client->server 443 tcp", "100.120.0.1", "100.120.0.2", 6, 443, true},
		{"client->server 8001 tcp", "100.120.0.1", "100.120.0.2", 6, 8001, true},
		{"client->server 22 tcp denied", "100.120.0.1", "100.120.0.2", 6, 22, false},
		{"client->server 9000 udp denied", "100.120.0.1", "100.120.0.2", 17, 9000, false},
		{"sre group->server 22 tcp", "100.120.0.3", "100.120.0.2", 6, 22, true},
		{"explicit deny beats later member accept", "100.120.0.4", "100.120.0.2", 6, 443, false},
		{"member autogroup self", "100.120.0.5", "100.120.0.2", 6, 12345, true},
		{"stranger denied", "100.120.0.6", "100.120.0.2", 6, 443, false},
		{"client to other dest denied", "100.120.0.1", "100.120.0.3", 6, 443, false},
		{"numeric port rule rejects icmp", "100.120.0.1", "100.120.0.2", 1, 0, false},
	}
	for _, tc := range cases {
		got := compiled.Evaluate(netip.MustParseAddr(tc.src), netip.MustParseAddr(tc.dst), tc.proto, tc.port)
		if got != tc.accept {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.accept)
		}
	}
	if _, err := netip.ParseAddr(selfIP.String()); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyWildcardAndNameSelectors(t *testing.T) {
	self := mustNode("self-id", "server", "100.120.0.2", "")
	peers := []api.NodeView{
		mustNode("peer-id", "peer-a", "100.120.0.3", ""),
		mustNode("peer-b", "peer-b", "100.120.0.4", ""),
	}
	raw := json.RawMessage(`{"acls":[
		{"action":"accept","src":["peer-a","100.120.0.4"],"dst":["100.120.0.2:443"]},
		{"action":"accept","src":["*"],"dst":["*:*"],"proto":"ignored"}
	]}`)
	compiled, err := Compile(raw, self, peers)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if !compiled.Evaluate(netip.MustParseAddr("100.120.0.3"), netip.MustParseAddr("100.120.0.2"), 6, 443) {
		t.Fatal("hostname selector rule should accept")
	}
	if !compiled.Evaluate(netip.MustParseAddr("100.120.0.4"), netip.MustParseAddr("100.120.0.2"), 6, 22) {
		t.Fatal("wildcard rule should accept")
	}

	only443 := json.RawMessage(`{"acls":[{"action":"accept","src":["*"],"dst":["100.120.0.2:443"]}]}`)
	compiled, err = Compile(only443, self, peers)
	if err != nil {
		t.Fatal(err)
	}
	if compiled.Evaluate(netip.MustParseAddr("100.120.0.3"), netip.MustParseAddr("100.120.0.2"), 6, 443) != true {
		t.Fatal("expected 443 accept")
	}
	if compiled.Evaluate(netip.MustParseAddr("100.120.0.3"), netip.MustParseAddr("100.120.0.2"), 6, 444) {
		t.Fatal("expected 444 deny")
	}
}

func TestAllowsAnyInbound(t *testing.T) {
	self := mustNode("self", "server", "100.120.0.2", "", "tag:server")
	peers := []api.NodeView{
		mustNode("client", "laptop", "100.120.0.1", "", "tag:client"),
		mustNode("guest", "guest", "100.120.0.3", "", "tag:guest"),
	}
	raw := json.RawMessage(`{"acls":[
		{"action":"deny","src":["tag:guest"],"dst":["*:*"]},
		{"action":"accept","src":["tag:client"],"dst":["tag:server:443"]}
	]}`)
	compiled, err := Compile(raw, self, peers)
	if err != nil {
		t.Fatal(err)
	}
	if !compiled.AllowsAnyInbound(netip.MustParseAddr("100.120.0.1")) {
		t.Fatal("client should be allowed for punch reachability")
	}
	if compiled.AllowsAnyInbound(netip.MustParseAddr("100.120.0.3")) {
		t.Fatal("guest should be denied")
	}
	if compiled.AllowsAnyInbound(netip.MustParseAddr("100.120.0.99")) {
		t.Fatal("unknown peer should be denied")
	}
	allowAll, err := Compile(json.RawMessage(`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`), self, peers)
	if err != nil {
		t.Fatal(err)
	}
	if !allowAll.AllowsAnyInbound(netip.MustParseAddr("100.120.0.1")) || !allowAll.AllowsAnyInbound(netip.MustParseAddr("100.120.0.99")) {
		t.Fatal("wildcard accept should allow any source")
	}
	if !(&Compiled{AllowAll: true}).AllowsAnyInbound(netip.MustParseAddr("100.120.0.1")) {
		t.Fatal("nil/allow-all policy should allow")
	}
}

func TestPolicyCompileEmptyAndInvalid(t *testing.T) {
	if c, err := Compile(nil, api.NodeView{}, nil); err != nil || !c.AllowAll {
		t.Fatalf("nil policy = %+v, err=%v; want allow-all", c, err)
	}
	if c, err := Compile(json.RawMessage(`{}`), api.NodeView{ID: "s", IPv4: "100.120.0.2"}, nil); err != nil {
		t.Fatalf("empty object policy: %v", err)
	} else if c.AllowAll || c.Evaluate(netip.MustParseAddr("100.120.0.1"), netip.MustParseAddr("100.120.0.2"), 6, 80) {
		t.Fatal("empty object policy should fail closed")
	}
	if c, err := Compile(json.RawMessage(`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`), api.NodeView{ID: "s", IPv4: "100.120.0.2"}, nil); err != nil || !c.AllowAll {
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Compile(json.RawMessage(`{not-json`), api.NodeView{}, nil); err == nil {
		t.Fatal("expected invalid JSON error")
	}
	bad := []string{
		`{"acls":[{"action":"bogus","src":["*"],"dst":["*:*"]}]}`,
		`{"acls":[{"action":"accept","src":[],"dst":["*:*"]}]}`,
		`{"acls":[{"action":"accept","src":["*"],"dst":[]}]}`,
		`{"acls":[{"action":"accept","src":["tag:"],"dst":["*:*"]}]}`,
		`{"acls":[{"action":"accept","src":["*"],"dst":["tag:server:0"]}]}`,
		`{"acls":[{"action":"accept","src":["*"],"dst":["tag:server:70000"]}]}`,
		`{"acls":[{"action":"accept","src":["*"],"dst":["tag:server:10-5"]}]}`,
		`{"acls":[{"action":"accept","src":["group:missing"],"dst":["*:*"]}]}`,
		`{"groups":{"badname":["x"]},"acls":[]}`,
		`{"tagOwners":{"tag:server":["bad group"]},"acls":[]}`,
	}
	for i, raw := range bad {
		if err := Validate(json.RawMessage(raw)); err == nil {
			t.Errorf("case %d: expected validation error for %s", i, raw)
		}
	}
}
