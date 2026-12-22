// Package policy parses, validates, and compiles Fencepost's declarative ACL
// policy into receiver-side rules keyed by peer identity, tags, owner, and
// allowed destination ports.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/radryc/fencepost/pkg/api"
)

// Policy is the declarative network policy document.
type Policy struct {
	Groups    map[string][]string `json:"groups,omitempty"`
	TagOwners map[string][]string `json:"tagOwners,omitempty"`
	ACLs      []ACLRule           `json:"acls,omitempty"`
}

// ACLRule is one ordered ACL rule.
type ACLRule struct {
	Action string   `json:"action"`
	Src    []string `json:"src"`
	Dst    []string `json:"dst"`
}

// Compiled is a policy bound to a specific local node and peer set.
type Compiled struct {
	AllowAll bool
	self     *nodeInfo
	selfIPv4 netip.Addr
	selfIPv6 netip.Addr
	groups   map[string]map[string]bool
	peers    map[netip.Addr]*nodeInfo
	rules    []compiledRule
}

type nodeInfo struct {
	id       string
	hostname string
	owner    string
	tags     map[string]bool
	ipv4     netip.Addr
	ipv6     netip.Addr
}

type selector struct {
	kind   string // any, tag, group, member, self, prefix, name
	value  string
	prefix netip.Prefix
}

type portRange struct {
	start uint16
	end   uint16
}

type portSet struct {
	any    bool
	ranges []portRange
}

type dstSelector struct {
	sel   selector
	ports portSet
}

type compiledRule struct {
	action string
	src    []selector
	dst    []dstSelector
}

// Validate checks the policy document structure and selector/port syntax.
func Validate(raw json.RawMessage) error {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return fmt.Errorf("invalid policy JSON: %w", err)
	}
	_, err := buildRules(&p)
	return err
}

// AllowAllCompiled returns a policy that permits all traffic. It is used when
// no policy document is present in a netmap.
func AllowAllCompiled() *Compiled { return &Compiled{AllowAll: true} }

// DenyAllCompiled returns a fail-closed policy.
func DenyAllCompiled() *Compiled { return &Compiled{} }

// Compile parses raw and binds it to self and peers for packet evaluation.
// An empty or null document means allow-all for backwards compatibility with
// netmaps that predate policy delivery.
func Compile(raw json.RawMessage, self api.NodeView, peers []api.NodeView) (*Compiled, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return AllowAllCompiled(), nil
	}
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("invalid policy JSON: %w", err)
	}
	rules, err := buildRules(&p)
	if err != nil {
		return nil, err
	}
	selfNode := makeNodeInfo(self)
	c := &Compiled{
		self:     selfNode,
		selfIPv4: selfNode.ipv4,
		selfIPv6: selfNode.ipv6,
		groups:   make(map[string]map[string]bool),
		peers:    make(map[netip.Addr]*nodeInfo, len(peers)),
		rules:    rules,
	}
	c.self = selfNode
	for g, members := range p.Groups {
		set := make(map[string]bool, len(members))
		for _, m := range members {
			set[strings.TrimSpace(m)] = true
		}
		c.groups[strings.TrimPrefix(g, "group:")] = set
	}
	for _, pv := range peers {
		n := makeNodeInfo(pv)
		if n.ipv4.IsValid() {
			c.peers[n.ipv4] = n
		}
		if n.ipv6.IsValid() {
			c.peers[n.ipv6] = n
		}
	}
	return c, nil
}

func makeNodeInfo(v api.NodeView) *nodeInfo {
	n := &nodeInfo{
		id:       v.ID,
		hostname: strings.ToLower(v.Hostname),
		owner:    v.OwnerUID,
		tags:     make(map[string]bool, len(v.Tags)),
	}
	for _, t := range v.Tags {
		n.tags[strings.ToLower(strings.TrimSpace(t))] = true
	}
	if ip, err := netip.ParseAddr(strings.TrimSpace(v.IPv4)); err == nil && ip.Is4() {
		n.ipv4 = ip.Unmap()
	}
	if ip, err := netip.ParseAddr(strings.TrimSpace(v.IPv6)); err == nil && ip.Is6() {
		n.ipv6 = ip
	}
	return n
}

func buildRules(p *Policy) ([]compiledRule, error) {
	for g, members := range p.Groups {
		if !strings.HasPrefix(g, "group:") || !validSelectorName(strings.TrimPrefix(g, "group:")) {
			return nil, fmt.Errorf("invalid group name %q", g)
		}
		for _, m := range members {
			if strings.TrimSpace(m) == "" {
				return nil, fmt.Errorf("group %q has an empty member", g)
			}
		}
	}
	for tag, owners := range p.TagOwners {
		if !strings.HasPrefix(tag, "tag:") || !validSelectorName(strings.TrimPrefix(tag, "tag:")) {
			return nil, fmt.Errorf("invalid tagOwners key %q", tag)
		}
		for _, owner := range owners {
			if _, err := parseSelector(owner); err != nil {
				return nil, fmt.Errorf("tagOwners[%s]: %w", tag, err)
			}
		}
	}
	rules := make([]compiledRule, 0, len(p.ACLs))
	for i, raw := range p.ACLs {
		action := strings.ToLower(strings.TrimSpace(raw.Action))
		if action != "accept" && action != "deny" {
			return nil, fmt.Errorf("acls[%d]: action must be accept or deny", i)
		}
		if len(raw.Src) == 0 || len(raw.Dst) == 0 {
			return nil, fmt.Errorf("acls[%d]: src and dst must be non-empty", i)
		}
		rule := compiledRule{action: action}
		for _, s := range raw.Src {
			sel, err := parseSelector(s)
			if err != nil {
				return nil, fmt.Errorf("acls[%d].src: %w", i, err)
			}
			if sel.kind == "group" {
				if _, ok := p.Groups["group:"+sel.value]; !ok {
					return nil, fmt.Errorf("acls[%d].src: unknown group %q", i, sel.value)
				}
			}
			rule.src = append(rule.src, sel)
		}
		for _, d := range raw.Dst {
			selStr, ports, err := splitDst(d)
			if err != nil {
				return nil, fmt.Errorf("acls[%d].dst: %w", i, err)
			}
			sel, err := parseSelector(selStr)
			if err != nil {
				return nil, fmt.Errorf("acls[%d].dst: %w", i, err)
			}
			rule.dst = append(rule.dst, dstSelector{sel: sel, ports: ports})
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

func splitDst(entry string) (string, portSet, error) {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return "", portSet{}, errors.New("empty destination selector")
	}
	// An IPv6 address/prefix contains colons itself and means all ports.
	if _, err := netip.ParseAddr(entry); err == nil {
		return entry, portSet{any: true}, nil
	}
	if _, err := netip.ParsePrefix(entry); err == nil {
		return entry, portSet{any: true}, nil
	}
	idx := strings.LastIndexByte(entry, ':')
	if idx <= 0 {
		return entry, portSet{any: true}, nil
	}
	portPart := strings.TrimSpace(entry[idx+1:])
	if portPart == "" {
		return "", portSet{}, fmt.Errorf("missing ports in %q", entry)
	}
	selPart := entry[:idx]
	ports, err := parsePortSet(portPart)
	if err != nil {
		// Not a port specification: treat the whole entry as a selector
		// (for example a name containing a colon is not expected, but fail
		// clearly if the selector itself is invalid).
		sel, selErr := parseSelector(entry)
		if selErr != nil {
			return "", portSet{}, fmt.Errorf("%q: %v", entry, err)
		}
		return sel.kindValue(), portSet{any: true}, nil
	}
	if selPart == "" {
		return "", portSet{}, fmt.Errorf("missing selector in %q", entry)
	}
	return selPart, ports, nil
}

func (s selector) kindValue() string {
	switch s.kind {
	case "tag":
		return "tag:" + s.value
	case "group":
		return "group:" + s.value
	case "member":
		return "autogroup:member"
	case "self":
		return "autogroup:self"
	case "prefix":
		if s.prefix.IsSingleIP() {
			return s.prefix.Addr().String()
		}
		return s.prefix.String()
	case "name":
		return s.value
	default:
		return "*"
	}
}

func parseSelector(raw string) (selector, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return selector{}, errors.New("empty selector")
	}
	if s == "*" {
		return selector{kind: "any"}, nil
	}
	if strings.EqualFold(s, "autogroup:member") {
		return selector{kind: "member"}, nil
	}
	if strings.EqualFold(s, "autogroup:self") {
		return selector{kind: "self"}, nil
	}
	if strings.HasPrefix(s, "tag:") {
		v := strings.ToLower(strings.TrimPrefix(s, "tag:"))
		if !validSelectorName(v) {
			return selector{}, fmt.Errorf("invalid tag selector %q", s)
		}
		return selector{kind: "tag", value: "tag:" + v}, nil
	}
	if strings.HasPrefix(s, "group:") {
		v := strings.ToLower(strings.TrimPrefix(s, "group:"))
		if !validSelectorName(v) {
			return selector{}, fmt.Errorf("invalid group selector %q", s)
		}
		return selector{kind: "group", value: v}, nil
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return selector{kind: "prefix", prefix: pfx.Masked()}, nil
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		ip = ip.Unmap()
		return selector{kind: "prefix", prefix: netip.PrefixFrom(ip, ip.BitLen())}, nil
	}
	// Node ID or hostname.
	if len(s) > 253 || strings.ContainsAny(s, " \t\r\n") {
		return selector{}, fmt.Errorf("invalid selector %q", s)
	}
	return selector{kind: "name", value: strings.ToLower(s)}, nil
}

func parsePortSet(spec string) (portSet, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return portSet{}, errors.New("empty port specification")
	}
	if spec == "*" {
		return portSet{any: true}, nil
	}
	var out portSet
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return portSet{}, fmt.Errorf("empty port entry in %q", spec)
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			start, err1 := parsePort(bounds[0])
			end, err2 := parsePort(bounds[1])
			if err1 != nil || err2 != nil || start > end {
				return portSet{}, fmt.Errorf("invalid port range %q", part)
			}
			out.ranges = append(out.ranges, portRange{start: start, end: end})
			continue
		}
		p, err := parsePort(part)
		if err != nil {
			return portSet{}, fmt.Errorf("invalid port %q", part)
		}
		out.ranges = append(out.ranges, portRange{start: p, end: p})
	}
	return out, nil
}

func parsePort(s string) (uint16, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, errors.New("port out of range")
	}
	return uint16(n), nil
}

func validSelectorName(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return false
	}
	return true
}

// Evaluate decides whether an inbound packet from srcIP to dstIP (which must
// be one of this node's mesh addresses) is permitted. Rules are evaluated in
// order and the first match wins; default is deny.
func (c *Compiled) Evaluate(srcIP, dstIP netip.Addr, proto uint8, dstPort uint16) bool {
	if c == nil || c.AllowAll {
		return true
	}
	srcIP = srcIP.Unmap()
	dstIP = dstIP.Unmap()
	if !dstIP.IsValid() {
		return false
	}
	isSelfDst := (c.selfIPv4.IsValid() && dstIP == c.selfIPv4) || (c.selfIPv6.IsValid() && dstIP == c.selfIPv6)
	if !isSelfDst {
		return false
	}
	peer := c.peers[srcIP]
	if peer == nil {
		return false
	}
	for _, rule := range c.rules {
		if !rule.matchesSrc(peer, c.self, c.groups) {
			continue
		}
		if !rule.matchesDst(c, dstIP, proto, dstPort) {
			continue
		}
		return rule.action == "accept"
	}
	return false
}

// AllowsAnyInbound reports whether the compiled policy has an accept rule
// matching any traffic from srcIP to this node (ports/protocol ignored). It is
// used by the control plane to decide whether a punch rendezvous between two
// peers is worth permitting.
func (c *Compiled) AllowsAnyInbound(srcIP netip.Addr) bool {
	if c == nil || c.AllowAll {
		return true
	}
	srcIP = srcIP.Unmap()
	peer := c.peers[srcIP]
	if peer == nil {
		// Punch reachability may see a wildcard/prefix rule; evaluate against
		// a synthetic node carrying only the source IP.
		peer = &nodeInfo{}
		if srcIP.Is4() {
			peer.ipv4 = srcIP
		} else if srcIP.Is6() {
			peer.ipv6 = srcIP
		}
	}
	for _, rule := range c.rules {
		if !rule.matchesSrc(peer, c.self, c.groups) {
			continue
		}
		if !rule.matchesAnyDst(c) {
			continue
		}
		return rule.action == "accept"
	}
	return false
}

func (r compiledRule) matchesAnyDst(c *Compiled) bool {
	for _, d := range r.dst {
		if d.sel.matchesNode(c.self, c.self, c.groups) {
			return true
		}
		if d.sel.kind == "prefix" {
			if c.selfIPv4.IsValid() && d.sel.matchesIP(c.selfIPv4) {
				return true
			}
			if c.selfIPv6.IsValid() && d.sel.matchesIP(c.selfIPv6) {
				return true
			}
		}
	}
	return false
}

func (r compiledRule) matchesSrc(peer, self *nodeInfo, groups map[string]map[string]bool) bool {
	for _, sel := range r.src {
		if sel.matchesNode(peer, self, groups) {
			return true
		}
	}
	return false
}

func (r compiledRule) matchesDst(c *Compiled, dstIP netip.Addr, proto uint8, dstPort uint16) bool {
	for _, d := range r.dst {
		if !d.sel.matchesNode(c.self, c.self, c.groups) {
			// A prefix selector can match the destination IP equivalently.
			if d.sel.kind != "prefix" || !d.sel.matchesIP(dstIP) {
				continue
			}
		}
		if !d.ports.matches(proto, dstPort) {
			continue
		}
		return true
	}
	return false
}

func (s selector) matchesIP(ip netip.Addr) bool {
	if s.kind != "prefix" || !s.prefix.IsValid() {
		return false
	}
	return s.prefix.Contains(ip.Unmap())
}

func (s selector) matchesNode(node, self *nodeInfo, groups map[string]map[string]bool) bool {
	if node == nil {
		return false
	}
	switch s.kind {
	case "any":
		return true
	case "tag":
		return node.tags[s.value]
	case "group":
		return groups[s.value][node.owner]
	case "member":
		return node.owner != ""
	case "self":
		return self != nil && node.id == self.id
	case "prefix":
		if node.ipv4.IsValid() && s.matchesIP(node.ipv4) {
			return true
		}
		return node.ipv6.IsValid() && s.matchesIP(node.ipv6)
	case "name":
		return strings.ToLower(node.id) == s.value || node.hostname == s.value
	}
	return false
}

func (p portSet) matches(proto uint8, dstPort uint16) bool {
	if p.any {
		return true
	}
	if proto != 6 && proto != 17 { // TCP/UDP only when ports are specified
		return false
	}
	for _, r := range p.ranges {
		if dstPort >= r.start && dstPort <= r.end {
			return true
		}
	}
	return false
}

// AllowsAnyOutboundTo reports whether the compiled policy has an accept rule
// matching traffic from this node (the policy's self) to dstIP on any
// protocol/destination selector (ports ignored). It is used by the relay
// fallback to reject forwarding between peers that the ACL policy does not
// permit to communicate at all; the receiver-side packet filter still enforces
// the exact protocol/port rules on decrypted traffic.
func (c *Compiled) AllowsAnyOutboundTo(dstIP netip.Addr) bool {
	if c == nil || c.AllowAll {
		return true
	}
	dstIP = dstIP.Unmap()
	dst := c.peers[dstIP]
	if dst == nil {
		return false
	}
	for _, rule := range c.rules {
		if !rule.matchesSrc(c.self, c.self, c.groups) {
			continue
		}
		matched := false
		for _, d := range rule.dst {
			switch d.sel.kind {
			case "any":
				matched = true
			case "prefix":
				if (dst.ipv4.IsValid() && d.sel.matchesIP(dst.ipv4)) || (dst.ipv6.IsValid() && d.sel.matchesIP(dst.ipv6)) {
					matched = true
				}
			default:
				if d.sel.matchesNode(dst, c.self, c.groups) {
					matched = true
				}
			}
			if matched {
				break
			}
		}
		if matched {
			return rule.action == "accept"
		}
	}
	return false
}
