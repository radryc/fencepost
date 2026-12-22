module github.com/radryc/fencepost/android/gobridge

go 1.26.0

require github.com/radryc/fencepost v0.0.0

require (
	github.com/Microsoft/go-winio v0.6.4 // indirect
	github.com/godbus/dbus/v5 v5.2.4 // indirect
	github.com/vishvananda/netlink v1.3.1 // indirect
	github.com/vishvananda/netns v0.0.5 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/mobile v0.0.0-20261210021432-8278c22f72ca // indirect
	golang.org/x/mod v0.44.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/tools v0.54.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
	golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

replace github.com/radryc/fencepost => ../..

tool golang.org/x/mobile/cmd/gobind
