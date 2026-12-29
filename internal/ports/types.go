package ports

type Listener struct {
	IP      string
	Port    uint16
	Family  int
	PID     int
	Process string
}

type Result struct {
	Listeners      []Listener
	DesktopVMScope bool
	ScopeNote      string
}
