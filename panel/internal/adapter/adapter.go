package adapter

import "sbui/panel/internal/protocol"

// Status describes the runtime state of the underlying proxy core.
type Status struct {
	CoreType string `json:"core_type"`
	Running  bool   `json:"running"`
	Version  string `json:"version,omitempty"`
	Message  string `json:"message,omitempty"`
}

// CoreAdapter abstracts proxy core management so future adapters (e.g. Xray) can plug in cleanly.
type CoreAdapter interface {
	Type() string
	Status() Status
	ListNodes() ([]*protocol.Spec, error)
	GetNode(id string) (*protocol.Spec, error)
	SaveNode(spec *protocol.Spec) (*protocol.Spec, error)
	DeleteNode(id string) error
	SetNodeEnabled(id string, enabled bool) error
	Validate() error
	Restart() error
	TailLog(lines int) ([]string, error)
	LogFilePath() string
}
