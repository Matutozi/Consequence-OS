package policy

// Targets names, for each tool, the arguments that say what a call acts on.
type Targets map[string][]string

// Target is what one call acts on.
type Target struct {
	Args string // the arguments' names, e.g. "order_id"
	Hash string // a hash of their values; empty when the call can't be told apart
}

// WithTargets sets the tools' targets.
func WithTargets(Targets) Option { return func(*Engine) {} }

// Target returns what a call acts on. Stub.
func (e *Engine) Target(string, map[string]any) Target { return Target{} }
