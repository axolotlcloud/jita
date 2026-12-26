package provider

import "github.com/axolotlcloud/jita/internal/redact"

// The sentinels' text is fixed, so redact.Reason may name them in published
// status, Events, logs, and web responses.
func init() {
	redact.Register(ErrPermanent, ErrGrantChanged, ErrRejected, ErrPreBind)
}
