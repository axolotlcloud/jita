package kubernetes

import (
	"errors"

	"github.com/axolotlcloud/jita/internal/redact"
)

// ErrAutoApproveRefused has fixed text, so it is safe to publish.
var ErrAutoApproveRefused = errors.New("kubernetes grants cannot be proven read-only")

func init() {
	redact.Register(ErrAutoApproveRefused)
}
