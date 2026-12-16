package talos

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Semver represents a strict MAJOR.MINOR.PATCH version without pre-release or
// build metadata suffixes.
type Semver struct {
	Major int
	Minor int
	Patch int
}

// String returns the canonical "vMAJOR.MINOR.PATCH" representation.
func (v Semver) String() string {
	return fmt.Sprintf("v%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// Compare returns -1 if v < other, 0 if equal, or +1 if v > other.
func (v Semver) Compare(other Semver) int {
	if v.Major != other.Major {
		if v.Major < other.Major {
			return -1
		}
		return 1
	}
	if v.Minor != other.Minor {
		if v.Minor < other.Minor {
			return -1
		}
		return 1
	}
	if v.Patch != other.Patch {
		if v.Patch < other.Patch {
			return -1
		}
		return 1
	}
	return 0
}

// ParseSemver parses a strict "MAJOR.MINOR.PATCH" or "vMAJOR.MINOR.PATCH"
// release version. Pre-release suffixes and build metadata are rejected.
func ParseSemver(raw string) (Semver, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s != raw {
		return Semver{}, fmt.Errorf("invalid version %q", raw)
	}
	s = strings.TrimPrefix(s, "v")
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Semver{}, fmt.Errorf("version %q must be MAJOR.MINOR.PATCH", raw)
	}
	nums := make([]int, 3)
	for i, p := range parts {
		if p == "" {
			return Semver{}, fmt.Errorf("version %q has empty component", raw)
		}
		for _, ch := range p {
			if ch < '0' || ch > '9' {
				return Semver{}, fmt.Errorf("version %q must contain only decimal release numbers", raw)
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return Semver{}, fmt.Errorf("version %q has invalid numeric component %q", raw, p)
		}
		nums[i] = n
	}
	return Semver{Major: nums[0], Minor: nums[1], Patch: nums[2]}, nil
}

// ExtractImageVersion extracts and parses the semver tag from a container
// image reference (supporting an optional @sha256:<hex> digest, as used by
// Kubernetes component images).
func ExtractImageVersion(image string) (Semver, error) {
	if image == "" || strings.TrimSpace(image) != image {
		return Semver{}, errors.New("image reference must be non-empty without surrounding whitespace")
	}
	ref := image
	if before, digest, hasDigest := strings.Cut(ref, "@"); hasDigest {
		if !isValidSHA256Digest(digest) {
			return Semver{}, fmt.Errorf("image %q has invalid digest %q", image, digest)
		}
		ref = before
	}
	lastSlash := strings.LastIndex(ref, "/")
	lastColon := strings.LastIndex(ref, ":")
	if lastColon <= lastSlash || lastColon == len(ref)-1 {
		return Semver{}, fmt.Errorf("image %q must include a semver tag", image)
	}
	tag := ref[lastColon+1:]
	v, err := ParseSemver(tag)
	if err != nil {
		return Semver{}, fmt.Errorf("image %q tag %q: %w", image, tag, err)
	}
	return v, nil
}

// ExtractInstallerImageVersion extracts and parses the semver tag from a Talos
// UpgradeOS installer image reference. Digest-pinned references (@...) are
// rejected so the installer version tag cannot be decoupled from the pulled
// image content.
func ExtractInstallerImageVersion(image string) (Semver, error) {
	if strings.Contains(image, "@") {
		return Semver{}, fmt.Errorf("installer image %q must not contain a digest reference", image)
	}
	return ExtractImageVersion(image)
}

func isValidSHA256Digest(digest string) bool {
	hexPart, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(hexPart) != 64 {
		return false
	}
	for _, ch := range hexPart {
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
			return false
		}
	}
	return true
}

// ValidateVersionStep enforces the hardcoded upgrade version guardrails:
//   - no downgrades (to < from)
//   - no major version changes
//   - at most maxMinorStep minor versions forward (capped at 1)
//   - optional upper bound maxVersion
func ValidateVersionStep(from, to Semver, maxMinorStep int, maxVersion *Semver) error {
	if maxMinorStep < 0 || maxMinorStep > 1 {
		return fmt.Errorf("maxMinorStep %d is out of range (allowed: 0 or 1)", maxMinorStep)
	}
	if to.Compare(from) < 0 {
		return fmt.Errorf("downgrade from %s to %s is forbidden", from, to)
	}
	if to.Major != from.Major {
		return fmt.Errorf("major version jump from %s to %s is forbidden", from, to)
	}
	if to.Minor-from.Minor > maxMinorStep {
		return fmt.Errorf("minor version jump from %s to %s exceeds maxMinorStep %d", from, to, maxMinorStep)
	}
	if maxVersion != nil && to.Compare(*maxVersion) > 0 {
		return fmt.Errorf("target version %s exceeds configured maxVersion %s", to, *maxVersion)
	}
	return nil
}
