package talos

import (
	"strings"
	"testing"
)

func TestParseSemver(t *testing.T) {
	valid := []struct {
		in   string
		want Semver
		str  string
	}{
		{"v1.11.5", Semver{1, 11, 5}, "v1.11.5"},
		{"1.33.2", Semver{1, 33, 2}, "v1.33.2"},
		{"v0.0.1", Semver{0, 0, 1}, "v0.0.1"},
	}
	for _, tc := range valid {
		got, err := ParseSemver(tc.in)
		if err != nil {
			t.Fatalf("ParseSemver(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want || got.String() != tc.str {
			t.Fatalf("ParseSemver(%q) = %+v (%q), want %+v (%q)", tc.in, got, got.String(), tc.want, tc.str)
		}
	}

	invalid := []string{
		"",
		" v1.11.5",
		"v1.11.5 ",
		"v1.11",
		"v1.11.5.1",
		"v1.11.5-alpha.1",
		"v1.11.5+build.1",
		"v1.x.5",
		"vv1.11.5",
		"v1.-1.5",
	}
	for _, in := range invalid {
		if _, err := ParseSemver(in); err == nil {
			t.Errorf("ParseSemver(%q) expected error, got nil", in)
		}
	}
}

func TestExtractImageVersion(t *testing.T) {
	valid := []struct {
		image string
		want  string
	}{
		{"factory.talos.dev/installer/abcd1234:v1.11.5", "v1.11.5"},
		{"ghcr.io/siderolabs/installer:1.12.0", "v1.12.0"},
		{"registry.k8s.io/kube-apiserver:v1.33.1@sha256:" + strings.Repeat("a", 64), "v1.33.1"},
		{"registry.k8s.io/kube-proxy:1.33.2@sha256:" + strings.Repeat("0", 64), "v1.33.2"},
	}
	for _, tc := range valid {
		got, err := ExtractImageVersion(tc.image)
		if err != nil {
			t.Fatalf("ExtractImageVersion(%q) unexpected error: %v", tc.image, err)
		}
		if got.String() != tc.want {
			t.Fatalf("ExtractImageVersion(%q) = %s, want %s", tc.image, got, tc.want)
		}
	}

	invalid := []string{
		"",
		" factory.talos.dev/installer/abcd:v1.11.5",
		"factory.talos.dev/installer/abcd",
		"factory.talos.dev/installer/abcd:latest",
		"factory.talos.dev/installer/abcd:v1.11.5-rc.1",
		"factory.talos.dev/installer/abcd1234@sha256:" + strings.Repeat("a", 64),
		"factory.talos.dev/installer/abcd:v1.11.5@sha256:nothex",
		"factory.talos.dev/installer/abcd:v1.11.5@md5:" + strings.Repeat("a", 32),
		"factory.talos.dev:5000/installer/abcd",
	}
	for _, img := range invalid {
		if _, err := ExtractImageVersion(img); err == nil {
			t.Errorf("ExtractImageVersion(%q) expected error, got nil", img)
		}
	}
}

func TestExtractInstallerImageVersion(t *testing.T) {
	got, err := ExtractInstallerImageVersion("factory.talos.dev/installer/abcd1234:v1.11.5")
	if err != nil {
		t.Fatalf("ExtractInstallerImageVersion unexpected error: %v", err)
	}
	if got.String() != "v1.11.5" {
		t.Fatalf("got %s, want v1.11.5", got)
	}
	for _, img := range []string{
		"factory.talos.dev/installer/abcd1234:v1.11.5@sha256:" + strings.Repeat("a", 64),
		"factory.talos.dev/installer/abcd1234@sha256:" + strings.Repeat("a", 64),
	} {
		if _, err := ExtractInstallerImageVersion(img); err == nil || !strings.Contains(err.Error(), "digest") {
			t.Errorf("ExtractInstallerImageVersion(%q) expected digest error, got %v", img, err)
		}
	}
}

func TestValidateVersionStep(t *testing.T) {
	v := func(s string) Semver {
		t.Helper()
		sv, err := ParseSemver(s)
		if err != nil {
			t.Fatal(err)
		}
		return sv
	}
	maxV := v("v1.12.3")

	cases := []struct {
		name         string
		from, to     Semver
		maxMinorStep int
		maxVersion   *Semver
		wantErr      string
	}{
		{"same version", v("v1.11.5"), v("v1.11.5"), 1, nil, ""},
		{"patch upgrade", v("v1.11.5"), v("v1.11.9"), 0, nil, ""},
		{"single minor step", v("v1.11.5"), v("v1.12.0"), 1, &maxV, ""},
		{"at maxVersion", v("v1.12.0"), v("v1.12.3"), 1, &maxV, ""},
		{"downgrade patch rejected", v("v1.11.5"), v("v1.11.4"), 1, nil, "downgrade"},
		{"downgrade minor rejected", v("v1.12.0"), v("v1.11.9"), 1, nil, "downgrade"},
		{"major jump rejected", v("v1.11.5"), v("v2.0.0"), 1, nil, "major version jump"},
		{"two minor steps rejected", v("v1.11.5"), v("v1.13.0"), 1, nil, "minor version jump"},
		{"minor step when maxMinorStep 0", v("v1.11.5"), v("v1.12.0"), 0, nil, "minor version jump"},
		{"exceeds maxVersion", v("v1.12.0"), v("v1.12.4"), 1, &maxV, "exceeds configured maxVersion"},
		{"invalid maxMinorStep > 1", v("v1.11.5"), v("v1.12.0"), 2, nil, "out of range"},
		{"invalid maxMinorStep < 0", v("v1.11.5"), v("v1.12.0"), -1, nil, "out of range"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateVersionStep(tc.from, tc.to, tc.maxMinorStep, tc.maxVersion)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}
