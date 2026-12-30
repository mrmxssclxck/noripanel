package cores

import "testing"

func TestAssetNames(t *testing.T) {
	cases := []struct {
		core, version, goos, goarch, want string
		wantErr                           bool
	}{
		{"xray", "v26.12.22", "linux", "amd64", "Xray-linux-64.zip", false},
		{"xray", "v26.12.22", "linux", "arm64", "Xray-linux-arm64-v8a.zip", false},
		{"xray", "v26.12.22", "windows", "amd64", "", true},
		{"xray", "v26.12.22", "linux", "386", "", true},
		{"sing-box", "v1.14.12", "linux", "amd64", "sing-box-1.14.12-linux-amd64.tar.gz", false},
		{"sing-box", "1.14.12", "linux", "arm64", "sing-box-1.14.12-linux-arm64.tar.gz", false},
		{"mita", "v3.41.0", "linux", "amd64", "mita_3.41.0_linux_amd64.tar.gz", false},
		{"mita", "v3.41.0", "linux", "arm64", "mita_3.41.0_linux_arm64.tar.gz", false},
		{"mtg", "v2.3.0", "linux", "amd64", "mtg-2.3.0-linux-amd64.tar.gz", false},
		{"mtg", "v2.3.0", "linux", "arm64", "mtg-2.3.0-linux-arm64.tar.gz", false},
	}
	for _, tc := range cases {
		spec, ok := GetSpec(tc.core)
		if !ok {
			t.Fatalf("missing spec %q", tc.core)
		}
		got, err := spec.AssetName(tc.version, tc.goos, tc.goarch)
		if tc.wantErr {
			if err == nil {
				t.Errorf("%s %s/%s: expected error, got %q", tc.core, tc.goos, tc.goarch, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%s %s/%s: got %q, %v; want %q", tc.core, tc.goos, tc.goarch, got, err, tc.want)
		}
	}
	if len(ListSpecs()) != 4 {
		t.Errorf("ListSpecs = %v", ListSpecs())
	}
}
