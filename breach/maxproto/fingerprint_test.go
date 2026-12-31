package maxproto

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Golden vectors pin the exact bytes of the 26.45.0 fingerprint so this port and
// kolibri-sdk's profile::android_fingerprint cannot drift. They were computed
// independently from the Rust implementation's spec (three SHA-256 over
// digest || int64BE(seed) || utf8(deviceId), in signature / dex / native order)
// with the build inputs of tests/fixtures/profiles/android-26.45.0-release.json.
func TestFingerprintGoldenVectors(t *testing.T) {
	def := DefaultDigests()

	cases := []struct {
		name      string
		callsSeed int64
		deviceID  string
		want      string
	}{
		{
			name:      "seed and device id",
			callsSeed: 12345, deviceID: "dev-abc",
			want: "df33c9ed0a449aade45c394bdbc8d9798679131a4061cee3e408748c1f163dd7" +
				"ec5bebc1266f25f842ee7c012bf2ac6420c10e3e4f2d5872763b1ef34b9690ad" +
				"f4a3e7f5d5a3004ab45ca347f37a4c18732c31c6d5e6086023deddcf972af385",
		},
		{
			// Negative seed: the spec says int64 big-endian, so sign matters.
			name:      "negative calls seed",
			callsSeed: -1, deviceID: "dev",
			want: "1ef2f74811d4ded6264c2a4ac49b5b639ceda212ba76b523c4448c739fe7660f" +
				"685c82024d9f37a4cfcc4cfb2cd642a586466de541fa35556b1e838304ffc4fc" +
				"d7107d373fd11bbb7137170fb793013a30d0ba9401194ec7e79f29446f691404",
		},
		{
			name:      "zero seed, empty device id",
			callsSeed: 0, deviceID: "",
			want: "ed2605a76aeb7a9a0bca2b794c1348a9da4377b33b97105e212256a8d7584eba" +
				"0dcf270d2f2aca4c00cab028e22aad66381e37af29074065e474e40ae913c4da" +
				"14a306eb3043fad8d70eadb59ef88a45da3584d9e176eac21730f3938f84c768",
		},
		{
			name:      "real-shaped device id",
			callsSeed: 987654321, deviceID: "0123456789abcdef",
			want: "b190672fd7e9d66b4ef889882dd6ec5408bba97444058e8f91c8375604ac00df" +
				"a048ce53547b9932377fd5c0b461ff8426ed158d820116e02fb569f6fb40acd2" +
				"7f7ca0ff1199d83c9f1a39e7b3481d4a8f70d8fef28d4be83cd92755f7349d01",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ChatCacheFingerprint(def.Signature, def.Dex, def.So, tc.callsSeed, tc.deviceID)
			if len(got) != FingerprintSize {
				t.Fatalf("length = %d, want %d", len(got), FingerprintSize)
			}
			if h := hex.EncodeToString(got); h != tc.want {
				t.Errorf("fingerprint mismatch\n got %s\nwant %s", h, tc.want)
			}
		})
	}
}

// The shipped default must exist in the table — DefaultDigests panics otherwise,
// and DefaultUserAgent would announce a version we cannot fingerprint.
func TestDefaultBuildIsInTheTable(t *testing.T) {
	d, ok := DigestsFor(DefaultAppVersion, DefaultArch)
	if !ok {
		t.Fatalf("no digests for the default %s/%s", DefaultAppVersion, DefaultArch)
	}
	for name, digest := range map[string][]byte{"signature": d.Signature, "dex": d.Dex, "so": d.So} {
		if len(digest) != 32 {
			t.Errorf("%s digest is %d bytes, want 32", name, len(digest))
		}
	}
	if build, ok := BuildNumberFor(DefaultAppVersion); !ok || build != DefaultBuildNumber {
		t.Errorf("BuildNumberFor(%s) = %d/%v, want %d", DefaultAppVersion, build, ok, DefaultBuildNumber)
	}

	// userAgent must announce exactly the build the fingerprint is derived from;
	// a mismatch here is the whole failure mode the table exists to prevent.
	ua := DefaultUserAgent()
	if ua.AppVersion != DefaultAppVersion {
		t.Errorf("DefaultUserAgent appVersion = %q, want %q", ua.AppVersion, DefaultAppVersion)
	}
	if ua.BuildNumber != DefaultBuildNumber {
		t.Errorf("DefaultUserAgent buildNumber = %d, want %d", ua.BuildNumber, DefaultBuildNumber)
	}
	if ua.Arch != DefaultArch {
		t.Errorf("DefaultUserAgent arch = %q, want %q", ua.Arch, DefaultArch)
	}
}

// The table is ARM64-only, exactly like kolibri-sdk's android_build_inputs: the
// native-library digest is per ABI and only arm64-v8a is known for 26.45.0. Any
// other ABI must read as unknown, never as another ABI's digest.
func TestOnlyArm64IsKnown(t *testing.T) {
	d, ok := DigestsFor(DefaultAppVersion, "arm64-v8a")
	if !ok || len(d.So) != 32 {
		t.Fatalf("arm64-v8a: ok=%v so=%d bytes", ok, len(d.So))
	}
	for _, abi := range []string{"armeabi-v7a", "x86", "x86_64"} {
		if _, ok := DigestsFor(DefaultAppVersion, abi); ok {
			t.Errorf("%s reported as known — no digest exists for it", abi)
		}
	}
}

func TestDigestsForUnknownBuild(t *testing.T) {
	if _, ok := DigestsFor("0.0.0", DefaultArch); ok {
		t.Error("unknown appVersion reported as known")
	}
	if _, ok := DigestsFor(DefaultAppVersion, "mips"); ok {
		t.Error("unknown arch reported as known")
	}
	if _, ok := BuildNumberFor("0.0.0"); ok {
		t.Error("unknown appVersion has a build number")
	}
}

// fingerprintFor must follow the config, and fall back audibly rather than
// failing when the config names a build or ABI we have no digests for.
func TestFingerprintForFollowsConfig(t *testing.T) {
	cfg := testConfig()
	cfg.UserAgent.AppVersion = DefaultAppVersion
	cfg.UserAgent.Arch = "arm64-v8a"

	d, _ := DigestsFor(DefaultAppVersion, "arm64-v8a")
	want := ChatCacheFingerprint(d.Signature, d.Dex, d.So, 99, cfg.DeviceID)
	if got := fingerprintFor(cfg, 99); !bytes.Equal(got, want) {
		t.Error("fingerprintFor ignored the config's build")
	}

	// Unknown version → default digests, still a well-formed fingerprint.
	cfg.UserAgent.AppVersion = "1.2.3"
	fallback := fingerprintFor(cfg, 99)
	if len(fallback) != FingerprintSize {
		t.Fatalf("fallback is %d bytes", len(fallback))
	}
	if !bytes.Equal(fallback, Fingerprint(99, cfg.DeviceID)) {
		t.Error("unknown version did not fall back to the default build")
	}

	// An ABI without digests falls back the same way, and login then skips the
	// fingerprint instead of sending a contradicting one.
	cfg.UserAgent.AppVersion = DefaultAppVersion
	cfg.UserAgent.Arch = "x86_64"
	if !bytes.Equal(fingerprintFor(cfg, 99), Fingerprint(99, cfg.DeviceID)) {
		t.Error("unknown arch did not fall back to the default build")
	}
	if cfg.sendFingerprint(99) {
		t.Error("login would send a fingerprint for an ABI with no digests")
	}

	// Empty arch is treated as the default ABI, not as unknown.
	cfg.UserAgent.Arch = ""
	if !bytes.Equal(fingerprintFor(cfg, 99), Fingerprint(99, cfg.DeviceID)) {
		t.Error("empty arch did not default to " + DefaultArch)
	}
}

// Ported from kolibri-net/src/auth.rs::fingerprint_varies_with_inputs.
func TestFingerprintVariesWithInputs(t *testing.T) {
	sig, dex, so := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	base := ChatCacheFingerprint(sig, dex, so, 1, "dev")

	variants := []struct {
		name string
		got  []byte
	}{
		{"calls seed", ChatCacheFingerprint(sig, dex, so, 2, "dev")},
		{"device id", ChatCacheFingerprint(sig, dex, so, 1, "dev2")},
		{"signature digest", ChatCacheFingerprint(bytes.Repeat([]byte{9}, 32), dex, so, 1, "dev")},
		{"dex digest", ChatCacheFingerprint(sig, bytes.Repeat([]byte{9}, 32), so, 1, "dev")},
		{"so digest", ChatCacheFingerprint(sig, dex, bytes.Repeat([]byte{9}, 32), 1, "dev")},
	}
	for _, v := range variants {
		if bytes.Equal(base, v.got) {
			t.Errorf("changing %s did not change the fingerprint", v.name)
		}
	}
}

// The three digests must land in signature/dex/so order, one 32-byte block
// each — a swap would still be 96 deterministic bytes, so pin the layout.
func TestFingerprintBlockOrder(t *testing.T) {
	sig, dex, so := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	full := ChatCacheFingerprint(sig, dex, so, 42, "dev")

	for i, digest := range [][]byte{sig, dex, so} {
		only := ChatCacheFingerprint(digest, digest, digest, 42, "dev")[:32]
		if !bytes.Equal(full[i*32:(i+1)*32], only) {
			t.Errorf("block %d is not the hash of digest %d", i, i)
		}
	}
}
