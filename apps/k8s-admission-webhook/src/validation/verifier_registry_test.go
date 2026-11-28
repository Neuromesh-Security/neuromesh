package validation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/sigstore/cosign/v2/pkg/oci/mutate"
	ociremote "github.com/sigstore/cosign/v2/pkg/oci/remote"
	"github.com/sigstore/cosign/v2/pkg/oci/static"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/sigstore/sigstore/pkg/signature/payload"
)

// These tests exercise CosignKeyVerifier.VerifyImage against a real (in-process)
// OCI registry and signatures stored the way `cosign sign --key` stores them:
// a SimpleSigning payload plus a base64 signature, attached under the
// sha256-<digest>.sig tag. CI signs images with cosign v2.5.2
// (sigstore/cosign-installer@v3 default), so this is the format the admission
// webhook has to accept. Every negative case must be denied (fail-closed).

type e2eKey struct {
	signer signature.Signer
	pubPEM []byte
}

func newE2EKey(t *testing.T) e2eKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	signer, err := signature.LoadECDSASignerVerifier(priv, crypto.SHA256)
	if err != nil {
		t.Fatalf("load signer: %v", err)
	}
	pubPEM, err := cryptoutils.MarshalPublicKeyToPEM(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	return e2eKey{signer: signer, pubPEM: pubPEM}
}

func startE2ERegistry(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(registry.New())
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func pushE2EImage(t *testing.T, host, repo string) name.Digest {
	t.Helper()
	tag, err := name.NewTag(host+"/"+repo+":v1", name.Insecure)
	if err != nil {
		t.Fatalf("parse tag: %v", err)
	}
	img, err := random.Image(256, 1)
	if err != nil {
		t.Fatalf("random image: %v", err)
	}
	if err := remote.Write(tag, img); err != nil {
		t.Fatalf("push image: %v", err)
	}
	d, err := img.Digest()
	if err != nil {
		t.Fatalf("image digest: %v", err)
	}
	dig, err := name.NewDigest(host+"/"+repo+"@"+d.String(), name.Insecure)
	if err != nil {
		t.Fatalf("parse digest ref: %v", err)
	}
	return dig
}

// attachE2EPayload stores (payloadBytes, rawSig) as a legacy Cosign signature on target.
func attachE2EPayload(t *testing.T, target name.Digest, payloadBytes, rawSig []byte) {
	t.Helper()
	ociSig, err := static.NewSignature(payloadBytes, base64.StdEncoding.EncodeToString(rawSig))
	if err != nil {
		t.Fatalf("build signature layer: %v", err)
	}
	se, err := ociremote.SignedEntity(target)
	if err != nil {
		t.Fatalf("signed entity: %v", err)
	}
	signed, err := mutate.AttachSignatureToEntity(se, ociSig)
	if err != nil {
		t.Fatalf("attach signature: %v", err)
	}
	if err := ociremote.WriteSignatures(target.Repository, signed); err != nil {
		t.Fatalf("write signature: %v", err)
	}
}

// signE2E signs the SimpleSigning payload that claims `claimed`, with key, and attaches it to target.
func signE2E(t *testing.T, key e2eKey, target, claimed name.Digest) (payloadBytes, rawSig []byte) {
	t.Helper()
	payloadBytes, err := (&payload.Cosign{Image: claimed}).MarshalJSON()
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	rawSig, err = key.signer.SignMessage(bytes.NewReader(payloadBytes))
	if err != nil {
		t.Fatalf("sign payload: %v", err)
	}
	attachE2EPayload(t, target, payloadBytes, rawSig)
	return payloadBytes, rawSig
}

func newE2EVerifier(t *testing.T, pubPEM []byte) *CosignKeyVerifier {
	t.Helper()
	v, err := NewCosignKeyVerifier(pubPEM, false, 15*time.Second, true)
	if err != nil {
		t.Fatalf("NewCosignKeyVerifier: %v", err)
	}
	return v
}

func TestCosignKeyVerifier_Registry_AcceptsLegacyCosignSignature(t *testing.T) {
	host := startE2ERegistry(t)
	key := newE2EKey(t)
	dig := pushE2EImage(t, host, "app")
	signE2E(t, key, dig, dig)

	res, err := newE2EVerifier(t, key.pubPEM).VerifyImage(context.Background(), dig.String())
	if err != nil {
		t.Fatalf("expected correctly signed image to verify, got: %v", err)
	}
	if !res.Verified || res.Mode != VerifyModeKey {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.Digest != dig.DigestStr() {
		t.Fatalf("verified digest %q, want %q", res.Digest, dig.DigestStr())
	}
}

func TestCosignKeyVerifier_Registry_DeniesUnsignedImage(t *testing.T) {
	host := startE2ERegistry(t)
	key := newE2EKey(t)
	dig := pushE2EImage(t, host, "unsigned")

	if res, err := newE2EVerifier(t, key.pubPEM).VerifyImage(context.Background(), dig.String()); err == nil {
		t.Fatalf("unsigned image must be denied, got result %+v", res)
	}
}

func TestCosignKeyVerifier_Registry_DeniesSignatureFromOtherKey(t *testing.T) {
	host := startE2ERegistry(t)
	trusted := newE2EKey(t)
	attacker := newE2EKey(t)
	dig := pushE2EImage(t, host, "app")
	signE2E(t, attacker, dig, dig)

	if res, err := newE2EVerifier(t, trusted.pubPEM).VerifyImage(context.Background(), dig.String()); err == nil {
		t.Fatalf("signature from an untrusted key must be denied, got result %+v", res)
	}
}

func TestCosignKeyVerifier_Registry_DeniesCorruptedSignature(t *testing.T) {
	host := startE2ERegistry(t)
	key := newE2EKey(t)
	dig := pushE2EImage(t, host, "app")
	payloadBytes, err := (&payload.Cosign{Image: dig}).MarshalJSON()
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	rawSig, err := key.signer.SignMessage(bytes.NewReader(payloadBytes))
	if err != nil {
		t.Fatalf("sign payload: %v", err)
	}
	rawSig[len(rawSig)-1] ^= 0xff
	attachE2EPayload(t, dig, payloadBytes, rawSig)

	if res, err := newE2EVerifier(t, key.pubPEM).VerifyImage(context.Background(), dig.String()); err == nil {
		t.Fatalf("corrupted signature must be denied, got result %+v", res)
	}
}

// A validly signed payload that names a different image digest must not be
// accepted for this image (signature replay across images).
func TestCosignKeyVerifier_Registry_DeniesSignatureClaimingDifferentDigest(t *testing.T) {
	host := startE2ERegistry(t)
	key := newE2EKey(t)
	victim := pushE2EImage(t, host, "victim")
	other := pushE2EImage(t, host, "other")
	signE2E(t, key, victim, other)

	if res, err := newE2EVerifier(t, key.pubPEM).VerifyImage(context.Background(), victim.String()); err == nil {
		t.Fatalf("signature claiming another digest must be denied, got result %+v", res)
	}
}
