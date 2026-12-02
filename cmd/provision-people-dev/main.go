// Command provision-people-dev uses the native Ory provider adapter to
// provision an explicitly accepted Shared DEVELOPMENT People reader.
// It DOES NOT infer employer/provider scope, activate statutory processing,
// or create a CP grant/choice. Source policy and two independently trusted
// reviewer signatures are prerequisites to any IAM-side mutation.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/baobab-platform/baobab-iam/internal/provider"
	"github.com/baobab-platform/baobab-iam/internal/provider/ory"
)

const (
	clientID                   = "baobab-erp-people-reader-dev"
	credentialCustodyDirectory = "/var/lib/baobab/iam/people-dev/credentials"
	sharedCommit               = "c0d3dd935e4b635fd38f113b280a220e552bc908"
	audience                   = "baobab-control-plane"
	scopeContext               = "context:resolve"
	scopeRead                  = "people:provider:read"
)

type Plan struct {
	WorkloadID      string   `json:"workload_id"`
	SharedCommit    string   `json:"shared_commit"`
	Environment     string   `json:"environment"`
	Audiences       []string `json:"audiences"`
	Scopes          []string `json:"scopes"`
	CredentialType  string   `json:"credential_type"`
	TokenTTLSeconds int      `json:"token_ttl_seconds"`
}

func approvedPlan() Plan {
	return Plan{clientID, sharedCommit, "development", []string{audience},
		[]string{scopeContext, scopeRead}, "client_credentials", 120}
}
func planDigest(p Plan) (string, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

type Signature struct {
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}
type Approval struct {
	WorkloadID   string    `json:"workload_id"`
	SharedCommit string    `json:"shared_commit"`
	Action       string    `json:"action"`
	PlanDigest   string    `json:"plan_digest"`
	ExpiresAt    string    `json:"expires_at"`
	Maker        Signature `json:"maker"`
	Checker      Signature `json:"checker"`
}
type TrustedReviewer struct {
	Role      string `json:"role"`
	PublicKey string `json:"public_key"`
}
type Keyring struct {
	Reviewers map[string]TrustedReviewer `json:"reviewers"`
}

func signatureText(a Approval) string {
	return "BAOBAB-PEOPLE-DEV-v1\n" + a.WorkloadID + "\n" + a.SharedCommit + "\n" + a.Action + "\n" +
		a.PlanDigest + "\n" + a.ExpiresAt + "\n"
}
func trustedReviewerPublicKey(trust Keyring, signature Signature, role string) (ed25519.PublicKey, error) {
	reviewer, ok := trust.Reviewers[signature.KeyID]
	if !ok || reviewer.Role != role {
		return nil, errors.New("People development approver not in independently trusted keyring")
	}
	key, err := base64.StdEncoding.DecodeString(reviewer.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("People development trusted reviewer key invalid")
	}
	return ed25519.PublicKey(key), nil
}

func verifyApproval(plan Plan, approval Approval, trust Keyring, action string, now time.Time) error {
	digest, err := planDigest(plan)
	if err != nil {
		return err
	}
	deadline, err := time.Parse(time.RFC3339, approval.ExpiresAt)
	if err != nil || !deadline.After(now) || deadline.After(now.Add(24*time.Hour)) {
		return errors.New("People development approval expired or too long-lived")
	}
	if approval.Action != action || (action != "apply" && action != "revoke") ||
		approval.WorkloadID != plan.WorkloadID || approval.SharedCommit != plan.SharedCommit ||
		approval.PlanDigest != digest || approval.Maker.KeyID == approval.Checker.KeyID ||
		approval.Maker.KeyID == "" || approval.Checker.KeyID == "" {
		return errors.New("People development approval does not bind the exact Shared plan and distinct reviewers")
	}

	makerKey, err := trustedReviewerPublicKey(trust, approval.Maker, "MAKER")
	if err != nil {
		return err
	}
	checkerKey, err := trustedReviewerPublicKey(trust, approval.Checker, "CHECKER")
	if err != nil {
		return err
	}
	if bytes.Equal(makerKey, checkerKey) {
		return errors.New("People development maker and checker must use distinct trusted public keys")
	}
	for _, candidate := range []struct {
		signature Signature
		key       ed25519.PublicKey
	}{
		{approval.Maker, makerKey}, {approval.Checker, checkerKey},
	} {
		sig, err := base64.StdEncoding.DecodeString(candidate.signature.Signature)
		if err != nil || !ed25519.Verify(candidate.key, []byte(signatureText(approval)), sig) {
			return errors.New("People development approval signature invalid")
		}
	}
	return nil
}

type credentialFile interface {
	io.Writer
	Sync() error
	Close() error
}

// persistCredential treats a close error as a custody failure, just like a
// write or sync error. The caller must compensate the already-created issuer
// workload whenever this function returns an error.
type workloadDisabler interface {
	DisableWorkload(context.Context, provider.ProviderWorkloadReference) error
}

func disableAfterCustodyFailure(disabler workloadDisabler, clientID string) error {
	// The provisioning context may already be expired after a slow issuer
	// response or custody failure. Compensation gets its own bounded window.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return disabler.DisableWorkload(ctx, provider.ProviderWorkloadReference{LogicalClientID: clientID})
}

func persistCredential(dest credentialFile, secret string) error {
	payload := secret + "\n"
	written, writeErr := io.WriteString(dest, payload)
	if writeErr == nil && written != len(payload) {
		writeErr = io.ErrShortWrite
	}
	var syncErr error
	if writeErr == nil {
		syncErr = dest.Sync()
	}
	closeErr := dest.Close()
	return errors.Join(writeErr, syncErr, closeErr)
}

func validateCredentialPath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, '\x00') ||
		filepath.Dir(path) != credentialCustodyDirectory || filepath.Base(path) == "." || filepath.Base(path) == ".." {
		return errors.New("credential file must be a direct child of the dedicated external custody directory")
	}
	return nil
}

func privateAdminPort(raw string) (int, error) {
	u, err := url.Parse(raw)
	if err != nil || u == nil || !u.IsAbs() || u.Host == "" || u.Hostname() == "" ||
		u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery ||
		strings.Contains(raw, "#") || strings.HasSuffix(u.Host, ":") ||
		u.Fragment != "" || u.RawFragment != "" || u.Path != "" || u.RawPath != "" ||
		strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\\\r\n\t") {
		return 0, errors.New("invalid private Ory administrative endpoint")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return 0, errors.New("Ory admin endpoint requires an explicit valid TCP port")
	}
	// The developer port-forward/Compose private network must terminate on
	// loopback. A public management plane is never a provisioning option.
	h := u.Hostname()
	ip := net.ParseIP(h)
	if u.Scheme != "http" || (h != "localhost" && (ip == nil || !ip.IsLoopback())) {
		return 0, errors.New("Ory admin must be loopback-only HTTP through a private port forward")
	}
	return port, nil
}

func privateAdmin(raw string) error {
	_, err := privateAdminPort(raw)
	return err
}

func adminEndpoints(getenv func(string) string) (string, string, error) {
	kratosURL := getenv("ORY_KRATOS_ADMIN_URL")
	hydraURL := getenv("ORY_HYDRA_ADMIN_URL")
	kratosPort, err := privateAdminPort(kratosURL)
	if err != nil {
		return "", "", fmt.Errorf("ORY_KRATOS_ADMIN_URL: %w", err)
	}
	hydraPort, err := privateAdminPort(hydraURL)
	if err != nil {
		return "", "", fmt.Errorf("ORY_HYDRA_ADMIN_URL: %w", err)
	}
	// Both admin planes are loopback-only, so a shared port would alias the
	// two runtimes even if one URL used localhost and the other 127.0.0.1.
	if kratosPort == hydraPort {
		return "", "", errors.New("Kratos and Hydra admin endpoints must use distinct loopback TCP ports")
	}
	return kratosURL, hydraURL, nil
}
func run(getenv func(string) string, out io.Writer, now time.Time) (runErr error) {
	if getenv("BAOBAB_ENVIRONMENT") != "development" {
		return errors.New("People dev issuer is forbidden outside development")
	}
	plan := approvedPlan()
	digest, err := planDigest(plan)
	if err != nil {
		return fmt.Errorf("digest approved People plan: %w", err)
	}
	action := getenv("PEOPLE_DEV_ACTION")
	switch action {
	case "plan":
		return json.NewEncoder(out).Encode(map[string]any{"plan": plan, "plan_digest": digest,
			"requires_independent_signatures": true, "credential_issued": false})
	case "apply", "revoke":
		if err := requireNonRootRuntime(os.Geteuid()); err != nil {
			return err
		}
	default:
		return errors.New("PEOPLE_DEV_ACTION must be plan, apply or revoke")
	}
	var a Approval
	var keys Keyring
	if err := loadApproval(getenv("PEOPLE_DEV_APPROVAL_FILE"), &a); err != nil {
		return fmt.Errorf("load approval: %w", err)
	}
	if err := loadTrustedKeyring(&keys); err != nil {
		return fmt.Errorf("load trust: %w", err)
	}
	if err := verifyApproval(plan, a, keys, action, now); err != nil {
		return err
	}
	kratosAdminURL, hydraAdminURL, err := adminEndpoints(getenv)
	if err != nil {
		return err
	}
	issuer := getenv("ORY_PUBLIC_ISSUER")
	if issuer == "" || !strings.HasPrefix(issuer, "https://") {
		return errors.New("explicit HTTPS Ory issuer required")
	}
	adapter, err := ory.NewAdapter(ory.Config{KratosAdminURL: kratosAdminURL,
		HydraAdminURL: hydraAdminURL, PublicIssuer: issuer, RequestTimeout: 15 * time.Second})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if action == "revoke" {
		if err := adapter.DisableWorkload(ctx, provider.ProviderWorkloadReference{LogicalClientID: clientID}); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]string{
			"workload_id": clientID, "issuer_state": "DISABLE_REQUEST_ACCEPTED", "canonical_status": "UNCHANGED",
		})
	}
	path := getenv("PEOPLE_DEV_CREDENTIAL_FILE")
	if err := validateCredentialPath(path); err != nil {
		return err
	}
	// Reserve and descriptor-validate the credential path before any remote
	// issuer mutation. The parent directory is owner-only and path components
	// are opened without following symlinks.
	dest, err := createSecureCredential(path)
	if err != nil {
		return err
	}
	keep := false
	defer func() {
		if !keep {
			runErr = errors.Join(runErr, dest.Cleanup())
		} else {
			runErr = errors.Join(runErr, dest.CloseDirectory())
		}
	}()
	identity, err := adapter.ProvisionWorkload(ctx, provider.WorkloadProvisioningSpec{
		LogicalClientID: clientID, DisplayName: "Baobab People development provider reader",
		AllowedScopes: []string{scopeContext, scopeRead}, Audiences: []string{audience},
		AccessTokenTTLSeconds: 120, RequireNew: true, AuthMethod: provider.WorkloadAuthClientSecret,
		LifecycleStatus: provider.WorkloadStatusProvisioned,
		Metadata: map[string]string{"registry_commit": sharedCommit, "plan_digest": digest,
			"approval_expires_at": a.ExpiresAt, "environment": "development"},
	})
	if err != nil {
		return err
	}
	// A successfully created Hydra client is a consequential mutation.
	// If private custody fails, disable it before returning: an issued
	// credential without durable custody is an orphan, not an accepted
	// workload. If compensation also fails, report UNKNOWN issuer state and
	// require independent operator readback; never report success.
	compensate := func(cause error) error {
		revokeErr := disableAfterCustodyFailure(adapter, clientID)
		if revokeErr != nil {
			return fmt.Errorf("People issuer state UNKNOWN after custody failure; independent revocation required: %w", errors.Join(cause, revokeErr))
		}
		return fmt.Errorf("People issuer disabled after custody failure: %w", cause)
	}
	if identity == nil || identity.ProviderClientID != clientID || len(identity.ClientSecret) < 24 {
		return compensate(errors.New("Ory client creation did not return a private credential"))
	}
	if err := persistCredential(dest, identity.ClientSecret); err != nil {
		return compensate(err)
	}
	// Do not retain an active issuer client if the caller cannot receive the
	// success receipt. On output failure the deferred cleanup removes the
	// custody file and this compensation disables the newly created client.
	var receipt bytes.Buffer
	if err := json.NewEncoder(&receipt).Encode(map[string]string{
		"workload_id": clientID, "provider_client_id": identity.ProviderClientID,
		"issuer_state": "PROVISIONED", "canonical_status": "UNCHANGED",
		"secret_custody_file": path, "approved_shared_commit": sharedCommit,
	}); err != nil {
		return compensate(fmt.Errorf("encode provisioning receipt: %w", err))
	}
	if _, err := io.Copy(out, &receipt); err != nil {
		return compensate(fmt.Errorf("write provisioning receipt: %w", err))
	}
	keep = true
	return nil
}
func commandErrorMessage(err error) string {
	return fmt.Sprintf("provision-people-dev: %v", err)
}

func main() {
	if err := run(os.Getenv, os.Stdout, time.Now().UTC()); err != nil {
		fmt.Fprintln(os.Stderr, commandErrorMessage(err))
		os.Exit(2)
	}
}
