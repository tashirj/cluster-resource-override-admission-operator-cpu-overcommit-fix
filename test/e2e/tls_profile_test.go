package e2e

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	configv1 "github.com/openshift/api/config/v1"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	operatorv1 "github.com/openshift/cluster-resource-override-admission-operator/pkg/apis/operator/v1"
	"github.com/openshift/cluster-resource-override-admission-operator/pkg/tlsprofile"
	"github.com/openshift/cluster-resource-override-admission-operator/test/helper"
)

const operandName = "clusterresourceoverride"

// tlsCleanupTimeout bounds the API calls made by the t.Cleanup that restores the
// APIServer TLS state, so a struggling API server cannot stall the suite.
const tlsCleanupTimeout = 3 * time.Minute

// clusterSettleTimeout bounds the wait for all cluster operators to become healthy after
// the APIServer TLS state is restored. Restoring it makes the kube-apiserver and related
// operators roll out, which can take ~20m on slower clusters. WaitForClusterOperatorsHealthy
// only logs a warning on timeout, and the Makefile e2e -timeout must leave room for this wait.
const clusterSettleTimeout = 25 * time.Minute

// verifyOperandTLSArgs fetches the current cluster APIServer TLS profile and
// waits until the operand deployment's container args reflect it.
func verifyOperandTLSArgs(t *testing.T, kubeClient *helper.Client, config *rest.Config) {
	t.Helper()

	dynClient, err := dynamic.NewForConfig(config)
	require.NoError(t, err)

	tlsArgs, err := tlsprofile.Fetch(t.Context(), dynClient)
	require.NoError(t, err)

	helper.WaitForOperandTLSArgs(t, kubeClient.Kubernetes, operatorNamespace, operandName, operandName, tlsArgs)
}

// ensureOperandDeployment creates the CRO CR if needed and waits for the operand
// deployment to become available. Returns a cleanup function that removes the CR.
func ensureOperandDeployment(t *testing.T, client *helper.Client) {
	t.Helper()

	override := operatorv1.PodResourceOverride{
		Spec: operatorv1.PodResourceOverrideSpec{
			MemoryRequestToLimitPercent: 50,
			CPURequestToLimitPercent:    25,
			LimitCPUToMemoryPercent:     200,
		},
	}
	current, changed := helper.EnsureAdmissionWebhook(t, client.Operator, "cluster", override, nil)
	t.Cleanup(func() { helper.RemoveAdmissionWebhook(context.Background(), t, client.Operator, current.GetName()) })
	t.Log("waiting for operand to become available")
	current = helper.Wait(t, client.Operator, "cluster", helper.GetAvailableConditionFunc(current, changed))
	_ = current
}

// saveAndRestoreTLSState saves the current APIServer TLS adherence policy and
// profile, then registers a t.Cleanup to restore both if the test changed them.
func saveAndRestoreTLSState(t *testing.T) (initialProfile []byte) {
	t.Helper()
	helper.ResetTLSStateMutated()
	initialAdherence := helper.GetAPIServerTLSAdherencePolicy(t.Context(), t, options.config)
	initialProfile = helper.GetAPIServerTLSProfile(t.Context(), t, options.config)
	t.Cleanup(func() {
		// t.Context() is already canceled when t.Cleanup runs, so use a detached,
		// bounded context for the API calls.
		ctx, cancel := context.WithTimeout(context.Background(), tlsCleanupTimeout)
		defer cancel()

		adherence := initialAdherence
		if adherence == "" {
			adherence = string(configv1.TLSAdherencePolicyLegacyAdheringComponentsOnly)
		}

		// The cleanup is registered before the test changes anything, so it also runs
		// when the test fails early. Leave the cluster untouched only when both reads
		// succeed and show nothing changed. A failed read is not proof of "unchanged",
		// so fall through to the restore. Retry transient API errors until the timeout,
		// and always attempt both writes so one failure cannot skip the other.
		err := wait.PollUntilContextCancel(ctx, 5*time.Second, true, func(ctx context.Context) (bool, error) {
			currentAdherence, adherenceErr := helper.TryGetAPIServerTLSAdherencePolicy(ctx, t, options.config)
			currentProfile, profileErr := helper.TryGetAPIServerTLSProfile(ctx, t, options.config)
			if adherenceErr == nil && profileErr == nil &&
				currentAdherence == initialAdherence && bytes.Equal(currentProfile, initialProfile) {
				t.Log("APIServer TLS state unchanged by the test; skipping restore")
				return true, nil
			}

			adherenceErr = helper.TrySetAPIServerTLSAdherencePolicy(ctx, t, options.config, adherence)
			profileErr = helper.TrySetAPIServerTLSProfile(ctx, t, options.config, initialProfile)
			if err := errors.Join(adherenceErr, profileErr); err != nil {
				t.Logf("restoring APIServer TLS state failed, will retry: %v", err)
				return false, nil
			}
			return true, nil
		})
		if err != nil {
			t.Errorf("failed to restore APIServer TLS state: %v", err)
			return
		}

		// A successful TLS write (here or in the test body) triggers cluster operator
		// rollouts. Wait for them to settle so the next test does not start against a
		// rolling cluster; this also covers a test that changed and reverted the state
		// itself. On an already-healthy cluster the wait returns on its first poll.
		if helper.TLSStateMutated() {
			settleCtx, settleCancel := context.WithTimeout(context.Background(), clusterSettleTimeout)
			defer settleCancel()
			helper.WaitForClusterOperatorsHealthy(settleCtx, t, options.config)
		}
	})
	return
}

// TestOperandTLSProfileArgs verifies that the operand deployment's --tls-min-version
// and --tls-cipher-suites args always match the cluster APIServer TLS profile across
// three scenarios: initial config, a custom profile, and restoration of the original.
// The test sets StrictAllComponents so that TLS profile changes are reflected in the operand.
func TestOperandTLSProfileArgs(t *testing.T) {
	if !helper.IsFeatureGateEnabled(t, options.config, "TLSAdherence") {
		t.Skip("skipping: TLSAdherence feature gate is not enabled")
	}

	client := helper.NewClient(t, options.config)

	// Register the TLS restore before ensureOperandDeployment: t.Cleanup is LIFO, so the
	// CRO is removed first, while the API server is still stable, and the TLS restore
	// (which triggers API server rollouts) runs last.
	initialProfile := saveAndRestoreTLSState(t)
	ensureOperandDeployment(t, client)

	// Require StrictAllComponents so that TLS profile changes are reflected in the operand.
	helper.SetAPIServerTLSAdherencePolicy(t.Context(), t, options.config, string(configv1.TLSAdherencePolicyStrictAllComponents))

	// Scenario 1: verify TLS args match the initial cluster configuration.
	t.Log("scenario 1: verifying operand TLS args match initial cluster APIServer TLS profile")
	verifyOperandTLSArgs(t, client, options.config)

	// Scenario 2: change the APIServer TLS profile to a custom profile.
	t.Log("scenario 2: changing cluster APIServer TLS profile to custom profile")
	customProfile := []byte(`{"type":"Custom","custom":{"ciphers":["ECDHE-ECDSA-CHACHA20-POLY1305","ECDHE-ECDSA-AES128-GCM-SHA256"]}}`)
	helper.SetAPIServerTLSProfile(t.Context(), t, options.config, customProfile)
	verifyOperandTLSArgs(t, client, options.config)

	// Scenario 3: revert to the initial cluster configuration.
	t.Log("scenario 3: reverting cluster APIServer TLS profile to initial configuration")
	helper.SetAPIServerTLSProfile(t.Context(), t, options.config, initialProfile)
	verifyOperandTLSArgs(t, client, options.config)
}

// TestOperandTLSAdherencePolicy verifies that the operand deployment's TLS args
// respond correctly to changes in the cluster APIServer TLSAdherence policy.
// Requires the TLSAdherence feature gate to be enabled; skips otherwise.
func TestOperandTLSAdherencePolicy(t *testing.T) {
	if !helper.IsFeatureGateEnabled(t, options.config, "TLSAdherence") {
		t.Skip("skipping: TLSAdherence feature gate is not enabled")
	}

	client := helper.NewClient(t, options.config)

	// Register the TLS restore before ensureOperandDeployment so it runs last (see
	// TestOperandTLSProfileArgs).
	saveAndRestoreTLSState(t)
	ensureOperandDeployment(t, client)

	// Set a known TLS profile for the duration of this test so we can verify
	// that the operand picks it up when StrictAllComponents is active.
	customProfile := []byte(`{"type":"Custom","custom":{"ciphers":["ECDHE-ECDSA-CHACHA20-POLY1305","ECDHE-ECDSA-AES128-GCM-SHA256"]}}`)
	helper.SetAPIServerTLSProfile(t.Context(), t, options.config, customProfile)

	// Scenario A: LegacyAdheringComponentsOnly — operand should use its own defaults (no TLS flags).
	t.Log("scenario A: LegacyAdheringComponentsOnly — operand should use its own defaults")
	helper.SetAPIServerTLSAdherencePolicy(t.Context(), t, options.config, string(configv1.TLSAdherencePolicyLegacyAdheringComponentsOnly))
	verifyOperandTLSArgs(t, client, options.config)

	// Scenario B: StrictAllComponents — operand must apply the cluster TLS profile.
	t.Log("scenario B: StrictAllComponents — operand should apply cluster TLS profile")
	helper.SetAPIServerTLSAdherencePolicy(t.Context(), t, options.config, string(configv1.TLSAdherencePolicyStrictAllComponents))
	verifyOperandTLSArgs(t, client, options.config)
}
