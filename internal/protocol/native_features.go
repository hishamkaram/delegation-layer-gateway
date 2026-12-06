package protocol

import "slices"

const (
	FeatureNamespaceAdmission     = "namespace-admission-v1"
	FeatureNamespaceMutationLease = "namespace-mutation-lease-v1"
	FeaturePathProject            = "connector-path-project-v1"
	FeatureExecutionBudget        = "execution-budget-v1"
	FeatureTaskObserve            = "task-observe-v1"
	FeatureTaskRead               = "task-read-v1"
	FeatureTaskHistory            = "task-history-v1"
	FeatureTaskEvents             = "task-events-v1"
	FeatureTaskLogs               = "task-log-range-v1"
	FeatureNativeRead             = "native-catalog-read-v1"
	FeatureBytePath               = "byte-path-context-v1"
	FeatureDevicePathContext      = "device-path-context-v1"
)

// NativeFeaturesCompatible is the minimum Native root contract for guarded work.
func NativeFeaturesCompatible(features []string) bool {
	return slices.Contains(features, FeatureNamespaceAdmission) && slices.Contains(features, FeatureNamespaceMutationLease) &&
		(!slices.Contains(features, FeaturePathProject) || slices.Contains(features, WorkspaceFeature))
}

// RecognizedNativeFeatures projects actual evidence in a stable wire order.
func RecognizedNativeFeatures(features []string) []string {
	var result []string
	for _, feature := range [...]string{FeatureNamespaceAdmission, FeatureNamespaceMutationLease, WorkspaceFeature, FeaturePathProject, FeatureFilesystem, FeatureNativeOptions, FeatureProjectHashGuard, FeatureGuardedContinuation, FeatureScopedModels, FeatureOriginBinding, FeatureExecutionBudget, FeatureDeviceFilesystem, FeatureGatewayPermissionV2, FeatureTaskObserve, FeatureTaskRead, FeatureTaskHistory, FeatureTaskEvents, FeatureTaskLogs, FeatureNativeRead, FeatureBytePath, FeatureDevicePathContext} {
		if slices.Contains(features, feature) {
			result = append(result, feature)
		}
	}
	return result
}
