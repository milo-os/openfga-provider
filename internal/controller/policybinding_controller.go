// Package controller contains the PolicyBinding controller and its associated logic for reconciling PolicyBinding
// custom resources. It ensures that the desired state, as defined by PolicyBinding objects, is reflected in the OpenFGA
// authorization system. This includes validating references to Kubernetes resources (like Users, Groups, and target
// resources) and translating these bindings into OpenFGA tuples.
package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"go.miloapis.com/auth-provider-openfga/internal/openfga"
	iamdatumapiscomv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/finalizer"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

const (
	policyBindingFinalizerKey = "iam.miloapis.com/policybinding"
	// defaultPolicyBindingMaxConcurrentReconciles allows the controller to drain
	// the workqueue faster on clusters with many PolicyBindings.
	defaultPolicyBindingMaxConcurrentReconciles = 8
	// ConditionTypeSubjectValid represents the condition type for validating the subjects (users or groups) referenced in
	// a PolicyBinding. This condition is True if all subjects are found, recognized by the API server, and have valid
	// UIDs.
	ConditionTypeSubjectValid = "SubjectValid"
	// ConditionTypeTargetValid represents the condition type for validating the TargetRef (the resource to which the
	// policy applies) in a PolicyBinding. This condition is True if the target resource type is registered with the IAM
	// service, the specific resource instance exists, and its UID matches the one specified in the PolicyBinding.
	ConditionTypeTargetValid = "TargetValid"
	// ConditionTypeRoleValid represents the condition type for validating the Role (the role being bound) in a
	// PolicyBinding. This condition is True if the referenced Role is found and can be used in the policy.
	ConditionTypeRoleValid = "RoleValid"
	// ReasonValidationSuccessful indicates that a validation check (e.g., for TargetRef or Subjects) has passed
	// successfully.
	ReasonValidationSuccessful = "ValidationSuccessful"
	// ReasonValidationFailed indicates that a validation check has failed, detailing why the resource or reference is not
	// considered valid.
	ReasonValidationFailed = "ValidationFailed"
	// reasonWaitingForTarget is Ready's reason when a write waits for its target.
	reasonWaitingForTarget = "WaitingForTarget"

	conditionTypeSubjectsPending = "SubjectsPending"

	// protectedResourceServiceKindIndexField indexes ProtectedResources by
	// "<serviceRef.name>/<kind>"
	protectedResourceServiceKindIndexField = "protectedresource.serviceKind"
)

// MissingNamespaceError is an error type used to indicate that a namespace was expected for a given Kubernetes resource
// kind but was not provided. This is critical for looking up namespaced resources.
type MissingNamespaceError struct {
	GroupKind schema.GroupKind
	Name      string
}

// Error implements the error interface for MissingNamespaceError.
func (e *MissingNamespaceError) Error() string {
	return fmt.Sprintf("namespace is required for namespaced kind '%s' but was not provided for resource '%s'", e.GroupKind.String(), e.Name)
}

// RBAC permissions are managed by kubebuilder markers. These define the necessary permissions for the controller to
// interact with various Kubernetes resources.
//
// +kubebuilder:rbac:groups=iam.miloapis.com,resources=policybindings,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=iam.miloapis.com,resources=policybindings/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=iam.miloapis.com,resources=policybindings/finalizers,verbs=update
// +kubebuilder:rbac:groups=iam.miloapis.com,resources=protectedresources,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=users;groups,verbs=get;list;watch
// +kubebuilder:rbac:groups="*",resources="*",verbs=get;list;watch
// +kubebuilder:rbac:groups=resourcemanager.miloapis.com,resources=projects;organizations,verbs=update

// PolicyBindingReconciler reconciles a PolicyBinding object. It ensures that the state of OpenFGA policies reflects the
// desired state specified in PolicyBinding custom resources. This involves validating references to Kubernetes
// resources, managing finalizers for cleanup, and creating/deleting tuples in an OpenFGA store.
type PolicyBindingReconciler struct {
	// EnableSubresourceAuthorization enables explicit, independently registered subresource permissions.
	EnableSubresourceAuthorization bool
	client.Client
	Scheme        *runtime.Scheme
	RESTMapper    meta.RESTMapper
	Discovery     discovery.ServerResourcesInterface
	FgaClient     openfgav1.OpenFGAServiceClient
	StoreID       string
	Finalizers    finalizer.Finalizers
	EventRecorder record.EventRecorder
	// ModelIDProvider pins writes to a known authorization model so OpenFGA
	// does not resolve the store's latest model on every call. Optional.
	ModelIDProvider openfga.ModelIDProvider
	// MaxConcurrentReconciles controls PolicyBinding reconcile parallelism.
	// When zero, defaultPolicyBindingMaxConcurrentReconciles is used.
	MaxConcurrentReconciles int
	// Locks is the pool the Project and Organization controllers share: every
	// change to a binding's tuples takes its target's lock.
	Locks *ObjectLocks
}

// Reconcile is the core reconciliation loop for PolicyBinding resources. It is called by the controller-runtime when a
// PolicyBinding is created, updated, or deleted, or when a watched secondary resource changes.
//
// The Reconcile function aims to be idempotent and convergence-oriented, meaning it can be called multiple times and
// will eventually drive the system to the desired state.
func (r *PolicyBindingReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	policyBinding := &iamdatumapiscomv1alpha1.PolicyBinding{}
	if err := r.Get(ctx, req.NamespacedName, policyBinding); err != nil {
		if apierrors.IsNotFound(err) {
			log.Info("PolicyBinding resource not found. Ignoring since object must be deleted.")
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, fmt.Errorf("failed to get PolicyBinding: %w", err)
	}

	// Capture the old status before making any changes
	oldStatus := policyBinding.Status.DeepCopy()

	// Store the current generation of the PolicyBinding. This will be used when updating the status to indicate which
	// version of the spec the status reflects.
	currentGeneration := policyBinding.Generation
	markEdited(policyBinding)

	// Finalize the policy binding to ensure any resources created for the policy binding in OpenFGA are cleaned up when
	// the policy binding is deleted.
	finalizeResult, err := r.finalize(ctx, policyBinding)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to finalize PolicyBinding: %w", err)
	}

	if finalizeResult.Updated {
		log.Info("finalizer updated the policy binding object, updating API server")
		if updateErr := r.Update(ctx, policyBinding); updateErr != nil {
			return ctrl.Result{}, updateErr
		}
		return ctrl.Result{Requeue: true}, nil
	}

	if policyBinding.GetDeletionTimestamp() != nil {
		log.Info("PolicyBinding is marked for deletion, stopping reconciliation")
		return ctrl.Result{}, nil
	}

	// Validate the resource selector in the policy binding is valid
	isValid, targetMissing, err := r.reconcileResourceSelectorValidation(ctx, policyBinding, oldStatus, currentGeneration)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to validate resource selector: %w", err)
	}

	if !isValid {
		if r.EnableSubresourceAuthorization {
			// Registration removal must also remove previously programmed tuples;
			// otherwise recreating the registration can resurrect a stale grant.
			if err := r.deletePolicyLocked(ctx, policyBinding); err != nil {
				return ctrl.Result{}, fmt.Errorf("failed to revoke invalid resource selector: %w", err)
			}
			meta.RemoveStatusCondition(&policyBinding.Status.Conditions, conditionTypeSubjectsPending)
		}
		// Resource selector validation failed cleanly. The reconcileResourceSelectorValidation function has set
		// TargetValid=False and updated status. Set Ready condition to False and stop reconciliation.
		meta.SetStatusCondition(&policyBinding.Status.Conditions, metav1.Condition{
			Type:               "Ready",
			Status:             metav1.ConditionFalse,
			Reason:             "ResourceSelectorValidationFailed",
			Message:            "ResourceSelector validation failed. See TargetValid condition for details.",
			LastTransitionTime: metav1.Now(),
		})
		// Attempt to update status with the Ready=False condition.
		if err := r.updatePolicyBindingStatus(ctx, policyBinding, oldStatus, currentGeneration); err != nil {
			return ctrl.Result{}, fmt.Errorf("failed to update PolicyBinding status after ResourceSelector validation failure: %w", err)
		}
		// Nothing watches target resources, so a target that does not exist yet would never trigger another reconcile.
		// This happens routinely: Milo creates a User's self-manage PolicyBinding in the User admission webhook, before
		// the User is persisted. Requeue with the rate limiter's exponential backoff so the binding converges once the
		// target appears. Other validation failures need a spec change, which re-triggers reconciliation on its own.
		return ctrl.Result{Requeue: targetMissing}, nil
	}

	// Validate the subjects in the policy binding are valid and exist in the cluster.
	isValid, subjectMissing, err := r.reconcileSubjectValidation(ctx, policyBinding, oldStatus, currentGeneration)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to validate subjects: %w", err)
	}
	if !isValid {
		removeErr := r.removeOutdated(ctx, policyBinding)
		// Subject validation failed cleanly (e.g., a subject not found, UID mismatch). reconcileSubjectValidation has set
		// SubjectValid=False and updated status. Set Ready condition to False and stop reconciliation.
		meta.SetStatusCondition(&policyBinding.Status.Conditions, metav1.Condition{
			Type:               "Ready",
			Status:             metav1.ConditionFalse,
			Reason:             "SubjectValidationFailed",
			Message:            "Subject validation failed. See SubjectValid condition for details.",
			LastTransitionTime: metav1.Now(),
		})
		// Attempt to update status with the Ready=False condition.
		if err := r.updatePolicyBindingStatus(ctx, policyBinding, oldStatus, currentGeneration); err != nil {
			return ctrl.Result{}, fmt.Errorf("failed to update PolicyBinding status after subject validation failure: %w", err)
		}
		if removeErr != nil {
			return ctrl.Result{}, fmt.Errorf("failed to update the permissions of the valid subjects: %w", removeErr)
		}
		// Subjects are not watched either, so a subject that does not exist yet is retried with backoff for the same
		// reason as a missing target.
		return ctrl.Result{Requeue: subjectMissing}, nil
	}

	// At this juncture, both ResourceSelector and all Subjects have been successfully validated. Their respective conditions
	// (TargetValid=True, SubjectValid=True) have been set in memory by their validation functions. We need to persist
	// these positive statuses before proceeding to the OpenFGA reconciliation, which is an external call.
	if err := r.updatePolicyBindingStatus(ctx, policyBinding, oldStatus, currentGeneration); err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to update PolicyBinding status after successful validations before OpenFGA reconciliation: %w", err)
	}
	oldStatus = policyBinding.Status.DeepCopy()

	// Reconcile with OpenFGA. This creates/updates/deletes tuples in OpenFGA based on the PolicyBinding. This step also
	// implicitly validates the RoleRef by attempting to use the role.
	ctrlResult, err := r.reconcileOpenFGAPolicy(ctx, policyBinding, oldStatus, currentGeneration)
	if err != nil {
		return ctrlResult, fmt.Errorf("failed to reconcile OpenFGA policy: %w", err)
	}
	return ctrlResult, nil
}

// reconcileResourceSelectorValidation performs validation based on whether ResourceRef or ResourceKind is specified.
// For ResourceRef, it validates the specific resource instance exists and matches the UID.
// For ResourceKind, it validates that the resource type is registered in ProtectedResources.
// targetMissing reports that validation failed only because the target instance does not exist yet.
func (r *PolicyBindingReconciler) reconcileResourceSelectorValidation(ctx context.Context, policyBinding *iamdatumapiscomv1alpha1.PolicyBinding, oldStatus *iamdatumapiscomv1alpha1.PolicyBindingStatus, currentGeneration int64) (isValid bool, targetMissing bool, err error) {
	if policyBinding.Spec.ResourceSelector.ResourceRef != nil {
		return r.validateResourceRef(ctx, policyBinding, oldStatus, currentGeneration)
	} else if policyBinding.Spec.ResourceSelector.ResourceKind != nil {
		isValid, err := r.validateResourceKind(ctx, policyBinding, oldStatus, currentGeneration)
		return isValid, false, err
	} else {
		return false, false, fmt.Errorf("ResourceSelector is empty")
	}
}

// validateResourceRef validates a specific resource instance referenced by ResourceRef
func (r *PolicyBindingReconciler) validateResourceRef(ctx context.Context, policyBinding *iamdatumapiscomv1alpha1.PolicyBinding, oldStatus *iamdatumapiscomv1alpha1.PolicyBindingStatus, currentGeneration int64) (isValid bool, targetMissing bool, err error) {
	log := logf.FromContext(ctx)

	resourceRef := policyBinding.Spec.ResourceSelector.ResourceRef

	// Validate if the target type specified in the PolicyBinding is registered by any ProtectedResource.
	isKnownType, typeValidationReason, err := r.validateResourceType(ctx, resourceRef.APIGroup, resourceRef.Kind)
	if err != nil {
		return false, false, err
	}
	if !isKnownType {
		meta.SetStatusCondition(&policyBinding.Status.Conditions, metav1.Condition{
			Type:   ConditionTypeTargetValid,
			Status: metav1.ConditionFalse,
			Reason: ReasonValidationFailed,
			Message: fmt.Sprintf(
				"Target resource type is not registered or ambiguously defined: %s",
				typeValidationReason,
			),
			ObservedGeneration: currentGeneration,
		})

		return false, false, nil // No requeue, type definition needs to be fixed.
	}

	// Get the actual target resource instance.
	fetchedTarget, err := r.getUnstructuredResourceAndMapping(ctx, resourceRef.APIGroup, resourceRef.Kind, resourceRef.Name, resourceRef.Namespace)

	if err != nil {
		var errMsg string
		var reason string

		if meta.IsNoMatchError(err) {
			if confirmErr := r.confirmNotServed(schema.GroupKind{Group: resourceRef.APIGroup, Kind: resourceRef.Kind}); confirmErr != nil {
				return false, false, confirmErr
			}
			errMsg = fmt.Sprintf("Target Kind '%s' in group '%s' not recognized by the API server.", resourceRef.Kind, resourceRef.APIGroup)
			reason = "TargetKindNotRecognized"
		} else if apierrors.IsNotFound(err) {
			errMsg = fmt.Sprintf("Target resource %s/%s (namespace: '%s') not found.", resourceRef.Kind, resourceRef.Name, resourceRef.Namespace)
			reason = "TargetNotFound"
		} else if missingNsErr, ok := err.(*MissingNamespaceError); ok {
			errMsg = missingNsErr.Error()
			reason = "TargetNamespaceMissing"
		} else {
			return false, false, fmt.Errorf("failed to validate target %s/%s: %w", resourceRef.Kind, resourceRef.Name, err)
		}

		log.Info(errMsg, "policyBindingName", policyBinding.Name)
		meta.SetStatusCondition(&policyBinding.Status.Conditions, metav1.Condition{
			Type:               ConditionTypeTargetValid,
			Status:             metav1.ConditionFalse,
			Reason:             reason,
			Message:            errMsg,
			ObservedGeneration: currentGeneration,
		})

		// A missing target may still be on its way, so the caller retries it with backoff. The other failures here need a
		// spec or registration change and are not retried.
		return false, apierrors.IsNotFound(err), nil
	}

	// Compare the UID of the fetched target resource with the UID specified in the PolicyBinding.
	if fetchedTarget.GetUID() != types.UID(resourceRef.UID) {
		namespace := resourceRef.Namespace
		if namespace == "" {
			namespace = "cluster-scoped"
		}
		msg := fmt.Sprintf(
			"The %s '%s' in namespace '%s' has UID '%s', but the PolicyBinding references UID '%s'. "+
				"Update the PolicyBinding to use the correct UID, or delete and recreate the PolicyBinding.",
			resourceRef.Kind, resourceRef.Name, namespace, fetchedTarget.GetUID(), resourceRef.UID,
		)
		log.Info(msg, "policyBindingName", policyBinding.Name, "resourceKind", resourceRef.Kind, "resourceName", resourceRef.Name)
		meta.SetStatusCondition(&policyBinding.Status.Conditions, metav1.Condition{
			Type:               ConditionTypeTargetValid,
			Status:             metav1.ConditionFalse,
			Reason:             "TargetUIDMismatch",
			Message:            msg,
			ObservedGeneration: currentGeneration,
		})

		// UID mismatch is a definitive validation failure. Stop reconciliation.
		return false, false, nil
	}

	// All ResourceRef validations (type registration, instance existence, UID match) passed.
	meta.SetStatusCondition(&policyBinding.Status.Conditions, metav1.Condition{
		Type:               ConditionTypeTargetValid,
		Status:             metav1.ConditionTrue,
		Reason:             ReasonValidationSuccessful,
		Message:            "ResourceRef validated successfully.",
		ObservedGeneration: currentGeneration,
	})

	return true, false, nil
}

// validateResourceKind validates a resource kind for system-wide access
func (r *PolicyBindingReconciler) validateResourceKind(ctx context.Context, policyBinding *iamdatumapiscomv1alpha1.PolicyBinding, oldStatus *iamdatumapiscomv1alpha1.PolicyBindingStatus, currentGeneration int64) (isValid bool, err error) {
	log := logf.FromContext(ctx)

	resourceKind := policyBinding.Spec.ResourceSelector.ResourceKind

	// Validate if the resource kind is registered by any ProtectedResource.
	isKnownType, typeValidationReason, err := r.validateResourceType(ctx, resourceKind.APIGroup, resourceKind.Kind)
	if err != nil {
		return false, err
	}
	if !isKnownType {
		meta.SetStatusCondition(&policyBinding.Status.Conditions, metav1.Condition{
			Type:   ConditionTypeTargetValid,
			Status: metav1.ConditionFalse,
			Reason: ReasonValidationFailed,
			Message: fmt.Sprintf(
				"Resource kind is not registered or ambiguously defined: %s",
				typeValidationReason,
			),
			ObservedGeneration: currentGeneration,
		})

		return false, nil // No requeue, type definition needs to be fixed.
	}

	// For ResourceKind, we don't need to validate specific instances, just that the type is known
	log.Info("ResourceKind validated successfully", "apiGroup", resourceKind.APIGroup, "kind", resourceKind.Kind)

	meta.SetStatusCondition(&policyBinding.Status.Conditions, metav1.Condition{
		Type:               ConditionTypeTargetValid,
		Status:             metav1.ConditionTrue,
		Reason:             ReasonValidationSuccessful,
		Message:            "ResourceKind validated successfully.",
		ObservedGeneration: currentGeneration,
	})

	return true, nil
}

// reconcileSubjectValidation orchestrates the validation of all subjects (users/groups) listed in the PolicyBinding. It
// calls the `validatePolicyBindingSubjects` helper function to perform the detailed checks.
//
// If `validatePolicyBindingSubjects` returns an error (signaling a need to requeue, typically due to an API lookup
// failure), this function sets the ConditionTypeSubjectValid status to False with a "SubjectLookupError" reason and
// propagates the error to the main Reconcile loop.
//
// If `validatePolicyBindingSubjects` indicates that one or more subjects are invalid (but no requeue-worthy error
// occurred), this function sets ConditionTypeSubjectValid to False with a "ValidationFailed" reason and detailed
// messages. Reconciliation is stopped in this case.
//
// If all subjects are valid, ConditionTypeSubjectValid is set to True.
//
// The function returns `isValid=true` if all subjects are valid, and `isValid=false` otherwise. It also returns a
// `ctrl.Result` and `error` to guide the main Reconcile loop (e.g., to requeue or stop).
func (r *PolicyBindingReconciler) reconcileSubjectValidation(ctx context.Context, policyBinding *iamdatumapiscomv1alpha1.PolicyBinding, oldStatus *iamdatumapiscomv1alpha1.PolicyBindingStatus, currentGeneration int64) (isValid bool, subjectMissing bool, err error) {
	log := logf.FromContext(ctx)

	subjectsAreValid, subjectMissing, subjectValidationMessages, err := r.validatePolicyBindingSubjects(ctx, policyBinding, oldStatus, currentGeneration)
	if err != nil {
		return false, false, fmt.Errorf("failed to validate PolicyBinding subjects: %w", err)
	}

	if !subjectsAreValid {
		msg := fmt.Sprintf("Validation failed: The following subject issues were found: %s", strings.Join(subjectValidationMessages, "; "))
		log.Info(msg, "policyBindingName", policyBinding.Name)
		// One or more subjects are invalid (e.g., not found, UID missing), but no error occurred that requires a requeue.
		// Set the SubjectValid condition to False. The main Reconcile loop will handle setting Ready=False.
		meta.SetStatusCondition(&policyBinding.Status.Conditions, metav1.Condition{
			Type:               ConditionTypeSubjectValid,
			Status:             metav1.ConditionFalse,
			Reason:             ReasonValidationFailed,
			Message:            msg,
			LastTransitionTime: metav1.Now(),
		})
		// Validation failed cleanly; stop reconciliation. Status will be persisted by the caller.
		return false, subjectMissing, nil
	}

	// All subjects were found, their kinds recognized, and UIDs were provided as required.
	meta.SetStatusCondition(&policyBinding.Status.Conditions, metav1.Condition{
		Type:               ConditionTypeSubjectValid,
		Status:             metav1.ConditionTrue,
		Reason:             ReasonValidationSuccessful,
		Message:            "All subjects validated successfully.",
		LastTransitionTime: metav1.Now(),
	})
	return true, false, nil
}

// reconcileOpenFGAPolicy is responsible for synchronizing the state defined in the PolicyBinding custom resource with
// the OpenFGA authorization system. It instantiates an `openfga.PolicyReconciler` and calls its `ReconcilePolicy`
// method.
//
// If `ReconcilePolicy` returns an error, this function updates the PolicyBinding's status conditions:
//   - If the error indicates the Role specified in `RoleRef` was not found,
//     `ConditionTypeRoleValid` is set to False with a "RoleNotFoundForBinding" reason.
//   - The main "Ready" condition is set to False with an appropriate reason
//     (e.g., "BindingCreationFailed" or "RoleNotFoundForBinding").
//
// An error is then returned to the main Reconcile loop to trigger a requeue.
//
// If `ReconcilePolicy` is successful, it implies that the referenced Role was valid (found and usable). In this case,
// `ConditionTypeRoleValid` is set to True. The main "Ready" condition will be set to True by the calling Reconcile
// function.
func (r *PolicyBindingReconciler) reconcileOpenFGAPolicy(ctx context.Context, policyBinding *iamdatumapiscomv1alpha1.PolicyBinding, oldStatus *iamdatumapiscomv1alpha1.PolicyBindingStatus, currentGeneration int64) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	policyReconciler := r.policyReconcilerFor(policyBinding)

	if err := r.reconcilePolicyLocked(ctx, policyReconciler, policyBinding); err != nil {
		var notHeld *openfga.TargetNotHeldError
		if errors.As(err, &notHeld) {
			log.Info("Deferred the binding's write", "reason", err.Error())
			return r.deferWrite(ctx, policyBinding, oldStatus, currentGeneration, notHeld.Reason)
		}
		log.Error(err, "Failed to reconcile authorization binding")

		// Default reason for failure.
		reason := "BindingCreationFailed"
		// Check if the error from OpenFGA reconciliation is specifically due to the Role not being found. This allows for a
		// more precise status condition.
		if strings.Contains(err.Error(), "not found") && strings.Contains(err.Error(), "role '") {
			reason = "RoleNotFoundForBinding"
			// Set the specific RoleValid condition to False.
			meta.SetStatusCondition(&policyBinding.Status.Conditions, metav1.Condition{
				Type:               ConditionTypeRoleValid,
				Status:             metav1.ConditionFalse,
				Reason:             reason,
				Message:            err.Error(),
				LastTransitionTime: metav1.Now(),
			})
		}

		// Set the overall Ready condition to False due to the OpenFGA reconciliation failure.
		meta.SetStatusCondition(&policyBinding.Status.Conditions, metav1.Condition{
			Type:               "Ready",
			Status:             metav1.ConditionFalse,
			Reason:             reason,
			Message:            fmt.Sprintf("Failed to create authorization binding: %s", err.Error()),
			LastTransitionTime: metav1.Now(),
		})
		if statusErr := r.updatePolicyBindingStatus(ctx, policyBinding, oldStatus, currentGeneration); statusErr != nil {
			log.Error(statusErr, "Failed to update PolicyBinding status after reconciliation error")
		}
		// Requeue because OpenFGA reconciliation failed.
		return ctrl.Result{}, err
	}

	meta.RemoveStatusCondition(&policyBinding.Status.Conditions, conditionTypeSubjectsPending)

	// If OpenFGA reconciliation was successful, it implies the RoleRef was valid (i.e., the role was found and usable by
	// the OpenFGA policy reconciler). We set ConditionTypeRoleValid to True. This condition is set here because the
	// validation of RoleRef (specifically, its existence and usability for OpenFGA) is intrinsically tied to the OpenFGA
	// reconciliation logic itself. This status is set affirmatively upon success, assuming the preceding TargetRef and
	// Subject validations also passed and the overall Ready condition will become True.
	meta.SetStatusCondition(&policyBinding.Status.Conditions, metav1.Condition{
		Type:               ConditionTypeRoleValid,
		Status:             metav1.ConditionTrue,
		Reason:             ReasonValidationSuccessful,
		Message:            "Role validated successfully.",
		LastTransitionTime: metav1.Now(),
	})

	// All steps were successful: finalizer ensured, target validated, subjects validated, OpenFGA reconciled.
	log.Info("Successfully reconciled PolicyBinding")
	meta.SetStatusCondition(&policyBinding.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionTrue,
		Reason:             "ReconciliationSuccessful",
		Message:            "PolicyBinding reconciled successfully.",
		LastTransitionTime: metav1.Now(),
	})
	if err := r.updatePolicyBindingStatus(ctx, policyBinding, oldStatus, currentGeneration); err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to update PolicyBinding status after successful reconciliation: %w", err)
	}
	return ctrl.Result{}, nil
}

// targetGuard returns the check run before a write that adds tuples, for a
// binding whose target our finalizer holds: one live read of the target, and
// our finalizer added when it is missing, so a write lands only on a target the
// finalizer will clear. Other targets get none.
func (r *PolicyBindingReconciler) targetGuard(policyBinding *iamdatumapiscomv1alpha1.PolicyBinding) openfga.TargetGuard {
	ref := policyBinding.Spec.ResourceSelector.ResourceRef
	if ref == nil || !isHeldKind(ref.APIGroup, ref.Kind) {
		return nil
	}
	return func(ctx context.Context) (string, error) {
		target, err := r.getUnstructuredResourceAndMapping(ctx, ref.APIGroup, ref.Kind, ref.Name, ref.Namespace)
		if apierrors.IsNotFound(err) {
			return holdMissing.whyNotHeld(ref.Kind, ref.Name), nil
		}
		if err != nil {
			return "", err
		}
		h, err := holdTarget(ctx, r.Client, target, types.UID(ref.UID))
		return h.whyNotHeld(ref.Kind, ref.Name), err
	}
}

func (r *PolicyBindingReconciler) policyReconciler() *openfga.PolicyReconciler {
	return &openfga.PolicyReconciler{
		EnableSubresourceAuthorization: r.EnableSubresourceAuthorization,
		StoreID:                        r.StoreID,
		Client:                         r.FgaClient,
		K8sClient:                      r.Client,
		ModelIDProvider:                r.ModelIDProvider,
		TargetCheck:                    r.targetProblem,
	}
}

func (r *PolicyBindingReconciler) policyReconcilerFor(policyBinding *iamdatumapiscomv1alpha1.PolicyBinding) *openfga.PolicyReconciler {
	policyReconciler := r.policyReconciler()
	policyReconciler.TargetGuard = r.targetGuard(policyBinding)
	policyReconciler.CompareTarget = subjectsPending(policyBinding)
	return policyReconciler
}

func markEdited(policyBinding *iamdatumapiscomv1alpha1.PolicyBinding) {
	if policyBinding.DeletionTimestamp != nil || policyBinding.Generation <= 1 || policyBinding.Generation == policyBinding.Status.ObservedGeneration {
		return
	}
	meta.SetStatusCondition(&policyBinding.Status.Conditions, metav1.Condition{
		Type:               conditionTypeSubjectsPending,
		Status:             metav1.ConditionTrue,
		Reason:             "BindingEdited",
		Message:            "Applying the latest subjects of the binding.",
		ObservedGeneration: policyBinding.Generation,
	})
}

func subjectsPending(policyBinding *iamdatumapiscomv1alpha1.PolicyBinding) bool {
	return meta.IsStatusConditionTrue(policyBinding.Status.Conditions, conditionTypeSubjectsPending) ||
		policyBinding.DeletionTimestamp != nil && policyBinding.Generation > 2
}

func (r *PolicyBindingReconciler) removeOutdated(ctx context.Context, policyBinding *iamdatumapiscomv1alpha1.PolicyBinding) error {
	narrowed := policyBinding.DeepCopy()
	narrowed.Spec.Subjects = nil
	for _, subject := range policyBinding.Spec.Subjects {
		one := policyBinding.DeepCopy()
		one.Spec.Subjects = []iamdatumapiscomv1alpha1.Subject{subject}
		isValid, _, _, err := r.validatePolicyBindingSubjects(ctx, one, &one.Status, one.Generation)
		if err != nil {
			return err
		}
		if isValid {
			narrowed.Spec.Subjects = append(narrowed.Spec.Subjects, subject)
		}
	}
	policyReconciler := r.policyReconcilerFor(narrowed)
	policyReconciler.RemoveOnly = true
	if len(narrowed.Spec.Subjects) > 0 || policyReconciler.CompareTarget {
		if err := r.reconcilePolicyLocked(ctx, policyReconciler, narrowed); err != nil {
			return err
		}
	}
	meta.RemoveStatusCondition(&policyBinding.Status.Conditions, conditionTypeSubjectsPending)
	return nil
}

func (r *PolicyBindingReconciler) targetProblem(ctx context.Context, binding iamdatumapiscomv1alpha1.PolicyBinding) (string, error) {
	checked := binding.DeepCopy()
	isValid, _, err := r.reconcileResourceSelectorValidation(ctx, checked, &binding.Status, checked.Generation)
	if err != nil || isValid {
		return "", err
	}
	return meta.FindStatusCondition(checked.Status.Conditions, ConditionTypeTargetValid).Reason, nil
}

func (r *PolicyBindingReconciler) confirmNotServed(gk schema.GroupKind) error {
	if r.Discovery == nil {
		return fmt.Errorf("no discovery client is configured to confirm that %s is not served", gk)
	}
	_, lists, err := r.Discovery.ServerGroupsAndResources()
	if err != nil && !onlyOtherGroupsFailed(err, gk.Group) {
		return fmt.Errorf("failed to confirm that %s is not served: %w", gk, err)
	}
	if len(lists) == 0 {
		return fmt.Errorf("failed to confirm that %s is not served: discovery returned no resources", gk)
	}
	for _, list := range lists {
		gv, err := schema.ParseGroupVersion(list.GroupVersion)
		if err != nil {
			return fmt.Errorf("failed to confirm that %s is not served: %w", gk, err)
		}
		for _, resource := range list.APIResources {
			if gv.Group == gk.Group && resource.Kind == gk.Kind {
				return fmt.Errorf("%s is served but not mapped yet", gk)
			}
		}
	}
	return nil
}

func onlyOtherGroupsFailed(err error, group string) bool {
	failed, ok := discovery.GroupDiscoveryFailedErrorGroups(err)
	if !ok {
		return false
	}
	for gv := range failed {
		if gv.Group == group {
			return false
		}
	}
	return true
}

func (r *PolicyBindingReconciler) lockTarget(policyBinding *iamdatumapiscomv1alpha1.PolicyBinding) (func(), error) {
	object, err := openfga.TargetObjectFromResourceSelector(policyBinding.Spec.ResourceSelector)
	if err != nil {
		return nil, err
	}
	return r.Locks.Lock(object), nil
}

func (r *PolicyBindingReconciler) finalize(ctx context.Context, policyBinding *iamdatumapiscomv1alpha1.PolicyBinding) (finalizer.Result, error) {
	if policyBinding.GetDeletionTimestamp() != nil {
		unlock, err := r.lockTarget(policyBinding)
		if err != nil {
			return finalizer.Result{}, err
		}
		defer unlock()
	}
	return r.Finalizers.Finalize(ctx, policyBinding)
}

func (r *PolicyBindingReconciler) deletePolicyLocked(ctx context.Context, policyBinding *iamdatumapiscomv1alpha1.PolicyBinding) error {
	unlock, err := r.lockTarget(policyBinding)
	if err != nil {
		return err
	}
	defer unlock()
	return r.policyReconcilerFor(policyBinding).DeletePolicy(ctx, *policyBinding)
}

// reconcilePolicyLocked reconciles the binding's tuples under its target's
// lock, so the target's finalizer cannot read and release it between the check
// and the write.
func (r *PolicyBindingReconciler) reconcilePolicyLocked(ctx context.Context, policyReconciler *openfga.PolicyReconciler, policyBinding *iamdatumapiscomv1alpha1.PolicyBinding) error {
	unlock, err := r.lockTarget(policyBinding)
	if err != nil {
		return err
	}
	defer unlock()
	return policyReconciler.ReconcilePolicy(ctx, *policyBinding)
}

// deferWrite says, in plain words, why no permissions were written, and
// retries: the target may take them later, or it goes and validation then
// reports that.
func (r *PolicyBindingReconciler) deferWrite(ctx context.Context, policyBinding *iamdatumapiscomv1alpha1.PolicyBinding, oldStatus *iamdatumapiscomv1alpha1.PolicyBindingStatus, currentGeneration int64, reason string) (ctrl.Result, error) {
	meta.SetStatusCondition(&policyBinding.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionFalse,
		Reason:             reasonWaitingForTarget,
		Message:            fmt.Sprintf("No permissions were written, because %s. Retrying.", reason),
		LastTransitionTime: metav1.Now(),
	})
	if err := r.updatePolicyBindingStatus(ctx, policyBinding, oldStatus, currentGeneration); err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to update PolicyBinding status after deferring its write: %w", err)
	}
	return ctrl.Result{Requeue: true}, nil
}

// updatePolicyBindingStatus is a helper function to consistently update the PolicyBinding's status subresource. It sets
// the ObservedGeneration to the current generation of the PolicyBinding resource before performing the update. This is
// crucial for Kubernetes controllers to signal that the status reflects the latest spec. The status is only updated if
// it differs from the old status to avoid unnecessary API calls.
func (r *PolicyBindingReconciler) updatePolicyBindingStatus(ctx context.Context, policyBinding *iamdatumapiscomv1alpha1.PolicyBinding, oldStatus *iamdatumapiscomv1alpha1.PolicyBindingStatus, observedGen int64) error {
	log := logf.FromContext(ctx).WithValues("policyBindingName", policyBinding.Name, "policyBindingNamespace", policyBinding.Namespace)

	policyBinding.Status.ObservedGeneration = observedGen

	// Only update if the status has actually changed
	if !equality.Semantic.DeepEqual(oldStatus, &policyBinding.Status) {
		if err := r.Status().Update(ctx, policyBinding); err != nil {
			return err
		}
		log.V(1).Info("PolicyBinding status updated")
	} else {
		log.V(1).Info("PolicyBinding status unchanged; skipping update")
	}
	return nil
}

// getSubjectResource fetches a PolicyBinding subject (User, Group, or ServiceAccount) as a typed object instead of
// unstructured.Unstructured, which allows the read to go through the manager's cache instead of hitting the API
// server live.
func (r *PolicyBindingReconciler) getSubjectResource(
	ctx context.Context,
	apiGroup string,
	kind string,
	name string,
	namespace string,
) (client.Object, error) {
	gk := schema.GroupKind{Group: apiGroup, Kind: kind}
	mapping, mapErr := r.RESTMapper.RESTMapping(gk)
	if mapErr != nil {
		// Propagate error (e.g., meta.NoMatchError or other RESTMapper errors)
		return nil, mapErr
	}

	key := client.ObjectKey{Name: name}
	if mapping.Scope.Name() == meta.RESTScopeNameNamespace {
		if namespace == "" {
			return nil, &MissingNamespaceError{GroupKind: gk, Name: name}
		}
		key.Namespace = namespace
	}

	var resource client.Object
	switch kind {
	case "User":
		resource = &iamdatumapiscomv1alpha1.User{}
	case "Group":
		resource = &iamdatumapiscomv1alpha1.Group{}
	case "ServiceAccount":
		resource = &iamdatumapiscomv1alpha1.ServiceAccount{}
	default:
		// Falls back to the same "kind not recognized" signal the RESTMapper path
		// above would produce, for any subject Kind outside the validated enum.
		return nil, &meta.NoKindMatchError{GroupKind: gk}
	}

	if err := r.Get(ctx, key, resource); err != nil {
		// Propagate error (e.g., apierrors.IsNotFound or other Get errors)
		return nil, err
	}

	return resource, nil
}

// getUnstructuredResourceAndMapping is a helper function to resolve the GroupVersionKind (GVK) of a resource reference
// and then fetch the resource as an unstructured.Unstructured object. It uses the RESTMapper to find the correct GVK
// and determines if a namespace is required for the lookup. This function is used for validating the existence and
// properties of TargetRef resources, which — unlike Subjects — may be any Kind registered by any service's
// ProtectedResource, not just the types compiled into this binary's scheme.
func (r *PolicyBindingReconciler) getUnstructuredResourceAndMapping(
	ctx context.Context,
	apiGroup string,
	kind string,
	name string,
	namespace string,
) (*unstructured.Unstructured, error) {
	gk := schema.GroupKind{Group: apiGroup, Kind: kind}
	mapping, mapErr := r.RESTMapper.RESTMapping(gk)
	if mapErr != nil {
		// Propagate error (e.g., meta.NoMatchError or other RESTMapper errors)
		return nil, mapErr
	}

	key := client.ObjectKey{Name: name}
	if mapping.Scope.Name() == meta.RESTScopeNameNamespace {
		if namespace == "" {
			return nil, &MissingNamespaceError{GroupKind: gk, Name: name}
		}
		key.Namespace = namespace
	}

	// If cluster-scoped and a namespace is provided, client.Get typically ignores it. No special handling needed here for
	// that case.
	resource := &unstructured.Unstructured{}
	resource.SetGroupVersionKind(mapping.GroupVersionKind)

	getErr := r.Get(ctx, key, resource)
	if getErr != nil {
		// Propagate error (e.g., apierrors.IsNotFound or other Get errors)
		return nil, getErr
	}

	return resource, nil
}

// validateResourceType checks if the resource type (APIGroup/Kind) is declared by any of the provided ProtectedResources.
func (r *PolicyBindingReconciler) validateResourceType(
	ctx context.Context,
	apiGroup string,
	kind string,
) (isValid bool, reason string, err error) {
	if apiGroup == "" || kind == "" {
		return false, "APIGroup or Kind is empty.", nil
	}

	// A ProtectedResource defines a specific kind within a service. The
	// ServiceRef.Name is the APIGroup of the ProtectedResource.
	var protectedResourceList iamdatumapiscomv1alpha1.ProtectedResourceList
	if err := r.List(ctx, &protectedResourceList, client.MatchingFields{
		protectedResourceServiceKindIndexField: apiGroup + "/" + kind,
	}); err != nil {
		return false, "", fmt.Errorf("failed to list ProtectedResources by service/kind index: %w", err)
	}

	if len(protectedResourceList.Items) == 0 {
		return false, fmt.Sprintf("No ProtectedResource found defining type '%s/%s'.", apiGroup, kind), nil
	}

	return true, "Resource type is registered.", nil
}

// validatePolicyBindingSubjects iterates through all subjects (users or groups) defined in a PolicyBinding's spec. For
// each subject, it verifies: 1. A UID is provided in the spec. 2. The subject's Kind and APIGroup are recognized by the
// Kubernetes API server. 3. The subject resource actually exists in the cluster. 4. The UID in the spec matches the
// actual resource's UID. It accumulates validation messages for
// any invalid subjects. If a subject lookup results in an API error that suggests a transient issue (not a simple "not
// found" or "kind not recognized"), it returns an error to trigger a requeue of the PolicyBinding.
func (r *PolicyBindingReconciler) validatePolicyBindingSubjects(ctx context.Context, policyBinding *iamdatumapiscomv1alpha1.PolicyBinding, oldStatus *iamdatumapiscomv1alpha1.PolicyBindingStatus, currentGeneration int64) (subjectsValid bool, subjectMissing bool, validationMessages []string, requeueErr error) {
	log := logf.FromContext(ctx)
	subjectsValid = true // Assume valid until proven otherwise.

	for i := range policyBinding.Spec.Subjects {
		subject := policyBinding.Spec.Subjects[i]

		// System groups (names starting with "system:") don't require UID or existence validation
		if subject.Kind == "Group" && strings.HasPrefix(subject.Name, "system:") {
			// System groups are always considered valid
			continue
		}

		// The controller requires that users explicitly provide the UID for each subject in the PolicyBinding spec. This
		// ensures unambiguous identification.
		if subject.UID == "" {
			msg := fmt.Sprintf("Subject %s/%s must have a UID specified in the spec.", subject.Kind, subject.Name)
			log.Info(msg, "policyBindingName", policyBinding.Name)
			validationMessages = append(validationMessages, fmt.Sprintf("%s/%s (UIDMissing)", subject.Kind, subject.Name))
			subjectsValid = false
			continue
		}

		fetchedSubject, err := r.getSubjectResource(ctx, iamdatumapiscomv1alpha1.SchemeGroupVersion.Group, subject.Kind, subject.Name, subject.Namespace)
		if err != nil {
			var subjectMsg string
			var reason string

			if meta.IsNoMatchError(err) {
				subjectMsg = fmt.Sprintf("Subject Kind '%s' in group '%s' not recognized by the API server for subject '%s'.", subject.Kind, iamdatumapiscomv1alpha1.SchemeGroupVersion.Group, subject.Name)
				reason = "KindNotRecognized"
			} else if apierrors.IsNotFound(err) {
				// ServiceAccount is a special case: it is managed via multicluster and might not
				// exist in the core cluster where PolicyBinding is reconciled. Because the UID
				// is already provided in the spec, we can proceed with reconciliation.
				if subject.Kind == "ServiceAccount" {
					log.Info("Subject ServiceAccount not found in local cluster, assuming multi-cluster existence", "subjectName", subject.Name, "uid", subject.UID)
					continue
				}

				subjectMsg = fmt.Sprintf("Subject %s/%s (namespace: '%s') not found.", subject.Kind, subject.Name, subject.Namespace)
				reason = "NotFound"
				subjectMissing = true
			} else if missingNsErr, ok := err.(*MissingNamespaceError); ok {
				subjectMsg = missingNsErr.Error()
				reason = "NamespaceMissing"
			} else {
				return false, false, validationMessages, fmt.Errorf("failed to validate subject %s/%s: %w", subject.Kind, subject.Name, err)
			}

			log.Info(subjectMsg, "policyBindingName", policyBinding.Name, "subjectName", subject.Name)
			validationMessages = append(validationMessages, fmt.Sprintf("%s/%s (%s)", subject.Kind, subject.Name, reason))
			subjectsValid = false
			continue
		}

		// Verify that the UID in the PolicyBinding spec matches the actual resource's UID.
		// A mismatch indicates the PolicyBinding references a stale or incorrect UID, which
		// would cause authorization failures at runtime.
		if fetchedSubject.GetUID() != types.UID(subject.UID) {
			namespace := subject.Namespace
			if namespace == "" {
				namespace = "cluster-scoped"
			}
			msg := fmt.Sprintf(
				"The %s '%s' in namespace '%s' has UID '%s', but the PolicyBinding references UID '%s'. "+
					"Update the PolicyBinding to use the correct UID, or delete and recreate the PolicyBinding.",
				subject.Kind, subject.Name, namespace, fetchedSubject.GetUID(), subject.UID,
			)
			log.Info(msg, "policyBindingName", policyBinding.Name, "subjectKind", subject.Kind, "subjectName", subject.Name)
			validationMessages = append(validationMessages, fmt.Sprintf("%s/%s (UIDMismatch)", subject.Kind, subject.Name))
			subjectsValid = false
			continue
		}
	}

	return subjectsValid, subjectMissing, validationMessages, nil
}

// PolicyBindingFinalizer implements the finalizer.Finalizer interface. It is responsible for cleaning up authorization
// tuples associated with a PolicyBinding when the PolicyBinding custom resource is deleted from the Kubernetes cluster.
type openFGAFinalizer struct {
	client.Client
	fgaClient        openfgav1.OpenFGAServiceClient
	storeID          string
	policyReconciler *openfga.PolicyReconciler
}

// Finalize is called by the controller when the PolicyBinding is being deleted. It now delegates the deletion of
// OpenFGA tuples to the openfga.PolicyReconciler.
func (f *openFGAFinalizer) Finalize(ctx context.Context, obj client.Object) (finalizer.Result, error) {
	log := logf.FromContext(ctx)
	policyBinding, ok := obj.(*iamdatumapiscomv1alpha1.PolicyBinding)
	if !ok {
		return finalizer.Result{}, fmt.Errorf("unexpected object type %T, expected PolicyBinding", obj)
	}

	log.Info("Finalizing PolicyBinding by calling openfga.PolicyReconciler.DeletePolicy", "policyBindingName", policyBinding.Name)

	policyReconciler := *f.policyReconciler
	policyReconciler.CompareTarget = subjectsPending(policyBinding)
	if err := policyReconciler.DeletePolicy(ctx, *policyBinding); err != nil {
		return finalizer.Result{}, fmt.Errorf("failed to delete OpenFGA policy during finalization: %w", err)
	}

	log.Info("Successfully finalized PolicyBinding (OpenFGA tuples deletion initiated)", "policyBindingName", policyBinding.Name)
	return finalizer.Result{}, nil
}

// enqueuePolicyBindingsForProtectedResourceChange is a handler that enqueues PolicyBinding reconcile requests when a
// ProtectedResource changes. This is because changes to a ProtectedResource (which defines resource types and their
// services) can affect the validity of PolicyBindings targeting those types.
func (r *PolicyBindingReconciler) enqueuePolicyBindingsForProtectedResourceChange(ctx context.Context, obj client.Object) []reconcile.Request {
	log := logf.FromContext(ctx)
	protectedResource, ok := obj.(*iamdatumapiscomv1alpha1.ProtectedResource)
	if !ok {
		log.Error(fmt.Errorf("unexpected object type in ProtectedResource handler: %T", obj), "cannot enqueue PolicyBindings")
		return []reconcile.Request{}
	}

	log.V(1).Info("ProtectedResource changed, enqueuing PolicyBindings for re-evaluation",
		"protectedResourceName", protectedResource.Name,
		"serviceRef", protectedResource.Spec.ServiceRef.Name,
		"kindDefined", protectedResource.Spec.Kind)

	policyBindings := &iamdatumapiscomv1alpha1.PolicyBindingList{}
	// A registration changes permissions on ancestors and Root as well as
	// on the registered type. Reconcile every binding so removed permissions
	// cannot remain in baked tuples on parent objects.
	var options []client.ListOption
	if !r.EnableSubresourceAuthorization {
		options = append(options, client.MatchingFields{openfga.TargetKindIndexField: fmt.Sprintf("%s/%s", protectedResource.Spec.ServiceRef.Name, protectedResource.Spec.Kind)})
	}
	if err := r.List(ctx, policyBindings, options...); err != nil {
		log.Error(err, "failed to list PolicyBindings for ProtectedResource change")
		return []reconcile.Request{}
	}

	requests := make([]reconcile.Request, 0, len(policyBindings.Items))
	for _, pb := range policyBindings.Items {
		requests = append(requests, reconcile.Request{
			NamespacedName: types.NamespacedName{
				Name:      pb.Name,
				Namespace: pb.Namespace,
			},
		})
		log.V(1).Info("Enqueuing PolicyBinding due to relevant ProtectedResource change",
			"policyBindingName", pb.Name, "policyBindingNamespace", pb.Namespace)
	}

	return requests
}

// enqueuePolicyBindingsForRoleChange is a handler that enqueues PolicyBinding reconcile requests when a Role changes.
// This is because changes to a Role (e.g., its permissions) can affect the authorization policy derived from
// PolicyBindings that reference that Role.
func (r *PolicyBindingReconciler) enqueuePolicyBindingsForRoleChange(ctx context.Context, obj client.Object) []reconcile.Request {
	log := logf.FromContext(ctx)
	changedRole, ok := obj.(*iamdatumapiscomv1alpha1.Role)
	if !ok {
		log.Error(fmt.Errorf("unexpected object type in Role handler: %T", obj), "cannot enqueue PolicyBindings for Role change")
		return []reconcile.Request{}
	}

	log.V(1).Info("Role changed, evaluating PolicyBindings for re-enqueue",
		"roleName", changedRole.Name,
		"roleNamespace", changedRole.Namespace)

	// A PolicyBinding's baked permission tuples derive from the effective
	// permissions of its bound Role, which include permissions inherited
	// transitively. So a binding must be re-evaluated not only when its bound
	// Role changes directly, but also when any Role it transitively inherits
	// changes. Compute the set of bound Roles affected by this change (the
	// changed Role plus every Role that inherits it).
	affectedRoles, err := rolesDependentOnRole(ctx, r.Client, client.ObjectKey{Namespace: changedRole.Namespace, Name: changedRole.Name})
	if err != nil {
		log.Error(err, "failed to compute Roles dependent on changed Role", "roleName", changedRole.Name, "roleNamespace", changedRole.Namespace)
		return []reconcile.Request{}
	}

	// Look up PolicyBindings bound to any of the affected Roles (the changed
	// Role plus every Role that transitively inherits it) via the roleRef
	// index, one query per affected Role. A binding can only match one
	// affected Role's key, so no de-duplication is needed across queries.
	requests := make([]reconcile.Request, 0)
	for boundRole := range affectedRoles {
		roleKey := openfga.RoleRefIndexKey(boundRole.Namespace, iamdatumapiscomv1alpha1.RoleReference{
			Name:      boundRole.Name,
			Namespace: boundRole.Namespace,
		})
		policyBindings := &iamdatumapiscomv1alpha1.PolicyBindingList{}
		if err := r.List(ctx, policyBindings, client.MatchingFields{
			openfga.RoleRefIndexField: roleKey,
		}); err != nil {
			log.Error(err, "failed to list PolicyBindings for Role change", "roleName", boundRole.Name, "roleNamespace", boundRole.Namespace)
			continue
		}

		for _, pb := range policyBindings.Items {
			requests = append(requests, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Name:      pb.Name,
					Namespace: pb.Namespace, // This is the PolicyBinding's namespace
				},
			})
			log.V(1).Info("Enqueuing PolicyBinding due to relevant Role change",
				"policyBindingName", pb.Name, "policyBindingNamespace", pb.Namespace,
				"boundRoleName", boundRole.Name, "boundRoleNamespace", boundRole.Namespace,
				"changedRoleName", changedRole.Name, "changedRoleNamespace", changedRole.Namespace)
		}
	}
	return requests
}

// SetupWithManager sets up the controller with the Manager. It configures watches for PolicyBinding resources and, if
// the RESTMapper is available, for changes to Service resources, which can affect PolicyBinding validation.
func (r *PolicyBindingReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Locks == nil {
		return errNoLocks
	}
	if r.RESTMapper == nil {
		r.RESTMapper = mgr.GetRESTMapper()
	}
	if r.Discovery == nil {
		discoveryClient, err := discovery.NewDiscoveryClientForConfigAndClient(mgr.GetConfig(), mgr.GetHTTPClient())
		if err != nil {
			return fmt.Errorf("create discovery client: %w", err)
		}
		r.Discovery = discoveryClient
	}

	if err := r.setupPolicyBindingIndexes(mgr); err != nil {
		return err
	}

	// Initialize finalizers
	r.Finalizers = finalizer.NewFinalizers()
	if err := r.Finalizers.Register(policyBindingFinalizerKey, &openFGAFinalizer{
		Client:           r.Client,
		fgaClient:        r.FgaClient,
		storeID:          r.StoreID,
		policyReconciler: r.policyReconciler(),
	}); err != nil {
		return fmt.Errorf("failed to register policy binding finalizer: %w", err)
	}

	controllerBuilder := ctrl.NewControllerManagedBy(mgr).
		For(&iamdatumapiscomv1alpha1.PolicyBinding{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Named("policybinding")

	// Watch for changes to ProtectedResource CRs and enqueue PolicyBindings that might be affected.
	controllerBuilder.Watches(
		&iamdatumapiscomv1alpha1.ProtectedResource{},
		handler.EnqueueRequestsFromMapFunc(r.enqueuePolicyBindingsForProtectedResourceChange),
		builder.WithPredicates(predicate.GenerationChangedPredicate{}),
	)

	// Watch Role changes, unfiltered: a status-only update (e.g. effective
	// permissions recomputed after an ancestor Role change) doesn't bump
	// generation, but still needs to re-trigger a bound PolicyBinding's
	// tuple re-bake.
	controllerBuilder.Watches(
		&iamdatumapiscomv1alpha1.Role{},
		handler.EnqueueRequestsFromMapFunc(r.enqueuePolicyBindingsForRoleChange),
	)

	return controllerBuilder.WithOptions(controller.Options{
		MaxConcurrentReconciles: r.policyBindingMaxConcurrentReconciles(),
		RateLimiter:             newJitteredRateLimiter[ctrl.Request](),
		UsePriorityQueue:        enablePriorityQueue(),
	}).Complete(r)
}

func (r *PolicyBindingReconciler) policyBindingMaxConcurrentReconciles() int {
	if r.MaxConcurrentReconciles > 0 {
		return r.MaxConcurrentReconciles
	}
	return defaultPolicyBindingMaxConcurrentReconciles
}

func (r *PolicyBindingReconciler) setupPolicyBindingIndexes(mgr ctrl.Manager) error {
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &iamdatumapiscomv1alpha1.PolicyBinding{}, openfga.TargetObjectIndexField, func(rawObj client.Object) []string {
		policyBinding, ok := rawObj.(*iamdatumapiscomv1alpha1.PolicyBinding)
		if !ok {
			return nil
		}
		key, err := openfga.TargetObjectFromResourceSelector(policyBinding.Spec.ResourceSelector)
		if err != nil {
			return nil
		}
		return []string{key}
	}); err != nil {
		return fmt.Errorf("index PolicyBinding target object: %w", err)
	}

	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &iamdatumapiscomv1alpha1.PolicyBinding{}, openfga.TargetKindIndexField, func(rawObj client.Object) []string {
		policyBinding, ok := rawObj.(*iamdatumapiscomv1alpha1.PolicyBinding)
		if !ok {
			return nil
		}
		key, err := openfga.TargetKindFromResourceSelector(policyBinding.Spec.ResourceSelector)
		if err != nil {
			return nil
		}
		return []string{key}
	}); err != nil {
		return fmt.Errorf("index PolicyBinding target kind: %w", err)
	}

	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &iamdatumapiscomv1alpha1.PolicyBinding{}, openfga.RoleRefIndexField, func(rawObj client.Object) []string {
		policyBinding, ok := rawObj.(*iamdatumapiscomv1alpha1.PolicyBinding)
		if !ok {
			return nil
		}
		return []string{openfga.RoleRefIndexKey(policyBinding.Namespace, policyBinding.Spec.RoleRef)}
	}); err != nil {
		return fmt.Errorf("index PolicyBinding roleRef: %w", err)
	}

	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &iamdatumapiscomv1alpha1.ProtectedResource{}, protectedResourceServiceKindIndexField, func(rawObj client.Object) []string {
		protectedResource, ok := rawObj.(*iamdatumapiscomv1alpha1.ProtectedResource)
		if !ok {
			return nil
		}
		if protectedResource.Spec.ServiceRef.Name == "" || protectedResource.Spec.Kind == "" {
			return nil
		}
		return []string{protectedResource.Spec.ServiceRef.Name + "/" + protectedResource.Spec.Kind}
	}); err != nil {
		return fmt.Errorf("index ProtectedResource service/kind: %w", err)
	}

	return nil
}
