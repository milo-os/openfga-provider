package openfga

import (
	"context"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	iamdatumapiscomv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

type targetGrants struct {
	tuples         map[string]struct{}
	undecidedUsers map[string]struct{}
	deferredUsers  map[string]struct{}
}

func (g targetGrants) add(tuples []*openfgav1.TupleKey) {
	for _, t := range tuples {
		g.tuples[tupleName(t)] = struct{}{}
	}
}

func (r *PolicyReconciler) compareTarget(ctx context.Context, binding iamdatumapiscomv1alpha1.PolicyBinding, includeOwn bool) error {
	if !r.CompareTarget {
		return nil
	}
	targetObject, err := r.getTargetObjectFromResourceSelector(binding.Spec.ResourceSelector)
	if err != nil {
		return fmt.Errorf("failed to get target object from resource selector: %w", err)
	}
	stored, err := getTupleKeys(ctx, r.StoreID, r.Client, &openfgav1.ReadRequestTupleKey{Object: targetObject})
	if err != nil {
		return fmt.Errorf("failed to read the target's tuples: %w", err)
	}
	granted, err := r.grantsOnTarget(ctx, binding, targetObject, includeOwn)
	if err != nil {
		return err
	}

	outdated := make([]*openfgav1.TupleKey, 0, len(stored))
	undecided := 0
	for _, t := range stored {
		if !isGrant(t) {
			continue
		}
		if _, ok := granted.tuples[tupleName(t)]; ok {
			continue
		}
		if _, ok := granted.undecidedUsers[t.GetUser()]; ok {
			undecided++
			continue
		}
		if _, ok := granted.deferredUsers[t.GetUser()]; ok {
			continue
		}
		outdated = append(outdated, t)
	}
	if err := r.removeCompared(ctx, binding.Spec.ResourceSelector, targetObject, outdated); err != nil {
		return err
	}
	if undecided > 0 {
		return fmt.Errorf("kept %d permissions on the target until the roles of its other bindings are ready", undecided)
	}
	return nil
}

func (r *PolicyReconciler) grantsOnTarget(ctx context.Context, binding iamdatumapiscomv1alpha1.PolicyBinding, targetObject string, includeOwn bool) (targetGrants, error) {
	granted := targetGrants{tuples: map[string]struct{}{}, undecidedUsers: map[string]struct{}{}, deferredUsers: map[string]struct{}{}}
	validPerms, err := r.getHierarchicalPermissionsForSelector(ctx, binding.Spec.ResourceSelector)
	if err != nil {
		return granted, fmt.Errorf("failed to compute hierarchical permissions: %w", err)
	}
	if includeOwn {
		if err := r.addGrants(ctx, binding, targetObject, validPerms, granted, granted.undecidedUsers); err != nil {
			return granted, err
		}
	}
	var bindings iamdatumapiscomv1alpha1.PolicyBindingList
	if err := r.K8sClient.List(ctx, &bindings, client.MatchingFields{TargetObjectIndexField: targetObject}); err != nil {
		return granted, fmt.Errorf("failed to list the target's PolicyBindings: %w", err)
	}
	usersWithoutARole := granted.undecidedUsers
	if !includeOwn {
		usersWithoutARole = granted.deferredUsers
	}
	targetProblem := r.targetProblems()
	for _, other := range bindings.Items {
		isSelf := other.Namespace == binding.Namespace && other.Name == binding.Name
		if isSelf || other.DeletionTimestamp != nil || other.Spec.RoleRef.Namespace == "" {
			continue
		}
		other.Spec.Subjects, err = r.validSubjects(ctx, other)
		if err != nil {
			return granted, fmt.Errorf("failed to validate subjects of binding %s/%s: %w", other.Namespace, other.Name, err)
		}
		if len(other.Spec.Subjects) == 0 {
			continue
		}
		problem, err := targetProblem(ctx, other)
		if err != nil {
			return granted, fmt.Errorf("failed to validate target of binding %s/%s: %w", other.Namespace, other.Name, err)
		}
		if problem != "" {
			continue
		}
		if err := r.addGrants(ctx, other, targetObject, validPerms, granted, usersWithoutARole); err != nil {
			return granted, err
		}
	}
	return granted, nil
}

func (r *PolicyReconciler) addGrants(ctx context.Context, binding iamdatumapiscomv1alpha1.PolicyBinding, targetObject string, validPerms map[string]struct{}, granted targetGrants, usersWithoutARole map[string]struct{}) error {
	role, err := r.fetchRole(ctx, binding)
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("failed to fetch role for binding %s/%s: %w", binding.Namespace, binding.Name, err)
	}
	if err != nil {
		return addUsers(binding, usersWithoutARole)
	}
	if !roleReady(role) {
		if err := addUsers(binding, granted.undecidedUsers); err != nil {
			return err
		}
	}
	tuples, err := r.buildPermissionTuples(binding, role, targetObject, validPerms)
	if err != nil {
		return fmt.Errorf("failed to build permission tuples for binding %s/%s: %w", binding.Namespace, binding.Name, err)
	}
	granted.add(tuples)
	return nil
}

func addUsers(binding iamdatumapiscomv1alpha1.PolicyBinding, users map[string]struct{}) error {
	for _, subject := range binding.Spec.Subjects {
		user, err := getTupleUser(subject)
		if err != nil {
			return fmt.Errorf("failed to identify a subject of binding %s/%s: %w", binding.Namespace, binding.Name, err)
		}
		users[user] = struct{}{}
	}
	return nil
}

func roleReady(role *iamdatumapiscomv1alpha1.Role) bool {
	return role.Status.ObservedGeneration == role.Generation &&
		!meta.IsStatusConditionTrue(role.Status.Conditions, "Degraded")
}

func (r *PolicyReconciler) validSubjects(ctx context.Context, binding iamdatumapiscomv1alpha1.PolicyBinding) ([]iamdatumapiscomv1alpha1.Subject, error) {
	var valid []iamdatumapiscomv1alpha1.Subject
	for _, subject := range binding.Spec.Subjects {
		one := binding
		one.Spec.Subjects = []iamdatumapiscomv1alpha1.Subject{subject}
		mismatch, err := r.subjectMismatch(ctx, one)
		if err != nil {
			return nil, err
		}
		if mismatch == "" {
			valid = append(valid, subject)
		}
	}
	return valid, nil
}

func (r *PolicyReconciler) removeCompared(ctx context.Context, selector iamdatumapiscomv1alpha1.ResourceSelector, targetObject string, tuples []*openfgav1.TupleKey) error {
	targetKind, _, _ := strings.Cut(targetObject, ":")
	target := []any{"targetKind", targetKind}
	if selector.ResourceRef != nil {
		target = append(target, "targetUID", selector.ResourceRef.UID)
	} else {
		target = append(target, "target", targetObject)
	}
	log := logf.FromContext(ctx).WithValues(target...)
	subjectUIDs := map[string]string{}
	for start := 0; start < len(tuples); start += MaxTuplesPerWrite {
		batch := tuples[start:min(start+MaxTuplesPerWrite, len(tuples))]
		if err := DeleteTuples(ctx, r.Client, r.StoreID, ModelIDFrom(r.ModelIDProvider), batch); err != nil {
			return err
		}
		comparedTuplesRemoved.WithLabelValues(targetKind).Add(float64(len(batch)))
		for _, t := range batch {
			uid, ok := subjectUIDs[t.GetUser()]
			if !ok {
				uid = r.subjectUID(ctx, t.GetUser())
				subjectUIDs[t.GetUser()] = uid
			}
			log.Info("Removed a permission that no binding on the target grants", "relation", t.GetRelation(), "subjectUID", uid)
		}
	}
	return nil
}

var uidPattern = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func (r *PolicyReconciler) subjectUID(ctx context.Context, tupleUser string) string {
	if group, ok := strings.CutPrefix(tupleUser, TypeInternalUserGroup+":"); ok {
		return strings.TrimSuffix(group, "#"+RelationMember)
	}
	id := strings.TrimPrefix(tupleUser, TypeInternalUser+":")
	user := &iamdatumapiscomv1alpha1.User{}
	if err := r.K8sClient.Get(ctx, client.ObjectKey{Name: id}, user); err == nil {
		return string(user.GetUID())
	}
	if uidPattern.MatchString(id) {
		return id
	}
	return "unknown"
}

func isGrant(t *openfgav1.TupleKey) bool {
	hash, err := hex.DecodeString(t.GetRelation())
	if err != nil || len(hash) != 4 {
		return false
	}
	return strings.HasPrefix(t.GetUser(), TypeInternalUser+":") ||
		strings.HasPrefix(t.GetUser(), TypeInternalUserGroup+":") && strings.HasSuffix(t.GetUser(), "#"+RelationMember)
}

func tupleName(t *openfgav1.TupleKey) string {
	return t.GetUser() + "|" + t.GetRelation() + "|" + t.GetObject()
}
