package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/go-logr/logr/funcr"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"go.miloapis.com/auth-provider-openfga/internal/openfga"
	iamdatumapiscomv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
)

const (
	alice = "alice"
	bob   = "bob"
	carol = "carol"
	devs  = "devs"
)

func userSubject(name string) iamdatumapiscomv1alpha1.Subject {
	return iamdatumapiscomv1alpha1.Subject{Kind: "User", Name: name, UID: "uid-" + name}
}

func groupSubject(name string) iamdatumapiscomv1alpha1.Subject {
	return iamdatumapiscomv1alpha1.Subject{Kind: "Group", Name: name, Namespace: bindingNS, UID: "uid-" + name}
}

func subjectsWorld(t *testing.T, subresources bool) *gateWorld {
	t.Helper()
	w := identityWorld(t, subresources, interceptor.Funcs{})
	mapper, ok := w.binding.RESTMapper.(*meta.DefaultRESTMapper)
	require.True(t, ok)
	mapper.Add(iamdatumapiscomv1alpha1.SchemeGroupVersion.WithKind("Group"), meta.RESTScopeNamespace)
	for _, name := range []string{bob, carol} {
		w.create(t, &iamdatumapiscomv1alpha1.User{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("uid-" + name)}})
	}
	w.create(t, &iamdatumapiscomv1alpha1.Group{ObjectMeta: metav1.ObjectMeta{Name: devs, Namespace: bindingNS, UID: "uid-" + devs}})
	require.NoError(t, w.client.Delete(context.Background(), namedBinding(bindingName, "")))
	require.NoError(t, w.settle(bindingName))
	return w
}

func bindingFor(name, role string, subjects ...iamdatumapiscomv1alpha1.Subject) *iamdatumapiscomv1alpha1.PolicyBinding {
	pb := namedBinding(name, targetUID)
	pb.Generation = 1
	pb.Spec.RoleRef.Name = role
	pb.Spec.Subjects = subjects
	return pb
}

func (w *gateWorld) get(t *testing.T, name string) *iamdatumapiscomv1alpha1.PolicyBinding {
	t.Helper()
	pb := &iamdatumapiscomv1alpha1.PolicyBinding{}
	require.NoError(t, w.client.Get(context.Background(), types.NamespacedName{Name: name, Namespace: bindingNS}, pb))
	return pb
}

func (w *gateWorld) edit(t *testing.T, name string, subjects ...iamdatumapiscomv1alpha1.Subject) {
	t.Helper()
	pb := w.get(t, name)
	pb.Generation++
	pb.Spec.Subjects = subjects
	require.NoError(t, w.client.Update(context.Background(), pb))
}

func (w *gateWorld) deleteEdited(t *testing.T, name string) error {
	t.Helper()
	pb := w.get(t, name)
	pb.Generation++
	require.NoError(t, w.client.Update(context.Background(), pb))
	return w.deleteBinding(t, name)
}

func grantKey(user, perm, object string) *openfgav1.TupleKey {
	return &openfgav1.TupleKey{User: user, Relation: openfga.HashPermission(perm), Object: object}
}

func userRef(name string) string  { return openfga.TypeInternalUser + ":" + name }
func groupRef(name string) string { return openfga.TypeInternalUserGroup + ":uid-" + name + "#member" }

func (w *gateWorld) holds(user, perm string) bool {
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	want := grantKey(user, perm, w.object)
	for _, have := range w.store.tuples {
		if have.User == want.User && have.Relation == want.Relation && have.Object == want.Object {
			return true
		}
	}
	return false
}

func (w *gateWorld) pending(t *testing.T, name string) bool {
	t.Helper()
	return meta.IsStatusConditionTrue(w.get(t, name).Status.Conditions, conditionTypeSubjectsPending)
}

func TestEditedSubjectsMatchStoredGrants(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := subjectsWorld(t, subresources)
		w.create(t, bindingFor("b", "viewer", userSubject(alice), userSubject(bob)))
		require.NoError(t, w.settle("b"))
		require.True(t, w.holds(userRef(bob), viewerPerm))

		w.edit(t, "b", userSubject(alice))
		require.NoError(t, w.settle("b"))

		require.True(t, w.holds(userRef(alice), viewerPerm))
		require.False(t, w.holds(userRef(bob), viewerPerm))
		require.False(t, w.pending(t, "b"))
	})
}

func TestDeleteFollowsTheLatestSubjects(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		for _, settled := range []bool{false, true} {
			w := subjectsWorld(t, subresources)
			w.create(t, bindingFor("b", "viewer", userSubject(alice), userSubject(bob)))
			require.NoError(t, w.settle("b"))
			w.edit(t, "b", userSubject(alice))
			if settled {
				require.NoError(t, w.settle("b"))
				w.store.put(grantKey(userRef(bob), viewerPerm, w.object))
			}

			require.NoError(t, w.deleteEdited(t, "b"))

			require.False(t, w.holds(userRef(alice), viewerPerm))
			require.False(t, w.holds(userRef(bob), viewerPerm))
		}
	})
}

func TestEditKeepsWhatASecondBindingGrants(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := subjectsWorld(t, subresources)
		w.create(t,
			bindingFor("b", secondRole, userSubject(alice), userSubject(bob)),
			bindingFor("second", "viewer", userSubject(bob)),
			bindingFor("third", "viewer", groupSubject(devs)))
		for _, name := range []string{"b", "second", "third"} {
			require.NoError(t, w.settle(name))
		}

		w.edit(t, "b", userSubject(alice))
		require.NoError(t, w.settle("b"))

		require.True(t, w.holds(userRef(alice), secondPerm))
		require.True(t, w.holds(userRef(bob), viewerPerm))
		require.False(t, w.holds(userRef(bob), secondPerm))
		require.True(t, w.holds(groupRef(devs), viewerPerm))
	})
}

func TestGroupSwappedForAUser(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := subjectsWorld(t, subresources)
		w.create(t, bindingFor("b", "viewer", groupSubject(devs)))
		require.NoError(t, w.settle("b"))
		require.True(t, w.holds(groupRef(devs), viewerPerm))

		w.edit(t, "b", userSubject(carol))
		require.NoError(t, w.settle("b"))

		require.False(t, w.holds(groupRef(devs), viewerPerm))
		require.True(t, w.holds(userRef(carol), viewerPerm))
	})
}

func TestEditLeavesOtherWritersTuples(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := subjectsWorld(t, subresources)
		w.create(t, bindingFor("b", "viewer", userSubject(alice), userSubject(bob)))
		require.NoError(t, w.settle("b"))
		others := []*openfgav1.TupleKey{
			{User: openfga.ObjectName(resourceManagerGroup, organizationKind, "org-a"), Relation: RelationName, Object: w.object},
			{User: userRef(bob), Relation: openfga.RelationMember, Object: w.object},
			grantKey(userRef(bob), viewerPerm, w.object+"-2"),
		}
		for _, other := range others {
			w.store.put(other)
		}

		w.edit(t, "b", userSubject(alice))
		require.NoError(t, w.settle("b"))

		require.False(t, w.holds(userRef(bob), viewerPerm))
		for _, other := range others {
			require.Contains(t, w.store.tuples, other)
		}
	})
}

type flakyStore struct {
	*fgaTupleStore
	readErr, writeErr error
}

func (s *flakyStore) Read(ctx context.Context, in *openfgav1.ReadRequest, opts ...grpc.CallOption) (*openfgav1.ReadResponse, error) {
	if s.readErr != nil {
		return nil, s.readErr
	}
	return s.fgaTupleStore.Read(ctx, in, opts...)
}

func (s *flakyStore) Write(ctx context.Context, in *openfgav1.WriteRequest, opts ...grpc.CallOption) (*openfgav1.WriteResponse, error) {
	if s.writeErr != nil {
		return nil, s.writeErr
	}
	return s.fgaTupleStore.Write(ctx, in, opts...)
}

func TestEditDuringAStoreOutageAndRestart(t *testing.T) {
	down := errors.New("store unavailable")
	inBothModes(t, func(t *testing.T, subresources bool) {
		for name, outage := range map[string]*flakyStore{"reads": {readErr: down}, "writes": {writeErr: down}} {
			w := subjectsWorld(t, subresources)
			w.create(t, bindingFor("b", "viewer", userSubject(alice), userSubject(bob)))
			require.NoError(t, w.settle("b"))
			w.edit(t, "b", userSubject(alice))

			outage.fgaTupleStore = w.store
			w.binding.FgaClient = outage
			require.Error(t, w.settle("b"), name)
			require.Error(t, w.settle("b"), name)
			require.True(t, w.holds(userRef(alice), viewerPerm))
			require.True(t, w.pending(t, "b"))
			require.Equal(t, w.get(t, "b").Generation, w.get(t, "b").Status.ObservedGeneration)

			restarted := &PolicyBindingReconciler{Client: w.client, Scheme: w.binding.Scheme, RESTMapper: w.binding.RESTMapper, FgaClient: w.store,
				StoreID: testStoreID, Finalizers: w.binding.Finalizers, Locks: NewObjectLocks(0), EnableSubresourceAuthorization: subresources}
			w.binding = restarted
			require.NoError(t, w.settle("b"))

			require.True(t, w.holds(userRef(alice), viewerPerm))
			require.False(t, w.holds(userRef(bob), viewerPerm))
			require.False(t, w.pending(t, "b"))
		}
	})
}

func TestEditWaitsWhenAnotherBindingCannotBeRead(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := subjectsWorld(t, subresources)
		w.create(t, bindingFor("b", "viewer", userSubject(alice), userSubject(bob)), bindingFor("second", "viewer", userSubject(bob)))
		require.NoError(t, w.settle("b"))
		w.edit(t, "b", userSubject(alice))

		live := w.binding.Client
		w.binding.Client = interceptor.NewClient(live.(client.WithWatch), interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*iamdatumapiscomv1alpha1.User); ok && key.Name == bob {
					return errors.New("unavailable")
				}
				return c.Get(ctx, key, obj, opts...)
			},
		})
		require.Error(t, w.settle("b"))
		require.True(t, w.holds(userRef(bob), viewerPerm))

		w.binding.Client = live
		require.NoError(t, w.settle("b"))
		require.True(t, w.holds(userRef(bob), viewerPerm))
	})
}

func TestEditRemovesGrantsWhileTheTargetDrains(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := subjectsWorld(t, subresources)
		w.create(t, bindingFor("b", "viewer", userSubject(alice), userSubject(bob)))
		require.NoError(t, w.settle("b"))
		w.edit(t, "b", userSubject(alice), userSubject(carol))
		w.startDeletion(t)

		require.NoError(t, w.settle("b"))

		require.True(t, w.holds(userRef(alice), viewerPerm))
		require.False(t, w.holds(userRef(bob), viewerPerm))
		require.False(t, w.holds(userRef(carol), viewerPerm))
	})
}

func (w *gateWorld) setRole(t *testing.T, name string, change func(*iamdatumapiscomv1alpha1.Role)) {
	t.Helper()
	role := &iamdatumapiscomv1alpha1.Role{}
	require.NoError(t, w.client.Get(context.Background(), types.NamespacedName{Name: name, Namespace: bindingNS}, role))
	change(role)
	require.NoError(t, w.client.Update(context.Background(), role))
}

func permitting(perms ...string) func(*iamdatumapiscomv1alpha1.Role) {
	return func(role *iamdatumapiscomv1alpha1.Role) { role.Spec.IncludedPermissions = perms }
}

func TestBindingWithAnInvalidSubjectAddsNothing(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		for _, invalid := range []iamdatumapiscomv1alpha1.Subject{
			{Kind: "User", Name: "nobody", UID: "uid-nobody"},
			{Kind: "User", Name: carol, UID: "uid-earlier"},
		} {
			w := subjectsWorld(t, subresources)
			w.create(t, bindingFor("b", "viewer", userSubject(alice), userSubject(bob), invalid))
			require.NoError(t, w.settle("b"))
			require.Empty(t, w.store.tuples)

			w.edit(t, "b", userSubject(alice), invalid)
			require.NoError(t, w.settle("b"))
			require.Empty(t, w.store.tuples)
			require.Equal(t, "SubjectValidationFailed", meta.FindStatusCondition(w.get(t, "b").Status.Conditions, "Ready").Reason)

			w.edit(t, "b", userSubject(alice))
			require.NoError(t, w.settle("b"))
			require.True(t, w.holds(userRef(alice), viewerPerm))
		}
	})
}

func TestBindingWithAnInvalidSubjectFollowsRemovals(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := subjectsWorld(t, subresources)
		w.create(t, bindingFor("b", secondRole, userSubject(alice), userSubject(bob), userSubject(carol)))
		require.NoError(t, w.settle("b"))
		require.NoError(t, w.client.Delete(context.Background(), &iamdatumapiscomv1alpha1.User{ObjectMeta: metav1.ObjectMeta{Name: carol}}))

		w.setRole(t, secondRole, permitting(viewerPerm))
		require.NoError(t, w.settle("b"))
		require.True(t, w.holds(userRef(alice), viewerPerm))
		require.False(t, w.holds(userRef(alice), secondPerm))

		w.setRole(t, secondRole, permitting(viewerPerm, secondPerm))
		require.NoError(t, w.settle("b"))
		require.False(t, w.holds(userRef(alice), secondPerm))

		w.edit(t, "b", userSubject(alice), userSubject(carol))
		require.NoError(t, w.settle("b"))
		require.True(t, w.holds(userRef(alice), viewerPerm))
		require.False(t, w.holds(userRef(bob), viewerPerm))
		require.False(t, w.pending(t, "b"))
	})
}

func TestEditKeepsGrantsOfABindingWithAnInvalidSubject(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := subjectsWorld(t, subresources)
		w.create(t, bindingFor("b", "viewer", userSubject(alice), groupSubject(devs)), bindingFor("second", secondRole, userSubject(bob), userSubject(carol)))
		require.NoError(t, w.settle("b"))
		require.NoError(t, w.settle("second"))
		require.NoError(t, w.client.Delete(context.Background(), &iamdatumapiscomv1alpha1.User{ObjectMeta: metav1.ObjectMeta{Name: carol}}))

		w.edit(t, "b", userSubject(alice))
		require.NoError(t, w.settle("b"))

		require.False(t, w.holds(groupRef(devs), viewerPerm))
		require.True(t, w.holds(userRef(bob), secondPerm))
	})
}

func TestEditWaitsForTheRolesOfOtherBindings(t *testing.T) {
	inherited := iamdatumapiscomv1alpha1.ScopedRoleReference{Name: "base", Namespace: bindingNS}
	inBothModes(t, func(t *testing.T, subresources bool) {
		for name, unready := range map[string]func(*testing.T, *gateWorld){
			"missing": func(t *testing.T, w *gateWorld) {
				require.NoError(t, w.client.Delete(context.Background(), &iamdatumapiscomv1alpha1.Role{ObjectMeta: metav1.ObjectMeta{Name: secondRole, Namespace: bindingNS}}))
			},
			"not reconciled": func(t *testing.T, w *gateWorld) {
				w.setRole(t, secondRole, func(role *iamdatumapiscomv1alpha1.Role) {
					role.Generation, role.Spec.IncludedPermissions, role.Spec.InheritedRoles = 1, nil, []iamdatumapiscomv1alpha1.ScopedRoleReference{inherited}
				})
			},
			"degraded": func(t *testing.T, w *gateWorld) {
				w.setRole(t, secondRole, func(role *iamdatumapiscomv1alpha1.Role) {
					role.Spec.IncludedPermissions = []string{viewerPerm}
					meta.SetStatusCondition(&role.Status.Conditions, metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: "UnresolvedInheritedRoles"})
				})
			},
		} {
			t.Run(name, func(t *testing.T) {
				w := subjectsWorld(t, subresources)
				w.create(t, bindingFor("b", "viewer", userSubject(alice), groupSubject(devs)), bindingFor("second", secondRole, userSubject(bob)))
				require.NoError(t, w.settle("b"))
				require.NoError(t, w.settle("second"))
				w.edit(t, "b", userSubject(alice))
				unready(t, w)

				require.Error(t, w.settle("b"))
				require.True(t, w.pending(t, "b"))
				require.True(t, w.holds(userRef(alice), viewerPerm))
				require.True(t, w.holds(userRef(bob), secondPerm))
				require.False(t, w.holds(groupRef(devs), viewerPerm))

				_ = w.client.Delete(context.Background(), &iamdatumapiscomv1alpha1.Role{ObjectMeta: metav1.ObjectMeta{Name: secondRole, Namespace: bindingNS}})
				w.create(t, &iamdatumapiscomv1alpha1.Role{ObjectMeta: metav1.ObjectMeta{Name: secondRole, Namespace: bindingNS},
					Spec: iamdatumapiscomv1alpha1.RoleSpec{IncludedPermissions: []string{viewerPerm, secondPerm}}})
				require.NoError(t, w.settle("b"))
				require.False(t, w.pending(t, "b"))
				require.True(t, w.holds(userRef(bob), secondPerm))
			})
		}
	})
}

func TestDeleteCompletesBesideABindingWhoseRoleIsNotReady(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		for name, unready := range map[string]func(*testing.T, *gateWorld){
			"missing": func(t *testing.T, w *gateWorld) {
				require.NoError(t, w.client.Delete(context.Background(), &iamdatumapiscomv1alpha1.Role{ObjectMeta: metav1.ObjectMeta{Name: secondRole, Namespace: bindingNS}}))
			},
			"not reconciled": func(t *testing.T, w *gateWorld) {
				w.setRole(t, secondRole, func(role *iamdatumapiscomv1alpha1.Role) { role.Generation = 1 })
			},
			"degraded": func(t *testing.T, w *gateWorld) {
				w.setRole(t, secondRole, func(role *iamdatumapiscomv1alpha1.Role) {
					meta.SetStatusCondition(&role.Status.Conditions, metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: "UnresolvedInheritedRoles"})
				})
			},
		} {
			t.Run(name, func(t *testing.T) {
				w := subjectsWorld(t, subresources)
				w.create(t, bindingFor("b", "viewer", userSubject(alice), groupSubject(devs)), bindingFor("second", secondRole, userSubject(bob)))
				require.NoError(t, w.settle("b"))
				require.NoError(t, w.settle("second"))
				w.edit(t, "b", userSubject(alice))
				unready(t, w)

				require.NoError(t, w.deleteEdited(t, "b"))

				require.True(t, apierrors.IsNotFound(w.client.Get(context.Background(), types.NamespacedName{Name: "b", Namespace: bindingNS}, &iamdatumapiscomv1alpha1.PolicyBinding{})))
				require.False(t, w.holds(userRef(alice), viewerPerm))
				require.False(t, w.holds(groupRef(devs), viewerPerm))
				require.True(t, w.holds(userRef(bob), viewerPerm))
				require.True(t, w.holds(userRef(bob), secondPerm))
			})
		}
	})
}

func TestDeleteKeepsWhatAValidSubjectOfAnotherBindingHas(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		for _, edited := range []bool{false, true} {
			w := subjectsWorld(t, subresources)
			w.create(t, bindingFor("b", "viewer", userSubject(alice), userSubject(bob)), bindingFor("second", secondRole, userSubject(bob), userSubject(carol)))
			require.NoError(t, w.settle("b"))
			require.NoError(t, w.client.Delete(context.Background(), &iamdatumapiscomv1alpha1.User{ObjectMeta: metav1.ObjectMeta{Name: carol}}))
			require.NoError(t, w.settle("second"))
			require.False(t, w.holds(userRef(bob), secondPerm))

			remove := w.deleteBinding
			if edited {
				w.edit(t, "b", userSubject(bob))
				remove = w.deleteEdited
			}
			require.NoError(t, remove(t, "b"))

			require.False(t, w.holds(userRef(alice), viewerPerm))
			require.True(t, w.holds(userRef(bob), viewerPerm))
			require.False(t, w.holds(userRef(bob), secondPerm))
			require.False(t, w.holds(userRef(carol), viewerPerm))
		}
	})
}

func TestEditSettlesAfterADeletedRolesOwnBinding(t *testing.T) {
	w := subjectsWorld(t, true)
	w.create(t, bindingFor("b", "viewer", userSubject(alice), groupSubject(devs)), bindingFor("second", secondRole, userSubject(bob)))
	require.NoError(t, w.settle("b"))
	require.NoError(t, w.settle("second"))
	w.edit(t, "b", userSubject(alice))
	require.NoError(t, w.client.Delete(context.Background(), &iamdatumapiscomv1alpha1.Role{ObjectMeta: metav1.ObjectMeta{Name: secondRole, Namespace: bindingNS}}))
	require.Error(t, w.settle("b"))

	require.Error(t, w.settle("second"))
	require.False(t, w.holds(userRef(bob), secondPerm))
	require.NoError(t, w.settle("b"))
	require.False(t, w.pending(t, "b"))
}

func TestEditWaitsWhenARoleCannotBeRead(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := subjectsWorld(t, subresources)
		w.create(t, bindingFor("b", "viewer", userSubject(alice), groupSubject(devs)), bindingFor("second", secondRole, userSubject(bob)))
		require.NoError(t, w.settle("b"))
		require.NoError(t, w.settle("second"))
		w.edit(t, "b", userSubject(alice))
		live := w.binding.Client
		w.binding.Client = interceptor.NewClient(live.(client.WithWatch), interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*iamdatumapiscomv1alpha1.Role); ok && key.Name == secondRole {
					return errors.New("unavailable")
				}
				return c.Get(ctx, key, obj, opts...)
			},
		})

		require.Error(t, w.settle("b"))
		require.True(t, w.holds(userRef(bob), secondPerm))
		require.True(t, w.holds(groupRef(devs), viewerPerm))

		w.binding.Client = live
		require.NoError(t, w.settle("b"))
		require.True(t, w.holds(userRef(bob), secondPerm))
		require.False(t, w.holds(groupRef(devs), viewerPerm))
	})
}

func removedTuples(t *testing.T) float64 {
	t.Helper()
	families, err := ctrlmetrics.Registry.Gather()
	require.NoError(t, err)
	total := 0.0
	for _, family := range families {
		if family.GetName() == "openfga_target_comparison_removed_tuples_total" {
			for _, metric := range family.GetMetric() {
				total += metric.GetCounter().GetValue()
			}
		}
	}
	return total
}

func TestComparisonRecordsEachRemovedTupleByUID(t *testing.T) {
	const machine = "0a1b2c3d-0000-4000-8000-000000000001"
	w := subjectsWorld(t, true)
	w.create(t, bindingFor("b", "viewer", userSubject(alice), userSubject(bob), groupSubject(devs)))
	require.NoError(t, w.settle("b"))
	w.store.put(grantKey(userRef(machine), viewerPerm, w.object))
	w.store.put(grantKey(userRef("dave@example.com"), viewerPerm, w.object))
	w.edit(t, "b", userSubject(alice))
	var lines []string
	logger := funcr.New(func(_, args string) {
		if strings.Contains(args, "Removed a permission") {
			lines = append(lines, args)
		}
	}, funcr.Options{})
	before := removedTuples(t)

	_, err := w.binding.Reconcile(logf.IntoContext(context.Background(), logger), ctrl.Request{NamespacedName: types.NamespacedName{Name: "b", Namespace: bindingNS}})
	require.NoError(t, err)

	require.Equal(t, 4.0, removedTuples(t)-before)
	require.Len(t, lines, 4)
	all := strings.Join(lines, "\n")
	for _, uid := range []string{"uid-" + bob, "uid-" + devs, machine, "unknown"} {
		require.Contains(t, all, fmt.Sprintf("%q=%q", "subjectUID", uid))
	}
	for _, line := range lines {
		require.Contains(t, line, targetUID)
		require.Contains(t, line, openfga.HashPermission(viewerPerm))
		require.NotContains(t, line, "dave")
		require.NotContains(t, line, "InternalUser:")
	}
}

func TestTargetComparisonStartsWithAnEdit(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := subjectsWorld(t, subresources)
		w.create(t, bindingFor("b", "viewer", userSubject(alice)))
		require.NoError(t, w.settle("b"))
		pb := w.get(t, "b")
		pb.Generation = 4
		require.NoError(t, w.client.Update(context.Background(), pb))
		pb = w.get(t, "b")
		pb.Status.ObservedGeneration = 4
		require.NoError(t, w.client.Status().Update(context.Background(), pb))
		w.store.put(grantKey(userRef(bob), viewerPerm, w.object))

		require.NoError(t, w.settle("b"))
		require.True(t, w.holds(userRef(bob), viewerPerm))

		w.edit(t, "b", userSubject(alice), userSubject(carol))
		require.NoError(t, w.settle("b"))
		require.False(t, w.holds(userRef(bob), viewerPerm))
		require.True(t, w.holds(userRef(carol), viewerPerm))
	})
}

func TestMassResyncOfEditedBindings(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := subjectsWorld(t, subresources)
		const users, bindings = 60, 40
		name := func(i int) string { return fmt.Sprintf("u-%d", i%users) }
		for i := range users {
			w.create(t, &iamdatumapiscomv1alpha1.User{ObjectMeta: metav1.ObjectMeta{Name: name(i), UID: types.UID("uid-" + name(i))}})
		}
		resync := func() {
			var wg sync.WaitGroup
			slots := make(chan struct{}, defaultPolicyBindingMaxConcurrentReconciles)
			for i := range bindings {
				wg.Add(1)
				slots <- struct{}{}
				go func() {
					defer wg.Done()
					defer func() { <-slots }()
					if err := w.settle(fmt.Sprintf("b-%d", i)); err != nil {
						t.Errorf("b-%d: %v", i, err)
					}
				}()
			}
			wg.Wait()
		}
		for i := range bindings {
			w.create(t, bindingFor(fmt.Sprintf("b-%d", i), "viewer", userSubject(name(i)), userSubject(name(i+1)), userSubject(name(i+20))))
		}
		resync()
		want := map[string]bool{}
		for i := range bindings {
			w.edit(t, fmt.Sprintf("b-%d", i), userSubject(name(i)), userSubject(name(i+1)))
			want[name(i)], want[name(i+1)] = true, true
		}

		resync()

		for i := range users {
			require.Equal(t, want[name(i)], w.holds(userRef(name(i)), viewerPerm), name(i))
		}
	})
}
