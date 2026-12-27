package controller

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/finalizer"

	"go.miloapis.com/auth-provider-openfga/internal/openfga"
	iamdatumapiscomv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	resourcemanagerv1alpha1 "go.miloapis.com/milo/pkg/apis/resourcemanager/v1alpha1"
)

const (
	otherUID   = "uid-other"
	secondPerm = "resourcemanager.miloapis.com/projects.update"
	secondRole = "editor"
)

func identityWorld(t *testing.T, subresources bool, funcs interceptor.Funcs) *gateWorld {
	t.Helper()
	w := newGateWorld(t, projectKind, gateProject(resourceOwnerHierarchyFinalizer), funcs)
	registrations := &iamdatumapiscomv1alpha1.ProtectedResourceList{}
	require.NoError(t, w.client.List(context.Background(), registrations))
	for i := range registrations.Items {
		if pr := &registrations.Items[i]; pr.Spec.Kind == projectKind {
			pr.Spec.Plural, pr.Spec.Permissions = "projects", []string{"get", "update"}
			require.NoError(t, w.client.Update(context.Background(), pr))
		}
	}
	w.create(t, &iamdatumapiscomv1alpha1.Role{ObjectMeta: metav1.ObjectMeta{Name: secondRole, Namespace: bindingNS},
		Spec: iamdatumapiscomv1alpha1.RoleSpec{IncludedPermissions: []string{viewerPerm, secondPerm}}})
	w.binding.EnableSubresourceAuthorization = subresources
	w.binding.Finalizers = finalizer.NewFinalizers()
	require.NoError(t, w.binding.Finalizers.Register(policyBindingFinalizerKey, &openFGAFinalizer{
		Client: w.client, fgaClient: w.store, storeID: testStoreID, policyReconciler: w.binding.policyReconciler()}))
	return w
}

func inBothModes(t *testing.T, run func(t *testing.T, subresources bool)) {
	for _, subresources := range []bool{false, true} {
		t.Run(fmt.Sprintf("subresources=%t", subresources), func(t *testing.T) { run(t, subresources) })
	}
}

func namedBinding(name, uid string) *iamdatumapiscomv1alpha1.PolicyBinding {
	pb := gateBinding(projectKind, "p1")
	pb.Name = name
	pb.Spec.ResourceSelector.ResourceRef.UID = uid
	return pb
}

func (w *gateWorld) create(t *testing.T, objs ...client.Object) {
	t.Helper()
	for _, obj := range objs {
		require.NoError(t, w.client.Create(context.Background(), obj))
	}
}

func (w *gateWorld) settle(name string) error {
	_, err := w.binding.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: name, Namespace: bindingNS}})
	return err
}

func (w *gateWorld) deleteBinding(t *testing.T, name string) error {
	t.Helper()
	require.NoError(t, w.client.Delete(context.Background(), namedBinding(name, "")))
	return w.settle(name)
}

func (w *gateWorld) allowed(perm string) bool {
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	for _, have := range w.store.tuples {
		if have.User == openfga.TypeInternalUser+":alice" && have.Relation == openfga.HashPermission(perm) && have.Object == w.object {
			return true
		}
	}
	return false
}

func TestDeleteCountsBindingsWithTheSameTargetUID(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		for _, reconciled := range []bool{false, true} {
			w := identityWorld(t, subresources, interceptor.Funcs{})
			require.NoError(t, w.settle(bindingName))
			require.True(t, w.allowed(viewerPerm))
			w.create(t, namedBinding("other", otherUID))
			if reconciled {
				require.NoError(t, w.settle("other"))
				require.True(t, w.allowed(viewerPerm))
			}

			require.NoError(t, w.deleteBinding(t, bindingName))

			require.False(t, w.allowed(viewerPerm))
		}
	})
}

func TestResyncCountsBindingsWithTheSameTargetUID(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := identityWorld(t, subresources, interceptor.Funcs{})
		other := namedBinding("other", otherUID)
		other.Spec.RoleRef.Name = secondRole
		w.create(t, other)
		surplus := w.aliceGrant()
		surplus.Relation = openfga.HashPermission(secondPerm)
		w.store.put(w.aliceGrant())
		w.store.put(surplus)

		require.NoError(t, w.settle(bindingName))

		require.True(t, w.allowed(viewerPerm))
		require.False(t, w.allowed(secondPerm))
	})
}

func TestBindingsAreCountedByTheirOwnTargetUID(t *testing.T) {
	w := identityWorld(t, true, interceptor.Funcs{})
	require.NoError(t, w.client.Delete(context.Background(), namedBinding(bindingName, "")))
	w.store.put(w.aliceGrant())
	w.create(t, namedBinding("other-1", otherUID), namedBinding("other-2", otherUID))

	for range 3 {
		require.NoError(t, w.settle("other-1"))
		require.NoError(t, w.settle("other-2"))
	}

	require.False(t, w.allowed(viewerPerm))
}

func TestDeleteCountsBindingsWhoseTargetExists(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := identityWorld(t, subresources, interceptor.Funcs{})
		require.NoError(t, w.settle(bindingName))
		w.create(t, namedBinding("other", targetUID))
		removeFinalizer(t, w.client, gateProject(), resourceOwnerHierarchyFinalizer)
		require.NoError(t, w.client.Delete(context.Background(), gateProject()))

		require.NoError(t, w.deleteBinding(t, bindingName))

		require.False(t, w.allowed(viewerPerm))
	})
}

func TestDeleteCountsBindingsWithARoleNamespace(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := identityWorld(t, subresources, interceptor.Funcs{})
		require.NoError(t, w.settle(bindingName))
		other := namedBinding("other", targetUID)
		other.Spec.RoleRef.Namespace = ""
		w.create(t, other)

		require.NoError(t, w.deleteBinding(t, bindingName))

		require.False(t, w.allowed(viewerPerm))
	})
}

func TestDeleteKeepsWhatAnotherValidBindingGrants(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		for _, reconciled := range []bool{false, true} {
			w := identityWorld(t, subresources, interceptor.Funcs{})
			require.NoError(t, w.settle(bindingName))
			second := namedBinding("second", targetUID)
			second.Finalizers = nil
			w.create(t, second, namedBinding("other", otherUID))
			if reconciled {
				require.NoError(t, w.settle("second"))
				require.NoError(t, w.settle("second"))
			}

			require.NoError(t, w.deleteBinding(t, bindingName))
			require.True(t, w.allowed(viewerPerm))

			require.NoError(t, w.settle("second"))
			require.NoError(t, w.settle("second"))
			require.True(t, w.allowed(viewerPerm))
			require.NoError(t, w.deleteBinding(t, "second"))
			require.False(t, w.allowed(viewerPerm))
		}
	})
}

func TestValidGrantsAreUnaffectedByOtherTargetUIDs(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := identityWorld(t, subresources, interceptor.Funcs{})
		require.NoError(t, w.settle(bindingName))
		w.create(t, namedBinding("other", otherUID))

		require.NoError(t, w.settle("other"))
		require.True(t, w.allowed(viewerPerm))

		require.NoError(t, w.deleteBinding(t, "other"))
		require.True(t, w.allowed(viewerPerm))
	})
}

func TestDeleteKeepsGrantsWhileTheTargetDrains(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := identityWorld(t, subresources, interceptor.Funcs{})
		require.NoError(t, w.settle(bindingName))
		w.create(t, namedBinding("second", targetUID))
		w.startDeletion(t)

		require.NoError(t, w.deleteBinding(t, bindingName))

		require.True(t, w.allowed(viewerPerm))
	})
}

func TestDeleteWaitsWhenTheTargetCannotBeRead(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		for uid, kept := range map[string]bool{targetUID: true, otherUID: false} {
			var down atomic.Bool
			w := identityWorld(t, subresources, interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if down.Load() && obj.GetObjectKind().GroupVersionKind().Kind == projectKind {
						return apierrors.NewServiceUnavailable("unavailable")
					}
					return c.Get(ctx, key, obj, opts...)
				},
			})
			require.NoError(t, w.settle(bindingName))
			w.create(t, namedBinding("second", uid))

			down.Store(true)
			require.Error(t, w.deleteBinding(t, bindingName))
			require.True(t, w.allowed(viewerPerm))
			require.NoError(t, w.client.Get(context.Background(), client.ObjectKeyFromObject(namedBinding(bindingName, "")), namedBinding(bindingName, "")))

			down.Store(false)
			require.NoError(t, w.settle(bindingName))
			require.Equal(t, kept, w.allowed(viewerPerm))
		}
	})
}

type failingMapper struct {
	meta.RESTMapper
	err error
}

func (m failingMapper) RESTMapping(schema.GroupKind, ...string) (*meta.RESTMapping, error) {
	return nil, m.err
}

type servedKinds struct {
	discovery.ServerResourcesInterface
	lists []*metav1.APIResourceList
	err   error
}

func (s servedKinds) ServerGroupsAndResources() ([]*metav1.APIGroup, []*metav1.APIResourceList, error) {
	return nil, s.lists, s.err
}

func TestUnmappedTargetKindIsConfirmedByDiscovery(t *testing.T) {
	gv := resourcemanagerv1alpha1.GroupVersion
	noKind := &meta.NoKindMatchError{GroupKind: gv.WithKind(projectKind).GroupKind(), SearchedVersions: []string{gv.Version}}
	partial := &apiutil.ErrResourceDiscoveryFailed{
		gv:                               &meta.NoResourceMatchError{PartialResource: gv.WithResource("projects")},
		{Group: gv.Group, Version: "v1"}: errors.New("unavailable"),
	}
	others := []*metav1.APIResourceList{{GroupVersion: "v1", APIResources: []metav1.APIResource{{Kind: projectKind}}}}
	served := append([]*metav1.APIResourceList{{GroupVersion: gv.String(), APIResources: []metav1.APIResource{{Kind: projectKind}}}}, others...)
	failed := &discovery.ErrGroupDiscoveryFailed{Groups: map[schema.GroupVersion]error{gv: errors.New("stale")}}
	otherFailed := &discovery.ErrGroupDiscoveryFailed{Groups: map[schema.GroupVersion]error{{Group: "other.example", Version: "v1"}: errors.New("stale")}}
	for name, tc := range map[string]struct {
		mapping   error
		discovery discovery.ServerResourcesInterface
	}{
		"served, mapper is behind": {noKind, servedKinds{lists: served}},
		"discovery incomplete":     {noKind, servedKinds{lists: others, err: failed}},
		"discovery empty":          {noKind, servedKinds{}},
		"discovery unreachable":    {noKind, servedKinds{lists: others, err: errors.New("unavailable")}},
		"no discovery client":      {noKind, nil},
		"mapper partly failed":     {partial, servedKinds{lists: others, err: failed}},
	} {
		t.Run(name, func(t *testing.T) {
			inBothModes(t, func(t *testing.T, subresources bool) {
				w := identityWorld(t, subresources, interceptor.Funcs{})
				require.NoError(t, w.settle(bindingName))
				w.create(t, namedBinding("second", targetUID))

				w.binding.RESTMapper = failingMapper{err: tc.mapping}
				w.binding.Discovery = tc.discovery
				require.Error(t, w.deleteBinding(t, bindingName))
				require.Error(t, w.settle("second"))
				require.True(t, w.allowed(viewerPerm))

				w.binding.Discovery = servedKinds{lists: others, err: otherFailed}
				require.NoError(t, w.settle(bindingName))
				require.False(t, w.allowed(viewerPerm))
			})
		})
	}
}

func TestBindingSettlesWhenItsTargetAppearsDuringADelete(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := identityWorld(t, subresources, interceptor.Funcs{})
		require.NoError(t, w.settle(bindingName))
		w.create(t, namedBinding("second", otherUID))
		removeFinalizer(t, w.client, gateProject(), resourceOwnerHierarchyFinalizer)
		require.NoError(t, w.client.Delete(context.Background(), gateProject()))
		require.NoError(t, w.settle("second"))
		w.store.tuples = []*openfgav1.TupleKey{w.aliceGrant()}

		settled := make(chan error, 1)
		w.store.beforeDelete = func(s *fgaTupleStore) {
			s.beforeDelete = nil
			next := gateProject(resourceOwnerHierarchyFinalizer)
			next.UID = otherUID
			w.create(t, next)
			go func() { settled <- w.settle("second") }()
			select {
			case err := <-settled:
				settled <- err
			case <-time.After(200 * time.Millisecond):
			}
		}
		require.NoError(t, w.deleteBinding(t, bindingName))
		require.Nil(t, w.store.beforeDelete)
		require.NoError(t, <-settled)

		require.True(t, w.allowed(viewerPerm))
	})
}

func TestDeleteKeepsPlatformWideGrants(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := identityWorld(t, subresources, interceptor.Funcs{})
		selector := iamdatumapiscomv1alpha1.ResourceSelector{ResourceKind: &iamdatumapiscomv1alpha1.ResourceKind{APIGroup: resourceManagerGroup, Kind: projectKind}}
		object, err := openfga.TargetObjectFromResourceSelector(selector)
		require.NoError(t, err)
		w.object = object
		for _, name := range []string{"wide-1", "wide-2"} {
			pb := namedBinding(name, "")
			pb.Spec.ResourceSelector = selector
			w.create(t, pb)
			require.NoError(t, w.settle(name))
		}
		require.True(t, w.allowed(viewerPerm))

		require.NoError(t, w.deleteBinding(t, "wide-1"))
		require.True(t, w.allowed(viewerPerm))

		require.NoError(t, w.deleteBinding(t, "wide-2"))
		require.False(t, w.allowed(viewerPerm))
	})
}

func TestSiblingsOfOneTargetCostOneRead(t *testing.T) {
	var reads atomic.Int32
	w := identityWorld(t, true, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if obj.GetObjectKind().GroupVersionKind().Kind == projectKind {
				reads.Add(1)
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
	require.NoError(t, w.settle(bindingName))
	for i := range 20 {
		w.create(t, namedBinding(fmt.Sprintf("second-%d", i), targetUID))
	}
	reads.Store(0)

	require.NoError(t, w.deleteBinding(t, bindingName))

	require.True(t, w.allowed(viewerPerm))
	require.EqualValues(t, 1, reads.Load())
}

func TestMassResyncConverges(t *testing.T) {
	inBothModes(t, func(t *testing.T, subresources bool) {
		w := identityWorld(t, subresources, interceptor.Funcs{})
		names := make([]string, 0, 160)
		objects := make([]string, 0, 40)
		for i := range 40 {
			target := fmt.Sprintf("bulk-%d", i)
			p := gateProject(resourceOwnerHierarchyFinalizer)
			p.Name = target
			w.create(t, p)
			objects = append(objects, openfga.ObjectName(resourceManagerGroup, projectKind, target))
			for j, uid := range []string{targetUID, targetUID, otherUID, otherUID} {
				pb := namedBinding(fmt.Sprintf("%s-%d", target, j), uid)
				pb.Spec.ResourceSelector.ResourceRef.Name = target
				if j%2 == 1 {
					pb.Spec.RoleRef.Name = secondRole
				}
				w.create(t, pb)
				names = append(names, pb.Name)
			}
		}
		resync := func() {
			work := make(chan string)
			var wg sync.WaitGroup
			for range defaultPolicyBindingMaxConcurrentReconciles {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for name := range work {
						if err := w.settle(name); err != nil {
							t.Errorf("%s: %v", name, err)
						}
					}
				}()
			}
			for _, name := range names {
				work <- name
			}
			close(work)
			wg.Wait()
		}
		check := func() {
			for _, object := range objects {
				require.Len(t, w.store.naming(object), 2, object)
			}
		}

		resync()
		check()
		var changes atomic.Int32
		w.store.afterWrite = func(*fgaTupleStore) { changes.Add(1) }
		resync()
		check()
		require.Zero(t, changes.Load())
	})
}
