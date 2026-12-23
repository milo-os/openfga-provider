package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/stretchr/testify/require"
	iamdatumapiscomv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/priorityqueue"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"go.miloapis.com/auth-provider-openfga/internal/openfga"
)

const (
	editPerm    = "resourcemanager.miloapis.com/projects.update"
	restartPerm = "resourcemanager.miloapis.com/projects.restart"
)

// modelWorld is a Ready binding whose Role grants viewerPerm and editPerm, and
// an OpenFGA store that refuses relations its model does not define.
type modelWorld struct {
	*gateWorld
	published  []string
	modelID    int
	modelReads int
	readErr    error
	// refuseStatus fails the binding's nth status write from now.
	refuseStatus int
}

func (w *modelWorld) GetModelID() string { return fmt.Sprintf("model-%d", w.modelID) }

// modelStore serves the world's model beside its tuples.
type modelStore struct {
	*fgaTupleStore
	w *modelWorld
}

func (s modelStore) ReadAuthorizationModel(_ context.Context, in *openfgav1.ReadAuthorizationModelRequest, _ ...grpc.CallOption) (*openfgav1.ReadAuthorizationModelResponse, error) {
	s.w.modelReads++
	if s.w.readErr != nil {
		return nil, s.w.readErr
	}
	relations := map[string]*openfgav1.Userset{}
	for _, p := range s.w.published {
		relations[openfga.HashPermission(p)] = &openfgav1.Userset{}
	}
	return &openfgav1.ReadAuthorizationModelResponse{AuthorizationModel: &openfgav1.AuthorizationModel{
		Id: in.GetId(), TypeDefinitions: []*openfgav1.TypeDefinition{{Type: projectType, Relations: relations}},
	}}, nil
}

func (s modelStore) ReadAuthorizationModels(context.Context, *openfgav1.ReadAuthorizationModelsRequest, ...grpc.CallOption) (*openfgav1.ReadAuthorizationModelsResponse, error) {
	return &openfgav1.ReadAuthorizationModelsResponse{AuthorizationModels: []*openfgav1.AuthorizationModel{{Id: s.w.GetModelID()}}}, nil
}

func newModelWorld(t *testing.T) *modelWorld {
	t.Helper()
	w := &modelWorld{published: []string{viewerPerm, editPerm}}
	w.gateWorld = newGateWorld(t, "Project", gateProject(resourceOwnerHierarchyFinalizer), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if w.refuseStatus--; w.refuseStatus == 0 {
				return errors.New("status write lost")
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
	w.binding.FgaClient = modelStore{w.store, w}
	w.binding.ModelIDProvider = w
	w.binding.EnableSubresourceAuthorization = true
	w.store.refuseWrite = func(writes []*openfgav1.TupleKey) error {
		for _, tuple := range writes {
			if !slices.ContainsFunc(w.published, func(p string) bool { return openfga.HashPermission(p) == tuple.GetRelation() }) {
				return status.Errorf(codes.Code(openfgav1.ErrorCode_invalid_tuple), "Invalid tuple '%s'. Reason: relation '%s' not found", tuple, tuple.GetRelation())
			}
		}
		return nil
	}
	w.setProject(t, "get", "update")
	w.modelCaughtUp(t)
	w.setRole(t, viewerPerm, editPerm)
	_, ready := w.reconcileBinding(t)
	require.Equal(t, metav1.ConditionTrue, ready.Status, ready.Message)
	require.ElementsMatch(t, []string{viewerPerm, editPerm}, w.granted())
	return w
}

func (w *modelWorld) project(t *testing.T) *iamdatumapiscomv1alpha1.ProtectedResource {
	t.Helper()
	var list iamdatumapiscomv1alpha1.ProtectedResourceList
	require.NoError(t, w.client.List(context.Background(), &list))
	for i := range list.Items {
		if list.Items[i].Spec.Kind == "Project" {
			return &list.Items[i]
		}
	}
	t.Fatal("no Project ProtectedResource")
	return nil
}

// setProject changes the Project's permissions, as a release does. The model
// falls behind until modelCaughtUp.
func (w *modelWorld) setProject(t *testing.T, permissions ...string) {
	t.Helper()
	pr := w.project(t)
	pr.Spec.Plural = "projects"
	pr.Spec.Permissions = permissions
	pr.Generation++
	require.NoError(t, w.client.Update(context.Background(), pr))
}

func (w *modelWorld) modelCaughtUp(t *testing.T) {
	t.Helper()
	pr := w.project(t)
	pr.Status.ObservedGeneration = pr.Generation
	require.NoError(t, w.client.Update(context.Background(), pr))
}

func (w *modelWorld) setRole(t *testing.T, permissions ...string) {
	t.Helper()
	role := gateRole()
	require.NoError(t, w.client.Get(context.Background(), client.ObjectKeyFromObject(role), role))
	role.Spec.IncludedPermissions = permissions
	require.NoError(t, w.client.Update(context.Background(), role))
}

// release adds restartPerm to the Project and the Role before the model has it.
func (w *modelWorld) release(t *testing.T) {
	t.Helper()
	w.setProject(t, "get", "update", "restart")
	w.setRole(t, viewerPerm, editPerm, restartPerm)
}

func (w *modelWorld) publish(t *testing.T) {
	t.Helper()
	w.published = append(w.published, restartPerm)
	w.modelID++
	w.modelCaughtUp(t)
}

func (w *modelWorld) granted() []string {
	var out []string
	for _, tuple := range w.store.naming(w.object) {
		for _, p := range []string{viewerPerm, editPerm, restartPerm} {
			if openfga.HashPermission(p) == tuple.GetRelation() {
				out = append(out, p)
			}
		}
	}
	return out
}

func (w *modelWorld) getBinding(t *testing.T) *iamdatumapiscomv1alpha1.PolicyBinding {
	t.Helper()
	pb := &iamdatumapiscomv1alpha1.PolicyBinding{}
	require.NoError(t, w.client.Get(context.Background(), types.NamespacedName{Name: bindingName, Namespace: bindingNS}, pb))
	return pb
}

// waitedFor moves the start of the binding's wait into the past.
func (w *modelWorld) waitedFor(t *testing.T, d time.Duration) {
	t.Helper()
	pb := w.getBinding(t)
	waiting := meta.FindStatusCondition(pb.Status.Conditions, ConditionTypeWaitingForModel)
	require.NotNil(t, waiting)
	waiting.LastTransitionTime = metav1.NewTime(time.Now().Add(-d))
	require.NoError(t, w.client.Status().Update(context.Background(), pb))
}

func (w *modelWorld) isWaiting(t *testing.T) bool {
	return meta.IsStatusConditionTrue(w.getBinding(t).Status.Conditions, ConditionTypeWaitingForModel)
}

// The page: a release adds a permission, and the binding is reconciled before
// the model has it.
func TestReadyBindingStaysReadyWhileTheModelCatchesUp(t *testing.T) {
	w := newModelWorld(t)
	w.release(t)

	res, ready := w.reconcileBinding(t)

	require.Equal(t, metav1.ConditionTrue, ready.Status, ready.Message)
	require.True(t, w.isWaiting(t))
	require.ElementsMatch(t, []string{viewerPerm, editPerm}, w.granted())
	require.InDelta(t, minModelWait, res.RequeueAfter, float64(minModelWait)/4)
	require.NotNil(t, res.Priority)
	require.Greater(t, *res.Priority, handler.LowPriority, "the retry waits behind the re-check of every binding")
	require.Negative(t, *res.Priority, "the retry goes ahead of real changes")

	w.publish(t)
	_, ready = w.reconcileBinding(t)
	require.Equal(t, metav1.ConditionTrue, ready.Status, ready.Message)
	require.False(t, w.isWaiting(t))
	require.ElementsMatch(t, []string{viewerPerm, editPerm, restartPerm}, w.granted())
}

func TestRevocationDoesNotWaitForTheModel(t *testing.T) {
	w := newModelWorld(t)
	w.setProject(t, "get", "update", "restart")
	w.setRole(t, viewerPerm, restartPerm)

	_, _ = w.reconcileBinding(t)

	require.True(t, w.isWaiting(t))
	require.Equal(t, []string{viewerPerm}, w.granted(), "editPerm was revoked and must go at once")
}

// A model that is stuck must not stop grants it already supports.
func TestGrantTheModelSupportsDoesNotWait(t *testing.T) {
	w := newModelWorld(t)
	w.setRole(t, viewerPerm)
	_, _ = w.reconcileBinding(t)
	require.Equal(t, []string{viewerPerm}, w.granted())
	w.setProject(t, "get", "update", "restart")
	w.setRole(t, viewerPerm, editPerm)

	_, ready := w.reconcileBinding(t)

	require.Equal(t, metav1.ConditionTrue, ready.Status, ready.Message)
	require.False(t, w.isWaiting(t))
	require.ElementsMatch(t, []string{viewerPerm, editPerm}, w.granted())
}

func TestSupportedGrantIsWrittenBesideOneThatWaits(t *testing.T) {
	w := newModelWorld(t)
	w.setRole(t, viewerPerm)
	_, _ = w.reconcileBinding(t)
	require.Equal(t, []string{viewerPerm}, w.granted())
	w.release(t)

	_, _ = w.reconcileBinding(t)

	require.True(t, w.isWaiting(t))
	require.ElementsMatch(t, []string{viewerPerm, editPerm}, w.granted(), "the model has editPerm, so it must not wait for restartPerm")
}

// A published model never changes, so a burst reads it once.
func TestWaitingBindingsReadTheModelOnce(t *testing.T) {
	w := newModelWorld(t)
	w.release(t)
	for range 5 {
		_, _ = w.reconcileBinding(t)
	}
	require.Equal(t, 1, w.modelReads)
}

// Ready must not vouch for a spec change that is still waiting.
func TestChangedSpecIsUnknownWhileItWaits(t *testing.T) {
	w := newModelWorld(t)
	w.release(t)
	pb := w.getBinding(t)
	pb.Generation++
	require.NoError(t, w.client.Update(context.Background(), pb))

	for range 2 {
		_, ready := w.reconcileBinding(t)
		require.Equal(t, metav1.ConditionUnknown, ready.Status)
	}
}

// The change must survive a lost status write or a restart.
func TestChangedSpecIsUnknownAfterALostStatusWrite(t *testing.T) {
	w := newModelWorld(t)
	w.setProject(t, "get", "update", "restart")
	w.setRole(t, restartPerm)
	pb := w.getBinding(t)
	pb.Generation++
	require.NoError(t, w.client.Update(context.Background(), pb))

	w.refuseStatus = 2
	_, err := w.binding.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: bindingName, Namespace: bindingNS}})
	require.ErrorContains(t, err, "status write lost")

	_, ready := w.reconcileBinding(t)
	require.Empty(t, w.granted())
	require.Equal(t, metav1.ConditionUnknown, ready.Status)

	w.publish(t)
	_, ready = w.reconcileBinding(t)
	require.Equal(t, metav1.ConditionTrue, ready.Status, ready.Message)
}

func TestBindingGoesNotReadyWhenTheModelNeverCatchesUp(t *testing.T) {
	w := newModelWorld(t)
	w.release(t)
	_, _ = w.reconcileBinding(t)
	w.waitedFor(t, modelWaitLimit+time.Second)

	res, ready := w.reconcileBinding(t)

	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.Equal(t, reasonModelNotPublished, ready.Reason)
	require.GreaterOrEqual(t, res.RequeueAfter, maxModelWait, "it must still recover on its own")

	w.publish(t)
	_, ready = w.reconcileBinding(t)
	require.Equal(t, metav1.ConditionTrue, ready.Status, ready.Message)
}

func TestNewBindingIsUnknownWhileItWaits(t *testing.T) {
	w := newModelWorld(t)
	w.release(t)
	pb := w.getBinding(t)
	pb.Status = iamdatumapiscomv1alpha1.PolicyBindingStatus{}
	require.NoError(t, w.client.Status().Update(context.Background(), pb))

	_, ready := w.reconcileBinding(t)

	require.Equal(t, metav1.ConditionUnknown, ready.Status)
	require.Equal(t, ConditionTypeWaitingForModel, ready.Reason)
}

// With every ProtectedResource observed there is nothing to wait for, so a
// refused tuple is a failure at once.
func TestRefusedTupleFailsAtOnceWhenTheModelIsCurrent(t *testing.T) {
	w := newModelWorld(t)
	w.release(t)
	w.modelCaughtUp(t)

	_, err := w.binding.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: bindingName, Namespace: bindingNS}})

	require.ErrorContains(t, err, "Invalid tuple")
	require.Equal(t, metav1.ConditionFalse, meta.FindStatusCondition(w.getBinding(t).Status.Conditions, "Ready").Status)
}

// Any other write failure during the wait is still a failure.
func TestOtherWriteFailuresAreNotTakenForAWait(t *testing.T) {
	w := newModelWorld(t)
	w.release(t)
	w.store.refuseWrite = func([]*openfgav1.TupleKey) error { return errors.New("connection refused") }

	_, err := w.binding.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: bindingName, Namespace: bindingNS}})

	require.ErrorContains(t, err, "connection refused")
	require.False(t, w.isWaiting(t))
}

// A tuple the model does define can be refused for another reason.
func TestTupleRefusedForAnotherReasonIsNotTakenForAWait(t *testing.T) {
	w := newModelWorld(t)
	w.release(t)
	w.published = append(w.published, restartPerm)
	w.store.refuseWrite = func([]*openfgav1.TupleKey) error { return errors.New("Invalid tuple: type not allowed") }

	_, err := w.binding.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: bindingName, Namespace: bindingNS}})

	require.ErrorContains(t, err, "type not allowed")
	require.False(t, w.isWaiting(t))
}

func TestUnreadableModelIsAFailure(t *testing.T) {
	w := newModelWorld(t)
	w.release(t)
	w.readErr = errors.New("model read failed")

	_, err := w.binding.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: bindingName, Namespace: bindingNS}})

	require.ErrorContains(t, err, "model read failed")
}

// The next wait must start its own clock.
func TestWaitEndsWhenTheBindingFailsForAnotherReason(t *testing.T) {
	w := newModelWorld(t)
	w.release(t)
	_, _ = w.reconcileBinding(t)
	require.True(t, w.isWaiting(t))
	w.store.refuseWrite = func([]*openfgav1.TupleKey) error { return errors.New("connection refused") }

	_, err := w.binding.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: bindingName, Namespace: bindingNS}})

	require.Error(t, err)
	require.False(t, w.isWaiting(t))
}

func TestWaitEndsWhenTheSubjectIsGone(t *testing.T) {
	w := newModelWorld(t)
	w.release(t)
	_, _ = w.reconcileBinding(t)
	require.NoError(t, w.client.Delete(context.Background(), gateUser()))

	_, ready := w.reconcileBinding(t)

	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.False(t, w.isWaiting(t))
}

func TestWaitEndsWhenTheTargetIsGone(t *testing.T) {
	w := newModelWorld(t)
	w.release(t)
	_, _ = w.reconcileBinding(t)
	pb := w.getBinding(t)
	pb.Spec.ResourceSelector.ResourceRef.Name = "gone"
	require.NoError(t, w.client.Update(context.Background(), pb))

	_, ready := w.reconcileBinding(t)

	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.False(t, w.isWaiting(t))
}

// A revocation that fails must not pass for a wait.
func TestFailedRevocationIsNotTakenForAWait(t *testing.T) {
	w := newModelWorld(t)
	w.setProject(t, "get", "update", "restart")
	w.setRole(t, viewerPerm, restartPerm)
	refuse := w.store.refuseWrite
	w.store.refuseWrite = func(writes []*openfgav1.TupleKey) error {
		if err := refuse(writes); err != nil {
			return err
		}
		return errors.New("connection refused")
	}

	_, err := w.binding.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: bindingName, Namespace: bindingNS}})

	require.ErrorContains(t, err, "connection refused")
	require.False(t, w.isWaiting(t))
}

// The wait must not grant access on a target that is being deleted.
func TestNoGrantOnADeletedTargetWhileTheModelIsBehind(t *testing.T) {
	w := newModelWorld(t)
	w.setRole(t, viewerPerm)
	_, _ = w.reconcileBinding(t)
	w.release(t)
	w.startDeletion(t)

	_, _ = w.reconcileBinding(t)

	require.Equal(t, []string{viewerPerm}, w.granted())
}

// The retry must not step over the limit, or the failure is reported late.
func TestModelRetryLandsOnTheLimit(t *testing.T) {
	for _, waited := range []time.Duration{modelWaitLimit / 2, modelWaitLimit * 9 / 10, modelWaitLimit - time.Second} {
		next := waited + modelRetryAfter(waited)
		require.LessOrEqual(t, next, modelWaitLimit+2*time.Second, "waited %s", waited)
	}
}

func TestModelRetryBacksOff(t *testing.T) {
	for waited, want := range map[time.Duration]time.Duration{0: minModelWait, 20 * time.Second: 20 * time.Second, time.Hour: maxModelWait} {
		got := modelRetryAfter(waited)
		require.GreaterOrEqual(t, got, want)
		require.LessOrEqual(t, got, want+want/5)
	}
}

// One ProtectedResource change re-checks every binding. Real changes go first.
func TestProtectedResourceRecheckIsLowPriority(t *testing.T) {
	q := priorityqueue.New[reconcile.Request]("test")
	defer q.ShutDown()
	w := newModelWorld(t)
	recheck := reconcile.Request{NamespacedName: types.NamespacedName{Name: bindingName, Namespace: bindingNS}}
	h := w.binding.protectedResourceHandler()

	pr := &iamdatumapiscomv1alpha1.ProtectedResource{ObjectMeta: metav1.ObjectMeta{Name: "pr", ResourceVersion: "2"}}
	old := &iamdatumapiscomv1alpha1.ProtectedResource{ObjectMeta: metav1.ObjectMeta{Name: "pr", ResourceVersion: "1"}}
	for name, send := range map[string]func(){
		"create": func() { h.Create(context.Background(), event.CreateEvent{Object: pr}, q) },
		"update": func() { h.Update(context.Background(), event.UpdateEvent{ObjectOld: old, ObjectNew: pr}, q) },
		"delete": func() { h.Delete(context.Background(), event.DeleteEvent{Object: pr}, q) },
	} {
		t.Run(name, func(t *testing.T) {
			send()
			got, priority, _ := q.GetWithPriority()
			q.Done(got)
			require.Equal(t, recheck, got)
			require.Equal(t, handler.LowPriority, priority)
		})
	}
}
