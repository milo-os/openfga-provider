package controller

import (
	"context"
	"fmt"
	"math/rand/v2"
	"time"

	iamdatumapiscomv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/controller/priorityqueue"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"

	"go.miloapis.com/auth-provider-openfga/internal/openfga"
)

const (
	// ConditionTypeWaitingForModel is True while some of a binding's
	// permissions are not yet in the published authorization model. It is
	// removed when the wait ends, and is also Ready's reason for a binding that
	// was not Ready before it.
	ConditionTypeWaitingForModel = "WaitingForModel"
	reasonModelNotPublished      = "ModelNotPublished"

	// modelWaitLimit is how long a binding waits before it goes Not Ready.
	modelWaitLimit = 5 * time.Minute
	minModelWait   = 5 * time.Second
	maxModelWait   = 5 * time.Minute
	// modelWaitPriority puts a waiting binding ahead of the re-check of every
	// binding (handler.LowPriority) and behind real changes (0).
	modelWaitPriority = handler.LowPriority / 2
)

// waitForModel retries a binding whose new permissions the authorization model
// does not define yet. The access it already grants still works, so a Ready
// binding stays Ready until modelWaitLimit, unless its spec changed: Ready must
// not vouch for a change that is still waiting.
func (r *PolicyBindingReconciler) waitForModel(ctx context.Context, policyBinding *iamdatumapiscomv1alpha1.PolicyBinding, oldStatus *iamdatumapiscomv1alpha1.PolicyBindingStatus, currentGeneration int64, specChanged bool, behind *openfga.ModelBehindError) (ctrl.Result, error) {
	conditions := &policyBinding.Status.Conditions
	meta.SetStatusCondition(conditions, metav1.Condition{
		Type:    ConditionTypeWaitingForModel,
		Status:  metav1.ConditionTrue,
		Reason:  "ModelBehind",
		Message: behind.Error(),
	})
	waited := time.Since(meta.FindStatusCondition(*conditions, ConditionTypeWaitingForModel).LastTransitionTime.Time)

	switch {
	case waited > modelWaitLimit:
		meta.SetStatusCondition(conditions, metav1.Condition{
			Type:    "Ready",
			Status:  metav1.ConditionFalse,
			Reason:  reasonModelNotPublished,
			Message: fmt.Sprintf("Gave up after %s: %s", modelWaitLimit, behind.Error()),
		})
	case specChanged || !meta.IsStatusConditionTrue(*conditions, "Ready"):
		meta.SetStatusCondition(conditions, metav1.Condition{
			Type:    "Ready",
			Status:  metav1.ConditionUnknown,
			Reason:  ConditionTypeWaitingForModel,
			Message: behind.Error(),
		})
	}
	if err := r.updatePolicyBindingStatus(ctx, policyBinding, oldStatus, currentGeneration); err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to update PolicyBinding status while waiting for the authorization model: %w", err)
	}
	return ctrl.Result{RequeueAfter: modelRetryAfter(waited), Priority: new(modelWaitPriority)}, nil
}

// modelRetryAfter doubles the time waited so far, so a model that stays stuck
// does not fill the queue with retries. Up to 20% jitter spreads a burst out.
// A retry never steps over modelWaitLimit, so the failure is reported on time.
func modelRetryAfter(waited time.Duration) time.Duration {
	d := min(max(waited, minModelWait), maxModelWait)
	d += rand.N(d / 5)
	if waited < modelWaitLimit {
		d = min(d, modelWaitLimit-waited+time.Second)
	}
	return d
}

// lowPriority enqueues everything h enqueues behind normal events.
func lowPriority(h handler.EventHandler) handler.EventHandler {
	type queue = workqueue.TypedRateLimitingInterface[ctrl.Request]
	return handler.Funcs{
		CreateFunc: func(ctx context.Context, e event.CreateEvent, q queue) { h.Create(ctx, e, lowPriorityQueue(q)) },
		UpdateFunc: func(ctx context.Context, e event.UpdateEvent, q queue) { h.Update(ctx, e, lowPriorityQueue(q)) },
		DeleteFunc: func(ctx context.Context, e event.DeleteEvent, q queue) { h.Delete(ctx, e, lowPriorityQueue(q)) },
	}
}

type lowPriorityAdds struct {
	priorityqueue.PriorityQueue[ctrl.Request]
}

func (q lowPriorityAdds) Add(req ctrl.Request) {
	q.AddWithOpts(priorityqueue.AddOpts{Priority: new(handler.LowPriority)}, req)
}

func lowPriorityQueue(q workqueue.TypedRateLimitingInterface[ctrl.Request]) workqueue.TypedRateLimitingInterface[ctrl.Request] {
	if pq, ok := q.(priorityqueue.PriorityQueue[ctrl.Request]); ok {
		return lowPriorityAdds{pq}
	}
	return q
}
