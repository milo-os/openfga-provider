package openfga

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	iamdatumapiscomv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
)

// ModelBehindError reports permissions that were not granted because the
// authorization model does not yet include a ProtectedResource change. The rest
// of the binding was written.
type ModelBehindError struct {
	// ProtectedResources are the ones the model has not caught up with.
	ProtectedResources []string
}

func (e *ModelBehindError) Error() string {
	return "some permissions are waiting for the authorization model to include changes to " + strings.Join(e.ProtectedResources, ", ")
}

// ModelRelations remembers the relations of the last model it read. A published
// model never changes, so a burst of bindings reads it once.
type ModelRelations struct {
	mu        sync.Mutex
	modelID   string
	relations map[string]map[string]struct{}
}

// split separates tuples into those the model defines and those it lacks.
func (m *ModelRelations) split(ctx context.Context, client openfgav1.OpenFGAServiceClient, storeID, modelID string, tuples []*openfgav1.TupleKey) (defined, missing []*openfgav1.TupleKey, err error) {
	relations, err := m.get(ctx, client, storeID, modelID)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read the authorization model: %w", err)
	}
	for _, tuple := range tuples {
		if definesRelation(relations, tuple) {
			defined = append(defined, tuple)
		} else {
			missing = append(missing, tuple)
		}
	}
	return defined, missing, nil
}

func (m *ModelRelations) get(ctx context.Context, client openfgav1.OpenFGAServiceClient, storeID, modelID string) (map[string]map[string]struct{}, error) {
	if modelID == "" {
		model, err := latestAuthorizationModel(ctx, client, storeID)
		return relationsByType(model), err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.modelID == modelID {
		return m.relations, nil
	}
	resp, err := client.ReadAuthorizationModel(ctx, &openfgav1.ReadAuthorizationModelRequest{StoreId: storeID, Id: modelID})
	if err != nil {
		return nil, err
	}
	m.modelID, m.relations = modelID, relationsByType(resp.GetAuthorizationModel())
	return m.relations, nil
}

// writeAheadOfModel writes a binding's changes while the model is behind on
// some ProtectedResources. It tries the whole write first, because the model
// often has everything this binding needs. When OpenFGA refuses it, only the
// permissions the model lacks are left out: removals never wait.
func (r *PolicyReconciler) writeAheadOfModel(ctx context.Context, writeReq *openfgav1.WriteRequest, added []*openfgav1.TupleKey, behind []string) error {
	if err := r.checkTarget(ctx, added); err != nil {
		return err
	}
	_, err := r.Client.Write(ctx, writeReq)
	if err == nil {
		return nil
	}
	if !isInvalidTuple(err) {
		return fmt.Errorf("failed to write permission tuples: %w", err)
	}

	defined, missing, splitErr := r.ModelRelations.split(ctx, r.Client, r.StoreID, writeReq.AuthorizationModelId, added)
	if splitErr != nil {
		return splitErr
	}
	if len(missing) == 0 {
		return fmt.Errorf("failed to write permission tuples: %w", err)
	}

	rest := &openfgav1.WriteRequest{
		StoreId:              writeReq.StoreId,
		AuthorizationModelId: writeReq.AuthorizationModelId,
		Deletes:              writeReq.Deletes,
	}
	if len(defined) > 0 {
		rest.Writes = &openfgav1.WriteRequestWrites{TupleKeys: defined, OnDuplicate: onDuplicateIgnore}
	}
	if rest.Writes != nil || rest.Deletes != nil {
		if _, err := r.Client.Write(ctx, rest); err != nil {
			return fmt.Errorf("failed to write permission tuples: %w", err)
		}
	}
	return &ModelBehindError{ProtectedResources: behind}
}

// resourcesModelIsBehindOn names the ProtectedResources whose latest change is
// not published. The model controller sets observedGeneration only after it
// publishes.
func (r *PolicyReconciler) resourcesModelIsBehindOn(ctx context.Context) ([]string, error) {
	var all iamdatumapiscomv1alpha1.ProtectedResourceList
	if err := r.K8sClient.List(ctx, &all); err != nil {
		return nil, fmt.Errorf("failed to list ProtectedResources: %w", err)
	}
	var behind []string
	for _, pr := range all.Items {
		if pr.Status.ObservedGeneration != pr.Generation {
			behind = append(behind, pr.Name)
		}
	}
	slices.Sort(behind)
	return behind, nil
}
