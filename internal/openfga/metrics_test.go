package openfga

import (
	"context"
	"testing"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	iamdatumapiscomv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	"google.golang.org/grpc"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
)

// TestReconcileAuthorizationModel_ReportsTypeCounts pins the gauge that the
// authorization-model limit alert reads: current must follow the model OpenFGA
// holds and merged must follow the model the reconciler would write, on both
// the write path and the no-op path.
func TestReconcileAuthorizationModel_ReportsTypeCounts(t *testing.T) {
	logf.SetLogger(zap.New())

	protectedResources := []iamdatumapiscomv1alpha1.ProtectedResource{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "test-resource"},
			Spec: iamdatumapiscomv1alpha1.ProtectedResourceSpec{
				ServiceRef:  iamdatumapiscomv1alpha1.ServiceReference{Name: "test.service.com"},
				Plural:      "testresources",
				Kind:        "TestResource",
				Permissions: []string{"get", "list"},
			},
		},
	}

	testCases := []struct {
		name         string
		currentModel *openfgav1.AuthorizationModel
	}{
		{
			name: "write path",
			currentModel: &openfgav1.AuthorizationModel{
				SchemaVersion:   "1.2",
				TypeDefinitions: []*openfgav1.TypeDefinition{getUserTypeDefinition(), getUserGroupTypeDefinition()},
			},
		},
		{
			name: "no-op path",
			currentModel: &openfgav1.AuthorizationModel{
				SchemaVersion: "1.2",
				TypeDefinitions: []*openfgav1.TypeDefinition{
					getUserTypeDefinition(),
					getUserGroupTypeDefinition(),
					getRootTypeDefinition([]string{
						"test.service.com/testresources.get",
						"test.service.com/testresources.list",
					}),
					buildExpectedResourceTypeDefinition("test.service.com/TestResource", []string{
						"test.service.com/testresources.get",
						"test.service.com/testresources.list",
					}),
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var written []*openfgav1.TypeDefinition

			mockClient := &MockOpenFGAServiceClient{
				ReadAuthorizationModelsFunc: func(ctx context.Context, in *openfgav1.ReadAuthorizationModelsRequest, opts ...grpc.CallOption) (*openfgav1.ReadAuthorizationModelsResponse, error) {
					return &openfgav1.ReadAuthorizationModelsResponse{
						AuthorizationModels: []*openfgav1.AuthorizationModel{{Id: "test-model-id"}},
					}, nil
				},
				ReadAuthorizationModelFunc: func(ctx context.Context, in *openfgav1.ReadAuthorizationModelRequest, opts ...grpc.CallOption) (*openfgav1.ReadAuthorizationModelResponse, error) {
					return &openfgav1.ReadAuthorizationModelResponse{AuthorizationModel: tc.currentModel}, nil
				},
				WriteAuthorizationModelFunc: func(ctx context.Context, in *openfgav1.WriteAuthorizationModelRequest, opts ...grpc.CallOption) (*openfgav1.WriteAuthorizationModelResponse, error) {
					written = in.TypeDefinitions
					return &openfgav1.WriteAuthorizationModelResponse{AuthorizationModelId: "new-model-id"}, nil
				},
			}

			reconciler := &AuthorizationModelReconciler{StoreID: "test-store", OpenFGA: mockClient}
			ctx := logf.IntoContext(context.Background(), logf.Log)
			require.NoError(t, reconciler.ReconcileAuthorizationModel(ctx, protectedResources))

			// After a successful write OpenFGA holds the written model, so
			// current must match it rather than the model read beforehand.
			held := len(tc.currentModel.TypeDefinitions)
			if written != nil {
				held = len(written)
			}
			assert.Equal(t, float64(held),
				gaugeValue(t, authorizationModelTypes.WithLabelValues("current")),
				"current must report the type count OpenFGA holds")

			// Merged is what the reconciler would send, which on both paths
			// equals the model OpenFGA holds once the reconcile returns.
			assert.Equal(t, float64(held),
				gaugeValue(t, authorizationModelTypes.WithLabelValues("merged")),
				"merged must report the type count the next write would send")
		})
	}
}

// gaugeValue reads a gauge without importing prometheus/testutil, which would
// add a module requirement for a single assertion.
func gaugeValue(t *testing.T, g prometheus.Gauge) float64 {
	t.Helper()

	var m dto.Metric
	require.NoError(t, g.Write(&m))
	return m.GetGauge().GetValue()
}
