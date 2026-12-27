package openfga

import (
	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

// authorizationModelTypes reports how many type definitions the authorization
// model carries, in both the state OpenFGA serves and the state the next write
// would send.
//
// OpenFGA rejects a WriteAuthorizationModel whose type count exceeds the
// server's maxTypesPerAuthorizationModel with exceeded_entity_limit, and every
// policy binding then fails to apply. The merged count climbing toward that
// limit is the only advance warning there is, so it is exported as a gauge and
// alerted on before the write starts failing.
var authorizationModelTypes = prometheus.NewGaugeVec(
	prometheus.GaugeOpts{
		Name: "openfga_authorization_model_types",
		Help: "Number of type definitions in the authorization model. state=current is the model OpenFGA serves, state=merged is what the next write would send.",
	},
	[]string{"state"},
)

var comparedTuplesRemoved = prometheus.NewCounterVec(
	prometheus.CounterOpts{
		Name: "openfga_target_comparison_removed_tuples_total",
		Help: "Permission tuples removed because no binding on their target grants them, by target kind.",
	},
	[]string{"target_kind"},
)

func init() {
	ctrlmetrics.Registry.MustRegister(authorizationModelTypes, comparedTuplesRemoved)
}
