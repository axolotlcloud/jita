package talos

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// Revoking a NodeMaintenance or ClearFence cancels its in-flight work and
// leaves the terminal status to the serialized reconciler.
func TestRevokeLeavesStatusToReconciler(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	for _, op := range []v1alpha1.TalosUpgradeOperation{v1alpha1.TalosOperationNodeMaintenance, v1alpha1.TalosOperationClearFence} {
		for _, phase := range []v1alpha1.TalosUpgradePhase{v1alpha1.TalosUpgradePhaseAuthorized, v1alpha1.TalosUpgradePhaseRunning} {
			t.Run(string(op)+"/"+string(phase), func(t *testing.T) {
				testRevokeLeavesStatus(t, scheme, op, phase)
			})
		}
	}
}

func testRevokeLeavesStatus(t *testing.T, scheme *runtime.Scheme, op v1alpha1.TalosUpgradeOperation, phase v1alpha1.TalosUpgradePhase) {
	tu := nmUpgrade(v1alpha1.TalosNodeMaintenanceReboot)
	tu.Name, tu.UID = "nm-revoke", "uid-nm-revoke"
	if op == v1alpha1.TalosOperationClearFence {
		tu.Spec.Operation, tu.Spec.NodeMaintenance = op, nil
		tu.Spec.ClearFence = &v1alpha1.TalosClearFenceSpec{TargetUpgrade: "fenced"}
	}
	tu.Status = v1alpha1.TalosUpgradeStatus{Phase: phase, AccessRequestName: "ar", AccessRequestUID: "ar-uid"}
	fc := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.TalosUpgrade{}).WithObjects(tu).Build()
	p := New(Options{UpgradeNamespace: tu.Namespace, Clock: time.Now})
	p.Client, p.APIReader = fc, fc
	var revoked []types.UID
	p.OnRevokeUpgrade = func(uid, arUID types.UID) { revoked = append(revoked, uid, arUID) }
	ar := &v1alpha1.AccessRequest{ObjectMeta: metav1.ObjectMeta{Name: "ar", Namespace: tu.Namespace, UID: "ar-uid"}}
	if err := p.Revoke(context.Background(), ar, ControllerGrantRef(tu.Namespace, tu.Name, tu.UID)); err != nil {
		t.Fatal(err)
	}
	if len(revoked) != 2 || revoked[0] != tu.UID || revoked[1] != "ar-uid" {
		t.Fatalf("OnRevokeUpgrade calls = %v", revoked)
	}
	var got v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != phase || got.Status.CompletedAt != nil {
		t.Fatalf("Revoke wrote status: phase=%s", got.Status.Phase)
	}
}
