package ory

import "testing"

func TestNewAdapterRoutesAdminEndpointsToTheirNativeClients(t *testing.T) {
	const kratosURL = "http://kratos-admin:4434"
	const hydraURL = "http://hydra-admin:4445"

	adapter, err := NewAdapter(Config{
		KratosAdminURL: kratosURL,
		HydraAdminURL:  hydraURL,
		PublicIssuer:   "https://identity.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	if adapter.kratos == nil || adapter.kratos.baseURL != kratosURL {
		t.Fatalf("Kratos admin client endpoint = %v, want %q", adapter.kratos, kratosURL)
	}
	if adapter.hydra == nil || adapter.hydra.baseURL != hydraURL {
		t.Fatalf("Hydra admin client endpoint = %v, want %q", adapter.hydra, hydraURL)
	}
}
