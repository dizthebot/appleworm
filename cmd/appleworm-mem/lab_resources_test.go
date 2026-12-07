package main

import "testing"

func TestLoadLabResourcesDefaultsToRepoConfig(t *testing.T) {
	t.Setenv("APPLEWORM_LAB_RESOURCES_CONFIG", "")
	t.Setenv("APPLEWORM_LAB_RESOURCES_HOST_VERSION", "99.0")
	t.Setenv("APPLEWORM_LAB_RESOURCES_HOST_BUILD", "99Z999")

	res, err := loadLabResources("")
	if err != nil {
		t.Fatalf("loadLabResources default: %v", err)
	}
	if res.Tart.SIPOnBase == "" {
		t.Fatalf("default lab resources missing SIP-on base: %+v", res.Tart)
	}
	if res.Tart.SIPOffBase == "" {
		t.Fatalf("default lab resources missing SIP-off base: %+v", res.Tart)
	}
}
