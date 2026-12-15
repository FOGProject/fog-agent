package main

import "testing"

func TestBlockedReasonHint(t *testing.T) {
	for _, reason := range []string{
		"directory_membership_unknown",
		"directory_role_unsupported",
		"directory_dc_unreachable",
		"directory_domain_mismatch",
		"directory_secure_channel_unknown",
		"directory_observation_unknown",
		"directory_observation_required",
		"directory_local_operation_requires_review",
	} {
		if blockedReasonHint(reason) == "" {
			t.Errorf("blockedReasonHint(%q) is empty", reason)
		}
	}
	for _, reason := range []string{"directory_task_unknown", "", "nope"} {
		if h := blockedReasonHint(reason); h != "" {
			t.Errorf("blockedReasonHint(%q) = %q, want empty", reason, h)
		}
	}
}
