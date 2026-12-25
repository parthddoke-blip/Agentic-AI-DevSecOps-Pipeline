package pipeline

import rego.v1

valid_input := {
	"expectedCommitSha": "abc123",
	"securityReport": {
		"status": "completed",
		"findings": [],
	},
	"buildMetadata": {
		"commitSha": "abc123",
		"image": {
			"tag": "abc123",
			"reference": "sentinel-supply-chain:abc123",
		},
	},
}

test_allows_safe_verified_build if {
	allow with input as valid_input
}

test_denies_high_severity_finding if {
	not allow with input as object.union(valid_input, {
		"securityReport": {
			"status": "completed",
			"findings": [{"severity": "high"}],
		},
	})
}

test_denies_failed_scan if {
	not allow with input as object.union(valid_input, {
		"securityReport": {
			"status": "failed",
			"findings": [],
		},
	})
}

test_denies_commit_mismatch if {
	not allow with input as object.union(valid_input, {
		"buildMetadata": {
			"commitSha": "different",
			"image": {
				"tag": "different",
				"reference": "sentinel-supply-chain:different",
			},
		},
	})
}
