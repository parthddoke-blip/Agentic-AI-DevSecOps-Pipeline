package pipeline

import rego.v1

default allow := false

deny contains "security scan did not complete successfully" if {
	not is_string(input.securityReport.status)
}

deny contains "security scan did not complete successfully" if {
	input.securityReport.status != "completed"
}

deny contains "security report findings must be an array" if {
	not is_array(input.securityReport.findings)
}

deny contains "security report contains a high or critical finding" if {
	some finding in input.securityReport.findings
	finding.severity in {"high", "critical"}
}

deny contains "commit SHA is missing or does not match the policy input" if {
	not is_string(input.expectedCommitSha)
}

deny contains "build metadata commit SHA is missing" if {
	not is_string(input.buildMetadata.commitSha)
}

deny contains "build metadata commit SHA does not match the policy input" if {
	input.buildMetadata.commitSha != input.expectedCommitSha
}

deny contains "image tag is missing" if {
	not is_string(input.buildMetadata.image.tag)
}

deny contains "image tag does not match the commit SHA" if {
	input.buildMetadata.image.tag != input.expectedCommitSha
}

deny contains "image reference is missing" if {
	not is_string(input.buildMetadata.image.reference)
}

deny contains "image reference does not use the expected commit tag" if {
	input.buildMetadata.image.reference != sprintf("sentinel-supply-chain:%s", [input.expectedCommitSha])
}

allow if {
	count(deny) == 0
}
