package devsecops.deployment

import rego.v1

default allow := false

# Allow deployment only if no critical vulnerabilities and image is signed
allow if {
    not has_critical_vulnerabilities
    is_signed
}

has_critical_vulnerabilities if {
    some vulnerability in input.vulnerabilities
    vulnerability.severity == "CRITICAL"
}

is_signed if {
    input.signature.verified == true
}
