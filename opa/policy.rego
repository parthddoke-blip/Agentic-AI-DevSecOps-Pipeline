package devsecops.deployment

default allow = false

# Allow deployment only if no critical vulnerabilities and image is signed
allow if {
    not has_critical_vulnerabilities
    is_signed
}

has_critical_vulnerabilities if {
    input.vulnerabilities[_].severity == "CRITICAL"
}

is_signed if {
    input.signature.verified == true
}
