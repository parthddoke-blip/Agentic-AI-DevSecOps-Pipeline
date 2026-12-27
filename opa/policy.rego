package devsecops.deployment

default allow = false

# Allow deployment only if no critical vulnerabilities and image is signed
allow {
    not has_critical_vulnerabilities
    is_signed
}

has_critical_vulnerabilities {
    input.vulnerabilities[_].severity == "CRITICAL"
}

is_signed {
    input.signature.verified == true
}
