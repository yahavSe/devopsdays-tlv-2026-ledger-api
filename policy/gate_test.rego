package lab.gate

import rego.v1

# --- helpers ---

good_build_identity := {
	"kind": "build-identity",
	"verified": true,
	"signer": "test-signer",
	"predicate": {"signatureVerified": true, "tree": "abc123"},
}

good_unit_test := {
	"kind": "unit-test",
	"verified": true,
	"signer": "test-signer",
	"predicate": {"failed": 0},
}

good_security_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "test-signer",
	"predicate": {"critical": 0, "high": 0},
}

# --- allow ---

test_allow_dev if {
	allow with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
}

test_allow_staging if {
	allow with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan],
	}
}

# --- deny: no build-identity ---

test_deny_no_build_identity if {
	deny["no verified build-identity evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_unit_test],
	}
}

# --- deny: signatureVerified false ---

test_deny_signature_false if {
	deny["build-identity signatureVerified is false"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [{
			"kind": "build-identity",
			"verified": true,
			"signer": "test-signer",
			"predicate": {"signatureVerified": false, "tree": "abc123"},
		}, good_unit_test],
	}
}

# --- deny: wrong tree ---

test_deny_wrong_tree if {
	deny["build-identity belongs to different content"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [{
			"kind": "build-identity",
			"verified": true,
			"signer": "test-signer",
			"predicate": {"signatureVerified": true, "tree": "different"},
		}, good_unit_test],
	}
}

# --- deny: no unit-test ---

test_deny_no_unit_test if {
	deny["no verified unit-test evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity],
	}
}

# --- deny: unit-test failures ---

test_deny_unit_test_failures if {
	deny["unit-test has failures"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, {
			"kind": "unit-test",
			"verified": true,
			"signer": "test-signer",
			"predicate": {"failed": 2},
		}],
	}
}

# --- deny: no security-scan on STAGING ---

test_deny_no_security_scan_staging if {
	deny["no verified security-scan evidence"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
}

test_no_deny_no_security_scan_dev if {
	not deny["no verified security-scan evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
}

# --- deny: critical findings on STAGING ---

test_deny_critical_findings if {
	deny["security-scan has critical findings"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, {
			"kind": "security-scan",
			"verified": true,
			"signer": "test-signer",
			"predicate": {"critical": 1, "high": 0},
		}],
	}
}

test_no_deny_critical_findings_dev if {
	not deny["security-scan has critical findings"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
}

# --- PROD: release-approval ---

good_release_approval := {
	"kind": "release-approval",
	"verified": true,
	"signer": "test-signer",
	"predicate": {"approver": "Rita Release-Manager", "role": "Release Manager", "ticket": "CHG0012345"},
}

developer_approval := {
	"kind": "release-approval",
	"verified": true,
	"signer": "test-signer",
	"predicate": {"approver": "Dave Developer", "role": "Developer", "ticket": "CHG0012345"},
}

test_allow_prod if {
	allow with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan, good_release_approval],
	}
}

test_deny_prod_no_approval if {
	deny["no verified release-approval evidence"] with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan],
	}
}

test_deny_prod_wrong_role if {
	prod_input := {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan, developer_approval],
	}
	msgs := deny with input as prod_input
	some msg in msgs
	startswith(msg, "no release-approval by a Release Manager")
}

test_no_deny_prod_no_approval_on_staging if {
	not deny["no verified release-approval evidence"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan],
	}
}
