package main

import data.policy.changes
import data.policy.envelopes
import data.policy.identity
import data.policy.ownership

# Precedence hierarchy:
# 1. Malformed top-level plan fails closed.
# 2. Unconditional ownership boundaries (OIDC, Proxmox access).
# 3. Controller identity gate (AWS IAM / Roles Anywhere).
# 4. Deletion approval validation.
# 5. Resource change guardrails.

stage_1_malformed if {
	count(envelopes.malformed_errors) > 0
}

stage_2_ownership if {
	not stage_1_malformed
	count(ownership.failures) > 0
}

stage_3_identity if {
	not stage_1_malformed
	not stage_2_ownership
	count(identity.failures) > 0
}

stage_4_deletion_approval if {
	not stage_1_malformed
	not stage_2_ownership
	not stage_3_identity
	count(changes.deletion_approval_errors) > 0
}

stage_5_changes if {
	not stage_1_malformed
	not stage_2_ownership
	not stage_3_identity
	not stage_4_deletion_approval
}

deny contains msg if {
	stage_1_malformed
	some err in envelopes.malformed_errors
	msg := sprintf("malformed plan; owner intervention required to verify identity tracking: %s", [err])
}

deny contains msg if {
	stage_2_ownership
	some msg in ownership.failures
}

deny contains msg if {
	stage_3_identity
	some msg in identity.failures
}

deny contains msg if {
	stage_4_deletion_approval
	some msg in changes.deletion_approval_errors
}

deny contains msg if {
	stage_5_changes
	some msg in changes.failures
}
