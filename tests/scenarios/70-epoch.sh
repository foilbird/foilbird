# SPDX-License-Identifier: Apache-2.0
# var-epoch: EPOCH_VERSION is a release of PCR epoch EPOCH (2, min version EPOCH_VERSION). Checks: stage (with the
# enroll of the new epoch), shutdown, boot_check (booted EPOCH_VERSION, /var opened), auto-raise (the release raises
# the floor to EPOCH_VERSION itself after its commit, FOILBIRD_RAISE_ON_COMMIT), raise-negative (RaiseMinVersion: reader
# and controller PermissionDenied, operator with a wrong expect_booted refused), raise (repeated: nothing to wipe, floor
# EPOCH_VERSION), rollback-refused (Rollback to the older epoch: BELOW_MIN_VERSION or EPOCH_NOT_ENROLLED), old-refused
# (StageUpdate BASE_VERSION: BELOW_MIN_VERSION), after a reboot boot_check and floor-kept.
# Starts after 60-t7. The epoch phase of the release test.

scenario_epoch() {
  channel_need || return 0
  node_ensure t7 || return 0
  node_step_epoch || node_failed epoch
}
