# Independently owned root: uses AUTHENTIK_ACCESS_BACKEND_BUCKET, never TF_BACKEND_BUCKET.
# Excluded from batch runs unless HOME_LAB_OWNER_ROOT=true is explicitly set.
include "root" {
  path = find_in_parent_folders("root.hcl")
}

exclude {
  if      = get_env("HOME_LAB_OWNER_ROOT", "") != "true"
  actions = ["all"]
}
