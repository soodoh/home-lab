package main

files := {item.path: item.contents | some item in input}

infra_doc := files["services/infra.yml"]

included_compose_paths := [trim_prefix(p, "./") | some p in files["docker-compose.yml"].include; is_string(p)]

service_env_names(service) := {split(entry, "=")[0] |
	some entry in service.environment
	is_string(entry)
} if {
	is_array(service.environment)
} else := object.keys(service.environment) if {
	is_object(service.environment)
} else := set()
