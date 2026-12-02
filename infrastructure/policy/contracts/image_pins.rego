package main

image_pin_re := `^\S+:[^@\s]+@sha256:[0-9a-f]{64}$`

wolf_source_re := `^ghcr\.io/games-on-whales/[a-z0-9-]+:[a-zA-Z0-9._-]+$`

# Every docker-compose.yml include entry must be a plain string path so none bypass scans.
deny contains "compose: docker-compose.yml include entries must be string paths" if {
	"docker-compose.yml" in object.keys(files)
	includes := object.get(files["docker-compose.yml"], "include", [])
	some p in includes
	not is_string(p)
}

# Every file included by docker-compose.yml must be present in the evaluated bundle.
deny contains sprintf("compose: included file %s missing from policy input", [path]) if {
	some path in included_compose_paths
	not (path in object.keys(files))
}

# Root docker-compose.yml must compose services via included files so none bypass contract scans.
deny contains "compose: root docker-compose.yml must declare services via included files" if {
	"docker-compose.yml" in object.keys(files)
	count(object.get(files["docker-compose.yml"], "services", {})) > 0
}

# Every Compose service image (including standalone Komodo) must retain both a tag and an exact lowercase SHA-256 digest.
all_pinned_compose_paths := array.concat(included_compose_paths, [p | p := "komodo/compose.yml"; p in object.keys(files)])

deny contains sprintf("compose_image_pins: %s (%s) must pin tag and sha256 digest", [name, path]) if {
	some path in all_pinned_compose_paths
	doc := files[path]
	some name, svc in object.get(doc, "services", {})
	img := object.get(svc, "image", null)
	not valid_pinned_image(img)
}

valid_pinned_image(img) if {
	is_string(img)
	regex.match(image_pin_re, img)
}

# Service names must be unique across included Compose files and match host admission count.
all_compose_service_entries := [[path, name] |
	some path in included_compose_paths
	some name, _ in object.get(files[path], "services", {})
]

all_compose_service_names := {entry[1] | some entry in all_compose_service_entries}

deny contains "compose: duplicate service name across included compose files" if {
	count(all_compose_service_entries) != count(all_compose_service_names)
}

deny contains sprintf("compose: host expected_service_count (%v) != declared (%d)", [expected, count(all_compose_service_names)]) if {
	"ansible/inventory/host_vars/docker-host.yml" in object.keys(files)
	expected := object.get(files["ansible/inventory/host_vars/docker-host.yml"], "compose_native_expected_service_count", null)
	expected != count(all_compose_service_names)
}

# Wolf spawned-application image pins (services/data/wolf/security.json).
wolf_security_path := "services/data/wolf/security.json"

deny contains "wolf_image_pins: image_pins must be a non-empty list" if {
	wolf_security_path in object.keys(files)
	pins := object.get(files[wolf_security_path], "image_pins", null)
	not valid_wolf_pins_list(pins)
}

valid_wolf_pins_list(pins) if {
	is_array(pins)
	count(pins) > 0
}

deny contains "wolf_image_pins: invalid pin entry shape or unpinned/retargeted image" if {
	wolf_security_path in object.keys(files)
	pins := object.get(files[wolf_security_path], "image_pins", null)
	valid_wolf_pins_list(pins)
	some pin in pins
	not valid_wolf_pin(pin)
}

valid_wolf_pin(pin) if {
	is_object(pin)
	source := object.get(pin, "source", null)
	image := object.get(pin, "image", null)
	is_string(source)
	is_string(image)
	regex.match(wolf_source_re, source)
	regex.match(image_pin_re, image)
	startswith(image, concat("", [source, "@sha256:"]))
}

deny contains "wolf_image_pins: duplicate source entry" if {
	wolf_security_path in object.keys(files)
	pins := object.get(files[wolf_security_path], "image_pins", null)
	valid_wolf_pins_list(pins)
	every pin in pins {
		valid_wolf_pin(pin)
	}
	sources := {pin.source | some pin in pins}
	count(sources) != count(pins)
}
