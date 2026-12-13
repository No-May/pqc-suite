#!/usr/bin/env bash
# Valide un CBOM emis par pqc-scan contre le schema CycloneDX 1.6 officiel.
#
# Usage : scripts/validate-cbom.sh <repertoire-des-schemas> <cbom.json>
#
# Le repertoire doit contenir bom-1.6.schema.json, spdx.schema.json et
# jsf-0.82.schema.json, a telecharger depuis
# https://github.com/CycloneDX/specification/tree/master/schema (les trois : le
# schema principal reference les deux autres). Le script ne telecharge rien :
# le projet ne fait aucun appel reseau, et un outil de controle qui en ferait un
# n'aurait pas sa place dans une CI air-gap.
#
# Prerequis : python3 avec les paquets jsonschema (>= 4) et referencing.
#
# Il echoue si un schema manque, si le document n'a aucun composant, ou si le
# document ne valide pas : un controle qui n'a rien verifie ne se declare pas
# satisfait.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage : $0 <repertoire-des-schemas> <cbom.json>" >&2
  exit 2
fi

python3 - "$1" "$2" <<'PY'
import json
import os
import sys

from jsonschema import Draft7Validator
from referencing import Registry, Resource

schema_dir, document_path = sys.argv[1], sys.argv[2]
names = ["bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"]

registry = Registry()
for name in names:
    path = os.path.join(schema_dir, name)
    if not os.path.isfile(path):
        sys.exit(f"schema absent : {path}")
    with open(path, encoding="utf-8") as handle:
        content = json.load(handle)
    resource = Resource.from_contents(content)
    registry = registry.with_resource(content["$id"], resource)
    registry = registry.with_resource(name, resource)

with open(os.path.join(schema_dir, names[0]), encoding="utf-8") as handle:
    schema = json.load(handle)
with open(document_path, encoding="utf-8") as handle:
    document = json.load(handle)

components = document.get("components", [])
if not components:
    sys.exit("aucun composant : le document n'a rien a valider")

errors = list(Draft7Validator(schema, registry=registry).iter_errors(document))
for error in errors[:20]:
    print(f"{list(error.absolute_path)}: {error.message[:200]}", file=sys.stderr)
if errors:
    sys.exit(f"{len(errors)} erreur(s) de validation")
print(f"valide : {len(components)} composant(s), CycloneDX 1.6")
PY
