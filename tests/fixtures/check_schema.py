#!/usr/bin/env python3
"""Check JSON documents against a schema of docs/schema (stdlib only).

  check_schema.py SCHEMA DOCUMENT...

Knows exactly the keywords lib/json.sh writes and refuses any other. Stricter
than the schema itself: a field that is not published is an error, so a new
field cannot be added without publishing it.
"""
import json
import sys

KNOWN = {"$schema", "title", "description", "type", "required", "properties", "items", "maxItems", "enum"}
TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}


def check(schema, value, path, out):
    unknown = set(schema) - KNOWN
    if unknown:
        out.append("%s: schema keyword %s not supported" % (path, sorted(unknown)))
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(TYPES[t](value) for t in types):
            out.append("%s: %r is not %s" % (path, value, "/".join(types)))
            return
    if "enum" in schema and value not in schema["enum"]:
        out.append("%s: %r is not one of %s" % (path, value, schema["enum"]))
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for k, v in value.items():
            if k in props:
                check(props[k], v, path + "." + k, out)
            else:
                out.append("%s.%s: not in the schema" % (path, k))
        for k in schema.get("required", []):
            if k not in value:
                out.append("%s.%s: missing" % (path, k))
    elif isinstance(value, list):
        if len(value) > schema.get("maxItems", len(value)):
            out.append("%s: %d items" % (path, len(value)))
        for i, v in enumerate(value):
            check(schema.get("items", {}), v, "%s[%d]" % (path, i), out)


def unique(pairs):
    d = dict(pairs)
    if len(d) != len(pairs):
        raise ValueError("duplicate key in %s" % [k for k, _ in pairs])
    return d


def main():
    with open(sys.argv[1], encoding="utf-8") as f:
        schema = json.load(f)
    bad = 0
    for name in sys.argv[2:]:
        out = []
        try:
            with open(name, "rb") as f:
                doc = json.loads(f.read().decode("utf-8"), object_pairs_hook=unique)
            check(schema, doc, "$", out)
        except ValueError as e:
            out.append("not a JSON document: %s" % e)
        for line in out[:20]:
            print("%s: %s" % (name, line), file=sys.stderr)
        bad += len(out)
    sys.exit(1 if bad else 0)


main()
