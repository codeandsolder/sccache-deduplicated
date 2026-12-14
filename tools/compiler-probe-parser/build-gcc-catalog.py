#!/usr/bin/env python3
"""Extract a GCC option/builtin catalog without executing GCC."""
from pathlib import Path
import argparse
import hashlib
import json
import re

def records(path):
    for block in re.split(r"\n\s*\n", path.read_text()):
        lines = [line.strip() for line in block.splitlines() if line.strip() and not line.lstrip().startswith(";")]
        if len(lines) >= 2:
            yield lines[0], lines[1]

def property_value(flags, name):
    match = re.search(r"\b" + name + r"\(([^()]*)\)", flags)
    return match.group(1) if match else None

def catalog(plugin, source, target, frontend):
    options_file = plugin / "options.h"
    data = options_file.read_text().split("enum opt_code", 1)[1].split("\n};", 1)[0]
    installed = set(re.findall(r"^\s*(?:/\*\s*)?OPT_\w+\s*=\s*\d+,.*?/\*\s*(-\S+)\s*\*/", data, re.M))
    if not installed:
        raise ValueError(f"No installed option codes found in {options_file}")
    paths = [source / "common.opt", source / "c-family/c.opt", source / f"config/{target}/{target}.opt"]
    details = {}
    enums = {}
    for path in paths:
        for name, flags in records(path):
            if name == "EnumValue":
                enum, string = property_value(flags, "Enum"), property_value(flags, "String")
                if enum and string:
                    enums.setdefault(enum, set()).add(string)
                continue
            if "-" + name not in installed:
                continue
            details.setdefault("-" + name, []).append(flags)
    result = {}
    langs = {"C", "C++", "ObjC", "ObjC++", "Fortran", "Ada", "D", "Go", "Modula-2", "Rust", "LTO"}
    for spelling in sorted(installed):
        specs = details.get(spelling, [])
        flags = " ".join(specs)
        words = set(re.findall(r"(?:^|\s)([A-Za-z0-9+_-]+)(?=\s|$|\()", flags))
        language_sets = [set(spec.split()) & langs for spec in specs]
        language_set = set().union(*language_sets)
        if "Common" in words or "Driver" in words or "Target" in words:
            language_set.clear()
        enum = property_value(flags, "Enum")
        # GCC enum options can have aliases, combinations and frontend-specific
        # values. A source-derived list is useful, but not a closed domain unless
        # explicitly known to be one. Exact option aliases come from options.h.
        values = sorted(enums[enum]) if enum in enums and "EnumSet" not in words and "EnumBitSet" not in words else None
        result[spelling] = {
            "joined": bool({"Joined", "JoinedOrMissing"} & words) or (not specs and spelling.endswith("=")),
            "separate": "Separate" in words,
            "optional": "JoinedOrMissing" in words or "MissingOk" in words,
            "reject_negative": "RejectNegative" in words,
            "warning": "Warning" in words,
            "languages": sorted(language_set),
            "values": values,
            "unsigned": "UInteger" in words,
            "detailed": bool(specs),
        }
    cores_file = plugin / "config/aarch64/aarch64-cores.def"
    if cores_file.exists():
        cores = re.findall(r'^\s*AARCH64_CORE\("([^"]+)"', cores_file.read_text(), re.M)
        for option in ("-mcpu=", "-mtune="):
            if option in result:
                result[option]["values"] = sorted(set(cores))
                # CPU feature modifiers and -mcpu=native are context-dependent.
                result[option]["open_values"] = True
    # Use the installed builtins.def rather than a list of project-specific
    # probes. Generic builtin registrations with unconditional, ordinary
    # types are positive. More specialized registrations remain candidates.
    builtin_file = plugin / "builtins.def"
    source_text = re.sub(r"/\*.*?\*/", "", builtin_file.read_text(), flags=re.S)
    builtins = {}
    candidates = set()
    for match in re.finditer(r'^\s*(DEF_[A-Z0-9_]+)\s*\(\s*\w+\s*,\s*"([^"]+)"\s*,\s*(\w+)', source_text, re.M):
        kind, name, ty = match.groups()
        if kind == "DEF_SYNC_BUILTIN":
            full = name
        else:
            full = "__builtin_" + name
        candidates.add(full)
        if kind in {"DEF_GCC_BUILTIN", "DEF_LIB_BUILTIN", "DEF_EXT_LIB_BUILTIN", "DEF_C94_BUILTIN", "DEF_C99_BUILTIN", "DEF_C11_BUILTIN", "DEF_C23_BUILTIN", "DEF_C99_C90RES_BUILTIN", "DEF_EXT_C99RES_BUILTIN", "DEF_SYNC_BUILTIN"} and not any(s in ty for s in ("FLOATN", "FLOAT128", "FLOAT16", "FLOAT32", "FLOAT64", "DFLOAT", "DECIMAL", "INT128", "LAST", "TARGET")):
            builtins[full] = True
    # The binary also contains frontend-specific and target-specific names
    # missing from the generic registration table. These are candidates, not
    # proof that a builtin is enabled under a particular option set.
    frontend_bytes = frontend.read_bytes()
    literal_builtins = {name.decode() for name in re.findall(rb"__builtin_[A-Za-z0-9_]+\x00", frontend_bytes)}
    literal_builtins = {name.rstrip("\0") for name in literal_builtins}
    attrs_file = source / "c-family/c-attribs.cc"
    attrs = {}
    if attrs_file.exists():
        for match in re.finditer(r"const struct attribute_spec c_common_(?:gnu|format)_attributes\[\]\s*=\s*\{(.*?)\n\};", attrs_file.read_text(), re.S):
            table = re.sub(r"/\*.*?\*/", "", match.group(1), flags=re.S)
            for name in re.findall(r'\{\s*"([A-Za-z0-9_]+)"\s*,\s*-?\d+', table):
                attrs[name] = True
    version = (plugin / "bversion.h").read_text()
    identity = ".".join(re.search(rf"BUILDING_GCC_{field}\s+(\d+)", version).group(1) for field in ("MAJOR", "MINOR", "PATCHLEVEL"))
    return {
        "identity": f"gcc-{identity}-{target}",
        "complete": True,
        "options": result,
        "builtins": builtins,
        "builtin_candidates": sorted(candidates | literal_builtins),
        "attributes": attrs,
        "provenance": {
            "installed_options_sha256": hashlib.sha256(options_file.read_bytes()).hexdigest(),
            "installed_builtins_sha256": hashlib.sha256(builtin_file.read_bytes()).hexdigest(),
            "frontend_sha256": hashlib.sha256(frontend_bytes).hexdigest(),
            "option_sources": {str(p.relative_to(source)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},
        },
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plugin-include", type=Path, required=True)
    parser.add_argument("--gcc-source", type=Path, required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--frontend", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    data = catalog(args.plugin_include, args.gcc_source, args.target, args.frontend)
    args.output.write_text(json.dumps(data, indent=2) + "\n")
    print(data["identity"], len(data["options"]), "option spellings", sum(spec["detailed"] for spec in data["options"].values()), "detailed rules", len(data["builtins"]), "generic builtins", len(data["builtin_candidates"]), "builtin candidates", len(data["attributes"]), "attributes")

if __name__ == "__main__":
    main()
