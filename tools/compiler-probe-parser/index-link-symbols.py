#!/usr/bin/env python3
"""Read GNU/ELF library symbols and resolve simple GNU ld input scripts.

This is an inventory builder, not a linker. The result distinguishes complete
input discovery from partial discovery and does not model archive extraction
order, relocations, version scripts, or arbitrary linker scripts.
"""
from pathlib import Path
import functools
import re
import subprocess

@functools.lru_cache(maxsize=None)
def elf_symbols(path):
    path = Path(path)
    try:
        with path.open("rb") as f:
            magic = f.read(8)
    except OSError:
        return None
    if magic.startswith(b"\x7fELF"):
        # A shared object only exposes its dynamic symbol table. Relocatable
        # objects have a regular symbol table.
        with path.open("rb") as f:
            head = f.read(20)
        byte_order = "little" if head[5] == 1 else "big"
        elf_type = int.from_bytes(head[16:18], byte_order)
        args = ["--dyn-syms"] if elf_type == 3 else ["--syms"]
    elif magic == b"!<arch>\n":
        args = ["--syms"]
    else:
        return None
    proc = subprocess.run(["readelf", "--wide", *args, str(path)], text=True, capture_output=True)
    if proc.returncode:
        return None
    symbols = set()
    for line in proc.stdout.splitlines():
        # Num Value Size Type Bind Vis Ndx Name
        fields = line.split()
        if len(fields) < 8 or not fields[0].endswith(":"):
            continue
        _, _, _, kind, binding, visibility, section, name, *_ = fields
        if binding not in {"GLOBAL", "WEAK", "UNIQUE"} or visibility not in {"DEFAULT", "PROTECTED"} or section == "UND":
            continue
        if kind in {"SECTION", "FILE"}:
            continue
        # Only the default symbol version binds an unversioned reference.
        if "@@" in name:
            name = name.split("@@", 1)[0]
        elif "@" in name:
            continue
        symbols.add(name)
    return frozenset(symbols)

def find_library(name, directories, static=False):
    if name.startswith(":"):
        filenames = [name[1:]]
    elif static:
        filenames = ["lib" + name + ".a"]
    else:
        filenames = ["lib" + name + ".so", "lib" + name + ".a"]
    for directory in directories:
        for filename in filenames:
            path = directory / filename
            if path.is_file():
                return path.resolve()
    return None

def script_inputs(path):
    """Recognize INPUT/GROUP/AS_NEEDED and OUTPUT_FORMAT in ld scripts."""
    try:
        data = path.read_text()
    except (OSError, UnicodeError):
        return None
    data = re.sub(r"/\*.*?\*/", "", data, flags=re.S)
    tokens = re.findall(r'"[^"]*"|[(),;]|[^\s(),;]+', data)
    inputs = []
    pos = 0

    def group():
        nonlocal pos
        if pos >= len(tokens) or tokens[pos] != "(":
            return False
        pos += 1
        while pos < len(tokens) and tokens[pos] != ")":
            token = tokens[pos]
            pos += 1
            if token == "AS_NEEDED":
                if not group():
                    return False
            elif token in {",", ";"}:
                continue
            elif token == "(":
                return False
            else:
                inputs.append(token.strip('"'))
        if pos >= len(tokens):
            return False
        pos += 1
        return True

    while pos < len(tokens):
        token = tokens[pos]
        pos += 1
        if token in {"INPUT", "GROUP"}:
            if not group():
                return None
        elif token in {"OUTPUT_FORMAT", "OUTPUT_ARCH"}:
            if pos >= len(tokens) or tokens[pos] != "(":
                return None
            try:
                pos = tokens.index(")", pos + 1) + 1
            except ValueError:
                return None
        elif token != ";":
            return None
    return inputs or None

def link_inventory(argv, default_directories, default_inputs, working_directory):
    """Index the explicit and configured default inputs of one link request.

    default_inputs is the toolchain's configured list of startup objects and
    default libraries; callers must supply that from the driver/specs.
    """
    search = []
    explicit = []
    complete = True
    no_defaults = False
    no_start = False
    static = False
    i = 0
    while i < len(argv):
        arg = argv[i]
        i += 1
        if arg in {"-o", "-I", "-D", "-U", "-isystem", "-iquote", "-idirafter", "-x", "-z", "-include", "-imacros"}:
            i += 1
        elif arg.startswith("-L"):
            if arg == "-L":
                if i >= len(argv):
                    complete = False
                    break
                arg = "-L" + argv[i]
                i += 1
            search.append((working_directory / arg[2:]).resolve())
        elif arg.startswith("-l"):
            if arg == "-l":
                if i >= len(argv):
                    complete = False
                    break
                arg = "-l" + argv[i]
                i += 1
            explicit.append(("library", arg[2:]))
        elif arg == "-static":
            static = True
        elif arg in {"-nostdlib", "-nodefaultlibs", "-nostartfiles"}:
            no_defaults |= arg in {"-nostdlib", "-nodefaultlibs"}
            no_start |= arg in {"-nostdlib", "-nostartfiles"}
        elif arg in {"-shared", "-r", "-pie", "-no-pie", "-static-pie", "-pthread", "-pthreads", "-fopenmp", "-fopenacc", "-pg", "-flto"} or arg.startswith(("-fsanitize=", "-fprofile-", "-specs=", "--sysroot=", "-B", "-Xlinker", "-fuse-ld=")) and arg != "-fuse-ld=bfd":
            # These can change the driver's default input set or resolution.
            complete = False
        elif arg.startswith("-Wl,"):
            words = arg[4:].split(",")
            if not (words[0] == "-rpath-link" and len(words) == 2 or words == ["--allow-shlib-undefined"] or words == ["--fatal-warnings"]):
                complete = False
        elif arg.startswith("@"):
            complete = False
        elif not arg.startswith("-") and Path(arg).suffix in {".a", ".so", ".o", ".lo"}:
            explicit.append(("path", arg))
        elif not arg.startswith("-") and re.search(r"\.so\.\d", arg):
            explicit.append(("path", arg))
    directories = list(dict.fromkeys(search + list(default_directories)))
    paths = []
    for kind, name in explicit:
        path = find_library(name, directories, static) if kind == "library" else (working_directory / name).resolve()
        if path is None or not path.is_file():
            complete = False
        else:
            paths.append(path)
    for name in default_inputs:
        is_start = name.endswith(".o")
        if (is_start and no_start) or (not is_start and no_defaults):
            continue
        if name.startswith("-l"):
            path = find_library(name[2:], directories, static)
        else:
            path = next((directory / name for directory in directories if (directory / name).is_file()), None)
        if path is None:
            complete = False
        else:
            paths.append(path.resolve())
    seen = set()
    symbols = set()

    def index(path):
        nonlocal complete
        path = path.resolve()
        if path in seen:
            return
        seen.add(path)
        exports = elf_symbols(path)
        if exports is not None:
            symbols.update(exports)
            return
        inputs = script_inputs(path)
        if inputs is None:
            complete = False
            return
        for item in inputs:
            if item.startswith("-l"):
                child = find_library(item[2:], [path.parent, *directories], static)
            elif item.startswith("="):
                # Sysroot-relative scripts need a driver-supplied root.
                child = None
            else:
                candidate = Path(item)
                if candidate.is_absolute():
                    child = candidate if candidate.is_file() else None
                else:
                    child = next((directory / candidate for directory in [path.parent, *directories] if (directory / candidate).is_file()), None)
            if child is None:
                complete = False
            else:
                index(child)

    for path in paths:
        index(path)
    return symbols, complete, sorted(map(str, seen))
