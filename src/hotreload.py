#!/usr/bin/env python3
"""Hot reload C and C++ functions in a process stopped under lldb.

    (lldb) command script import hotreload.py
    (lldb) hotreload path/to/file.cpp [extra compiler flags]

The file is compiled, unchanged, into a shared library and loaded into the
process with dlopen(). Every function the library defines is then matched, by
mangled name, to the copies already in the process, and each old copy gets a
jump to the new one written over its first bytes.
"""

from __future__ import annotations

import bisect
import hashlib
import json
import os
import re
import shlex
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import lldb
except ImportError:
    pass

LIB_PREFIX = "hotreload_"

# Libraries are never unloaded: a frame or a stored function pointer may still
# point into an older one. The count only makes each library's name unique.
_GENERATION = 0

# (source file, variable's symbol name) -> (address, size) of the storage every
# reload of that file uses for the variable.
_DATA_HOME: Dict[Tuple[str, str], Tuple[int, int]] = {}

# Executable pages near the program that hold full-size jumps, for old
# functions too short to hold one themselves. base, size, used.
_ISLANDS: List[Dict[str, int]] = []
# Old function address -> its slot in an island, reused on the next reload.
_ISLAND_SLOT: Dict[int, int] = {}
_BRANCH_REACH = 120 * 1024 * 1024  # an arm64 "b" reaches 128 MB either way

_INIT_FUNCTION_PREFIXES = ("__cxx_global_var_init", "_GLOBAL__sub_I_", "__cxx_global_array_dtor")
_GLOBAL_DEFINITION = re.compile(r"^@([A-Za-z_$][\w$]*) = (.*?)\bglobal\b")
_NOT_A_DEFINITION = {"external", "extern_weak", "appending", "available_externally"}


def _elf_object_sizes(path: Path) -> Dict[str, int]:
    """Sizes of the data symbols an ELF64 little-endian object file defines."""
    data = path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return {}
    (shoff,) = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
    sections = [
        struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)
    ]
    sizes: Dict[str, int] = {}
    for section in sections:
        if section[1] != 2:  # SHT_SYMTAB
            continue
        names_at = sections[section[6]][4]
        for at in range(section[4], section[4] + section[5], 24):
            name_at, info, _other, shndx, _value, size = struct.unpack_from("<IBBHQQ", data, at)
            if info & 0xF != 1 or shndx == 0:  # STT_OBJECT, defined
                continue
            start = names_at + name_at
            sizes[data[start : data.index(b"\0", start)].decode()] = size
    return sizes


def _elf_data_relocations(path: Path) -> List[Tuple[str, int, int, int]]:
    """(symbol, offset, type, addend) for each dynamic relocation of an ELF64 library."""
    data = path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return []
    (shoff,) = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
    sections = [
        struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)
    ]
    found: List[Tuple[str, int, int, int]] = []
    for section in sections:
        if section[1] != 4:  # SHT_RELA
            continue
        symbols = sections[section[6]]
        if symbols[1] != 11:  # SHT_DYNSYM
            continue
        names_at = sections[symbols[6]][4]
        for at in range(section[4], section[4] + section[5], 24):
            offset, info, addend = struct.unpack_from("<QQq", data, at)
            (name_at,) = struct.unpack_from("<I", data, symbols[4] + (info >> 32) * 24)
            start = names_at + name_at
            name = data[start : data.index(b"\0", start)].decode()
            found.append((name, offset, info & 0xFFFFFFFF, addend))
    return found


# Relocations that store a symbol's address: GLOB_DAT and the plain 64-bit one,
# for x86-64 (6, 1) and arm64 (1025, 257).
_ADDRESS_RELOCATIONS = {"x86_64": (6, 1), "aarch64": (1025, 257)}

_SKIPPED_PREFIXES = ("__cxx_global_var_init", "_GLOBAL__", "__cxx_global_array_dtor")


class CompileCommand:
    def __init__(self, args: List[str], directory: Path) -> None:
        self.args = args
        self.directory = directory


class FileHotReload:
    def __init__(self, debugger: Any, result: Any) -> None:
        self.debugger: Any = debugger
        self.result: Any = result
        self.target: Any = debugger.GetSelectedTarget()
        self.process: Any = self.target.GetProcess() if self.target.IsValid() else None
        self.cache_dir: Path = Path(tempfile.gettempdir()) / "lldb_hotreload"
        self.cache_dir.mkdir(exist_ok=True)
        # Variables the last compile defined that had no storage in the process yet.
        self.fresh_data: List[str] = []
        # Placeholder symbol in the last compiled library -> address of the old storage.
        self.kept_data: Dict[str, int] = {}

    def log(self, message: str) -> None:
        self.result.AppendMessage(message)

    # ---- compiling -------------------------------------------------------

    def load_compile_command(self, source_path: Path) -> Optional[CompileCommand]:
        def entry_args(entry: Dict[str, Any]) -> List[str]:
            # "arguments" is exact; "command" is a shell string.
            return entry.get("arguments") or shlex.split(entry.get("command", ""))

        dirs: List[Path] = []
        for start in (Path.cwd(), source_path.parent):
            current: Path = start
            for _ in range(8):
                if current not in dirs:
                    dirs.append(current)
                if current.parent == current:
                    break
                current = current.parent

        for d in dirs:
            database: Path = d / "compile_commands.json"
            if not database.exists():
                continue
            try:
                with open(database) as f:
                    entries = json.load(f)
            except (json.JSONDecodeError, IOError):
                continue
            by_name: Optional[CompileCommand] = None
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                file_field: str = entry.get("file", "")
                entry_dir: Path = Path(entry.get("directory", "."))
                if not entry_dir.is_absolute():
                    entry_dir = d / entry_dir
                args = entry_args(entry)
                if not args:
                    continue
                # Two files with the same name in different directories are
                # common, so a full path match wins over a name match.
                if (entry_dir / file_field).resolve() == source_path:
                    return CompileCommand(args, entry_dir)
                if by_name is None and Path(file_field).name == source_path.name:
                    by_name = CompileCommand(args, entry_dir)
            if by_name:
                return by_name
        return None

    def compile_to_shared_lib(
        self, source_path: Path, extra_flags: List[str]
    ) -> Optional[Path]:
        global _GENERATION

        command = self.load_compile_command(source_path)
        if command is None:
            is_c = source_path.suffix == ".c"
            command = CompileCommand(
                ["clang", "-g", "-O0"] if is_c else ["clang++", "-std=c++17", "-g", "-O0"],
                source_path.parent,
            )
            self.log(f"  No compile_commands.json entry: using {' '.join(command.args)}")

        # Wrapper scripts (ccache-like) may name the real compiler with --cc=.
        compiler: str = command.args[0]
        for flag in command.args:
            if flag.startswith("--cc="):
                compiler = flag.split("=", 1)[1]
                break

        # Drop what names an input or an output; keep every other flag.
        flags: List[str] = []
        skip_next = False
        for flag in command.args[1:]:
            if skip_next:
                skip_next = False
                continue
            if flag in ("-o", "-MF", "-MT", "-MQ"):
                skip_next = True
                continue
            if flag in ("-c", "-MD", "-MMD", "-MP"):
                continue
            if flag.endswith((".cpp", ".cc", ".c", ".cxx", ".o", ".a")):
                continue
            if flag.startswith(("--cc=", "--log-")):
                continue
            flags.append(flag)

        with open(source_path, "rb") as f:
            content_hash: str = hashlib.md5(f.read()).hexdigest()[:8]
        _GENERATION += 1
        base = self.cache_dir / f"{LIB_PREFIX}{source_path.stem}_{content_hash}_{_GENERATION}"
        obj: Path = base.with_suffix(".o")
        lib: Path = base.with_suffix(".so")

        env = os.environ.copy()
        env["PATH"] = env.get("PATH", "") + ":/usr/bin:/usr/local/bin"
        cwd = command.directory if command.directory.is_dir() else None

        def run(cmd: List[str]) -> bool:
            self.log(f"  → {' '.join(cmd)}")
            try:
                done = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=300, env=env, cwd=cwd
                )
            except FileNotFoundError:
                self.log(f"✗ Compiler not found: {compiler}")
                return False
            except subprocess.TimeoutExpired:
                self.log("✗ Compiler timed out")
                return False
            if done.returncode != 0:
                self.log(f"✗ Compilation failed:\n{done.stderr}")
                return False
            return True

        # Flags given on the command line come last so they override.
        # -MMD lists the user headers the file includes, to find edited ones.
        compile_flags = [*flags, *extra_flags, "-fPIC"]
        objects: List[str] = [str(obj)]
        link_flags: List[str] = []
        self.fresh_data = []
        self.kept_data = {}

        ir: Path = base.with_suffix(".ll")
        if self.can_keep_data(compiler, env) and run(
            [compiler, "-S", "-emit-llvm", *compile_flags, "-MMD", "-o", str(ir), str(source_path)]
        ):
            # Compiled through LLVM IR so that variables which already exist in
            # the process can be redirected to their old storage.
            from_ir = [*compile_flags, "-Wno-unused-command-line-argument", "-Wno-override-module"]
            plain: Path = base.with_suffix(".plain.o")
            if not run([compiler, "-c", *from_ir, "-o", str(plain), str(ir)]):
                return None
            ir = self.keep_existing_data(source_path, ir, _elf_object_sizes(plain), base)
            if not run([compiler, "-c", *from_ir, "-o", str(obj), str(ir)]):
                return None
        else:
            if not run([compiler, "-c", *compile_flags, "-MMD", "-o", str(obj), str(source_path)]):
                return None

        # Compile and link are separate steps: the build's own link flags
        # (sanitizer runtimes, library paths) do not belong on a small shared library.
        if self.is_darwin():
            # The library calls back into the program; those symbols resolve at dlopen.
            link_flags += ["-undefined", "dynamic_lookup"]
        if not run([compiler, "-shared", *link_flags, "-o", str(lib), *objects]):
            return None
        return lib

    # ---- keeping data ----------------------------------------------------

    def can_keep_data(self, compiler: str, env: Dict[str, str]) -> bool:
        if self.is_darwin():
            return False
        try:
            out = subprocess.run(
                [compiler, "--version"], capture_output=True, text=True, timeout=10, env=env
            )
        except (OSError, subprocess.SubprocessError):
            return False
        if "clang" not in (out.stdout + out.stderr).lower():
            self.log("  Not Clang: variables in the reloaded file start over")
            return False
        return True

    def find_old_data(
        self, source_path: Path, name: str, local: bool
    ) -> Optional[Tuple[int, int]]:
        """Address and size of the variable's storage in the process, if it has one."""
        home = _DATA_HOME.get((str(source_path), name))
        if home:
            return home
        scope = lldb.eSymbolContextCompUnit | getattr(lldb, "eSymbolContextVariable", 0)
        matches: List[Tuple[int, int, Optional[str]]] = []
        for module in self.target.module_iter():
            if module.GetFileSpec().GetFilename().startswith(LIB_PREFIX):
                continue
            found = module.FindSymbols(name, lldb.eSymbolTypeData)
            for i in range(found.GetSize()):
                symbol = found.GetContextAtIndex(i).GetSymbol()
                if (symbol.GetMangledName() or symbol.GetName()) != name:
                    continue
                start = symbol.GetStartAddress()
                addr = start.GetLoadAddress(self.target)
                if addr == lldb.LLDB_INVALID_ADDRESS:
                    continue
                size = symbol.GetEndAddress().GetFileAddress() - start.GetFileAddress()
                unit = self.target.ResolveSymbolContextForAddress(start, scope).GetCompileUnit()
                matches.append(
                    (addr, size, unit.GetFileSpec().GetFilename() if unit.IsValid() else None)
                )
        if not local:
            # A name with external linkage has one definition in the program.
            return matches[0][:2] if len(matches) == 1 else None
        # Several files can each have a static variable of the same name.
        own = [m for m in matches if m[2] == source_path.name]
        if len(own) == 1:
            return own[0][:2]
        if not own and len(matches) == 1 and matches[0][2] is None:
            return matches[0][:2]
        return None

    def keep_existing_data(
        self, source_path: Path, ir: Path, sizes: Dict[str, int], base: Path
    ) -> Path:
        """Rewrite the IR so variables that already exist use their old storage.

        For such a variable X the code refers to __hrN_X, an undefined weak
        symbol, so every use goes through a pointer slot that bind_kept_data
        fills with the old address after the library is loaded. X's own
        definition becomes a private spare copy, used only by the file's
        initializer functions: they construct it and leave the live object alone.
        """
        lines = ir.read_text().split("\n")
        candidates: Dict[str, Tuple[bool, int]] = {}
        for line in lines:
            match = _GLOBAL_DEFINITION.match(line)
            if not match:
                continue
            attrs = match.group(2).split()
            if _NOT_A_DEFINITION.intersection(attrs) or "thread_local" in match.group(2):
                continue
            name = match.group(1)
            if name.startswith(("_ZTV", "_ZTI", "_ZTS", "_ZTT", "__dso_handle", "llvm")):
                continue
            align = re.search(r", align (\d+)", line)
            candidates[name] = (
                "internal" in attrs or "private" in attrs,
                int(align.group(1)) if align else 1,
            )

        kept: Dict[str, int] = {}
        for name, (local, _align) in candidates.items():
            if name.startswith("_ZGV"):
                continue
            old = self.find_old_data(source_path, name, local)
            if old is None:
                self.fresh_data.append(name)
            elif name not in sizes or sizes[name] != old[1]:
                self.log(f"  ~ {name}: its size changed, so it starts over")
                self.fresh_data.append(name)
            else:
                kept[name] = old[0]
                _DATA_HOME[(str(source_path), name)] = old
        # A guard variable records that a function's static was initialized.
        # It is kept exactly when its variable is.
        for name, (local, _align) in candidates.items():
            if name.startswith("_ZGV") and "_Z" + name[4:] in kept:
                old = self.find_old_data(source_path, name, local)
                if old is not None:
                    kept[name] = old[0]
                    _DATA_HOME[(str(source_path), name)] = old
        if not kept:
            return ir
        self.log(f"  Keeping {len(kept)} variable(s): {', '.join(sorted(kept))}")

        prefix = f"__hr{_GENERATION}_"
        reference = re.compile(
            "@(" + "|".join(re.escape(n) for n in sorted(kept, key=len, reverse=True)) + r")(?![\w.$])"
        )
        out: List[str] = []
        in_initializer = False
        for line in lines:
            if line.startswith("define "):
                name_match = re.search(r"@([\w.$]+)\(", line)
                in_initializer = bool(
                    name_match and name_match.group(1).startswith(_INIT_FUNCTION_PREFIXES)
                )
            definition = _GLOBAL_DEFINITION.match(line)
            if in_initializer:
                out.append(reference.sub(r"@\1.hr_spare", line))
            elif definition and definition.group(1) in kept:
                # The spare copy is internal, or an exported name would resolve
                # back to the live object. It has no debug info, so the debugger
                # shows the live one.
                body = line[definition.end() :]
                body = re.sub(r", !dbg !\d+", "", body)
                body = re.sub(r", comdat(\(\$[^)]*\))?", "", body)
                out.append(
                    f"@{definition.group(1)}.hr_spare = internal global"
                    + reference.sub("@" + prefix + r"\1", body)
                )
            elif definition:
                head, _, tail = line.partition(" = ")
                out.append(head + " = " + reference.sub("@" + prefix + r"\1", tail))
            else:
                out.append(reference.sub("@" + prefix + r"\1", line))
            if line == "}":
                in_initializer = False
        for name, addr in kept.items():
            out.append(f"@{prefix}{name} = extern_weak global i8, align {candidates[name][1]}")
            self.kept_data[prefix + name] = addr

        new_ir = base.with_suffix(".kept.ll")
        new_ir.write_text("\n".join(out) + "\n")
        return new_ir

    def bind_kept_data(self, lib: Path, module: Any) -> bool:
        """Point the loaded library's slots for kept variables at the old storage."""
        if not self.kept_data:
            return True
        arch: str = (self.target.GetTriple() or "").split("-")[0]
        wanted = _ADDRESS_RELOCATIONS.get("aarch64" if arch.startswith(("arm64", "aarch64")) else arch)
        header: Any = module.GetObjectFileHeaderAddress()
        slide: int = header.GetLoadAddress(self.target) - header.GetFileAddress()
        bound: Dict[str, bool] = {}
        for name, offset, kind, addend in _elf_data_relocations(lib):
            if name not in self.kept_data:
                continue
            if wanted is None or kind not in wanted:
                self.log(f"✗ {name}: relocation type {kind} is not handled")
                return False
            error: Any = lldb.SBError()
            value = struct.pack("<Q", (self.kept_data[name] + addend) & 0xFFFFFFFFFFFFFFFF)
            self.process.WriteMemory(slide + offset, value, error)
            if not error.Success():
                self.log(f"✗ {name}: could not write its slot: {error.GetCString()}")
                return False
            bound[name] = True
        missing = [name for name in self.kept_data if name not in bound]
        if missing:
            self.log(f"✗ No slot found for: {', '.join(missing)}")
            return False
        return True

    # ---- the process -----------------------------------------------------

    def is_darwin(self) -> bool:
        triple: str = self.target.GetTriple() or ""
        return "apple" in triple or "darwin" in triple

    def trampoline(self, new_addr: int) -> Optional[bytes]:
        """An absolute jump to new_addr for the target's architecture."""
        arch: str = (self.target.GetTriple() or "").split("-")[0]
        if arch in ("x86_64", "amd64", "x86_64h"):
            # movabsq $new_addr, %rax; jmp *%rax
            return bytes([0x48, 0xB8]) + struct.pack("<Q", new_addr) + bytes([0xFF, 0xE0])
        if arch.startswith(("arm64", "aarch64")):
            # ldr x16, #8; br x16; .quad new_addr   (x16 is the call-clobbered scratch register)
            return struct.pack("<IIQ", 0x58000050, 0xD61F0200, new_addr)
        return None

    def island_slot(self, old_addr: int, slot_size: int) -> Optional[int]:
        """16 bytes of executable memory within branch reach of old_addr."""
        if old_addr in _ISLAND_SLOT:
            return _ISLAND_SLOT[old_addr]
        for island in _ISLANDS:
            slot = island["base"] + island["used"]
            if island["used"] + slot_size <= island["size"] and abs(slot - old_addr) < _BRANCH_REACH:
                island["used"] += slot_size
                _ISLAND_SLOT[old_addr] = slot
                return slot
        page = 16384
        # PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANON (0x1000 on macOS, 0x20 on Linux).
        flags = 2 | (0x1000 if self.is_darwin() else 0x20)
        megabyte = 1024 * 1024
        for distance in (64, -64, 32, -32, 96, -96, 16, -16):
            hint = (old_addr + distance * megabyte) & ~(page - 1)
            if hint <= 0:
                continue
            base = self.evaluate(
                f"(void*)mmap((void*)0x{hint:x}, {page}, 5, {flags}, -1, 0)"
            ).GetValueAsUnsigned()
            if base in (0, 0xFFFFFFFFFFFFFFFF):
                continue
            if abs(base - old_addr) < _BRANCH_REACH:
                _ISLANDS.append({"base": base, "size": page, "used": slot_size})
                _ISLAND_SLOT[old_addr] = base
                return base
            # The kernel put it somewhere else: give it back and try another hint.
            self.evaluate(f"(int)munmap((void*)0x{base:x}, {page})")
        return None

    def jump_bytes(self, old: Dict[str, Any], new_addr: int) -> Optional[bytes]:
        """What to write over the start of the old function, or None."""
        name: str = old["name"]
        direct: Optional[bytes] = self.trampoline(new_addr)
        if direct is None:
            self.log(f"✗ {name}: unsupported architecture {self.target.GetTriple()}")
            return None
        # old["end"] is the next symbol's start, so the size includes padding.
        size: int = old["end"] - old["addr"]
        if size >= len(direct):
            return direct
        arch: str = (self.target.GetTriple() or "").split("-")[0]
        if arch.startswith(("arm64", "aarch64")) and size >= 4:
            # One branch instruction fits: send it to a full jump close by.
            slot = self.island_slot(old["addr"], len(direct))
            if slot is not None:
                error: Any = lldb.SBError()
                self.process.WriteMemory(slot, direct, error)
                if error.Success():
                    offset = (slot - old["addr"]) >> 2
                    return struct.pack("<I", 0x14000000 | (offset & 0x03FFFFFF))
        # Writing a full jump anyway would overwrite the start of the next function.
        self.log(
            f"✗ {name}: {size} bytes, too small for a {len(direct)}-byte jump: not patched"
        )
        return None

    def evaluate(self, expression: str) -> Any:
        frame: Any = self.process.GetSelectedThread().GetSelectedFrame()
        options: Any = lldb.SBExpressionOptions()
        options.SetIgnoreBreakpoints(True)
        options.SetTryAllThreads(True)
        options.SetTimeoutInMicroSeconds(10000000)
        return frame.EvaluateExpression(expression, options)

    def load_shared_library(self, lib: Path) -> Any:
        """dlopen() the library in the process; returns its lldb module."""
        # RTLD_NOW | RTLD_GLOBAL. RTLD_GLOBAL is 0x100 on Linux and 0x8 on macOS.
        rtld_global: int = 8 if self.is_darwin() else 256
        dlopen_cmd = f'(void*)dlopen("{lib}", 2 | {rtld_global})'
        self.log(f"  → {dlopen_cmd}")

        value: Any = self.evaluate(dlopen_cmd)
        if value.GetValueAsUnsigned() == 0:
            message = "unknown error"
            why: Any = self.evaluate("(char*)dlerror()")
            if why.GetError().Success() and why.GetValueAsUnsigned():
                error: Any = lldb.SBError()
                text = self.process.ReadCStringFromMemory(
                    why.GetValueAsUnsigned(), 1024, error
                )
                if error.Success() and text:
                    message = text
            elif not value.GetError().Success():
                message = value.GetError().GetCString() or message
            self.log(f"✗ dlopen() failed: {message}")
            if "undefined symbol" in message:
                self.log("  The reloaded code uses a symbol the program does not export.")
                self.log("  Link the program with -rdynamic.")
            return None

        for module in self.target.module_iter():
            if module.GetFileSpec().GetFilename() == lib.name:
                return module
        # lldb normally notices the new library by itself.
        module = self.target.AddModule(str(lib), None, None, None)
        if module and module.IsValid():
            return module
        self.log("✗ lldb did not find the loaded library")
        return None

    def functions_in(self, module: Any, files: Dict[str, bool]) -> List[Dict[str, Any]]:
        """Code symbols of the module that are defined in one of the files.

        files maps a file name to True. Each result has the function's key (its
        mangled name), display name, load address and the size up to the next
        symbol, which includes alignment padding.
        """
        starts: List[int] = []
        found: List[Dict[str, Any]] = []
        for symbol in module:
            if symbol.GetType() != lldb.eSymbolTypeCode:
                continue
            start: Any = symbol.GetStartAddress()
            if not start.IsValid():
                continue
            addr: int = start.GetLoadAddress(self.target)
            if addr == lldb.LLDB_INVALID_ADDRESS:
                continue
            starts.append(addr)

            name: str = symbol.GetName() or ""
            if not name or name == "main" or name.startswith(_SKIPPED_PREFIXES):
                continue
            line_entry: Any = start.GetLineEntry()
            if not line_entry.IsValid() or line_entry.GetLine() == 0:
                continue
            if line_entry.GetFileSpec().GetFilename() not in files:
                continue
            end: Any = symbol.GetEndAddress()
            found.append(
                {
                    # The mangled name tells overloads, methods and template
                    # arguments apart. C functions have none.
                    "key": symbol.GetMangledName() or name,
                    "name": name,
                    "file": line_entry.GetFileSpec().GetFilename(),
                    "addr": addr,
                    "end": end.GetLoadAddress(self.target) if end.IsValid() else addr,
                }
            )

        starts.sort()
        for function in found:
            following = bisect.bisect_right(starts, function["addr"])
            if following < len(starts):
                function["end"] = max(function["end"], starts[following])
        return found

    def pcs_on_stacks(self) -> List[int]:
        pcs: List[int] = []
        for thread in self.process:
            for frame in thread:
                pcs.append(frame.GetPC())
        return pcs

    def patch_function(
        self, old: Dict[str, Any], new_addr: int, pcs: List[int]
    ) -> bool:
        name: str = old["name"]
        trampoline: Optional[bytes] = self.jump_bytes(old, new_addr)
        if trampoline is None:
            return False

        old_addr: int = old["addr"]
        jump_end: int = old_addr + len(trampoline)

        # Only the first bytes change, so a frame further into the old body
        # finishes on the old code. A frame that is in, or returns into, the
        # bytes being replaced would run half a jump.
        if any(old_addr < pc < jump_end for pc in pcs):
            self.log(f"⚠ {name}: running its first instructions: step out and reload again")
            return False

        # lldb keeps a breakpoint's trap byte in memory across a write, which
        # would corrupt the jump. The breakpoint keeps its other locations,
        # including the ones lldb adds in the reloaded code.
        for breakpoint in self.target.breakpoint_iter():
            for location in breakpoint:
                if old_addr <= location.GetLoadAddress() < jump_end and location.IsEnabled():
                    location.SetEnabled(False)

        error: Any = lldb.SBError()
        self.process.WriteMemory(old_addr, trampoline, error)
        if not error.Success():
            self.log(f"✗ {name}: write failed: {error.GetCString()}")
            return False
        written: Any = self.process.ReadMemory(old_addr, len(trampoline), error)
        if not error.Success() or bytes(written) != trampoline:
            self.log(f"✗ {name}: the jump did not read back as written")
            return False
        return True

    # ---- the command -----------------------------------------------------

    def edited_headers(self, source_path: Path, lib: Path) -> List[str]:
        """Headers the file includes that changed after the program was built.

        Their inline functions and templates are reloaded too, for the copies
        this file instantiates.
        """
        deps: Path = lib.with_suffix(".d")
        executable: Any = self.target.GetExecutable()
        try:
            built: float = os.path.getmtime(
                os.path.join(executable.GetDirectory() or "", executable.GetFilename() or "")
            )
            text = deps.read_text()
        except OSError:
            return []
        edited: List[str] = []
        for token in text.replace("\\\n", " ").split()[1:]:
            path = Path(token)
            if path == source_path or path.name == source_path.name:
                continue
            try:
                if path.stat().st_mtime > built:
                    edited.append(path.name)
            except OSError:
                pass
        return edited

    def hotreload_file(self, source_file: str, extra_flags: List[str]) -> Tuple[int, int]:
        if not self.target.IsValid() or self.process is None or not self.process.IsValid():
            self.log("✗ No process: run the program and stop at a breakpoint first")
            return (0, 0)
        if self.process.GetState() != lldb.eStateStopped:
            self.log("✗ The process must be stopped")
            return (0, 0)

        source_path: Path = Path(source_file).resolve()
        if not source_path.exists():
            self.log(f"✗ File not found: {source_file}")
            return (0, 0)

        self.log(f"Hot reloading: {source_path.name}")

        lib: Optional[Path] = self.compile_to_shared_lib(source_path, extra_flags)
        if lib is None:
            return (0, 0)

        files: Dict[str, bool] = {source_path.name: True}
        for header in self.edited_headers(source_path, lib):
            self.log(f"  Edited header: {header}")
            files[header] = True

        # Every copy already in the process, including earlier reloads: a
        # stored pointer to one of those has to reach the newest code too.
        old_functions: Dict[str, List[Dict[str, Any]]] = {}
        for module in self.target.module_iter():
            for function in self.functions_in(module, files):
                old_functions.setdefault(function["key"], []).append(function)

        new_module: Any = self.load_shared_library(lib)
        if new_module is None:
            return (0, 0)

        # Until this is done the new code would see null for every kept variable,
        # so nothing may jump to it.
        if not self.bind_kept_data(lib, new_module):
            return (0, 0)

        # A variable that is new in this reload lives in this library from now on.
        for name in self.fresh_data:
            found = new_module.FindSymbols(name, lldb.eSymbolTypeData)
            for i in range(found.GetSize()):
                symbol = found.GetContextAtIndex(i).GetSymbol()
                start = symbol.GetStartAddress()
                addr = start.GetLoadAddress(self.target)
                if (symbol.GetMangledName() or symbol.GetName()) == name and addr != lldb.LLDB_INVALID_ADDRESS:
                    size = symbol.GetEndAddress().GetFileAddress() - start.GetFileAddress()
                    _DATA_HOME[(str(source_path), name)] = (addr, size)

        new_functions = self.functions_in(new_module, files)
        if not new_functions:
            self.log("✗ No functions found in the reloaded code (compile with -g)")
            return (0, 0)

        pcs: List[int] = self.pcs_on_stacks()
        patched: List[str] = []
        added: List[str] = []
        failed = 0
        done_addrs: Dict[int, bool] = {}
        for new in new_functions:
            olds = old_functions.get(new["key"], [])
            if not olds:
                added.append(new["name"])
                continue
            ok = True
            for old in olds:
                # Constructor variants can share one address.
                if old["addr"] in done_addrs:
                    continue
                done_addrs[old["addr"]] = True
                if not self.patch_function(old, new["addr"], pcs):
                    ok = False
            if ok:
                patched.append(new["name"])
            else:
                failed += 1

        for name in patched:
            self.log(f"  ✓ {name}")
        for name in added:
            self.log(f"  + {name} (new: nothing to replace)")
        gone = [
            olds[0]["name"]
            for key, olds in old_functions.items()
            if key not in {new["key"] for new in new_functions}
        ]
        for name in sorted(set(gone)):
            self.log(f"  - {name} (not in the new code: left as it was)")

        total = len(patched) + failed
        if patched:
            self.log(f"✓ Reloaded {len(patched)}/{total} function(s) from {source_path.name}")
        else:
            self.log("⚠ No functions reloaded")
        return (len(patched), total)


def hotreload_file(
    debugger: Any, command: str, result: Any, _internal_dict: Dict[str, Any]
) -> None:
    args: List[str] = shlex.split(command)

    if len(args) < 1:
        result.AppendMessage("Usage: hotreload <source_file> [flags...]")
        result.AppendMessage("\nExamples:")
        result.AppendMessage("  hotreload example.cpp")
        result.AppendMessage("  hotreload demo.cpp -DDEBUG -I./include")
        return

    hr: FileHotReload = FileHotReload(debugger, result)
    hr.hotreload_file(args[0], args[1:])


def __lldb_init_module(debugger: Any, _internal_dict: Dict[str, Any]) -> None:
    debugger.HandleCommand("command script add -f hotreload.hotreload_file hotreload")
