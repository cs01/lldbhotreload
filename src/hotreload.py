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
        lib_name = f"{LIB_PREFIX}{source_path.stem}_{content_hash}_{_GENERATION}"
        obj: Path = self.cache_dir / f"{lib_name}.o"
        lib: Path = self.cache_dir / f"{lib_name}.so"

        env = os.environ.copy()
        env["PATH"] = env.get("PATH", "") + ":/usr/bin:/usr/local/bin"

        # Compile and link separately: the build's own link flags (sanitizer
        # runtimes, library paths) do not belong on a small shared library.
        # Flags given on the command line come last so they override.
        steps = [
            [compiler, "-c", *flags, *extra_flags, "-fPIC", "-o", str(obj), str(source_path)],
            [compiler, "-shared", "-o", str(lib), str(obj)],
        ]
        if self.is_darwin():
            # The library calls back into the program; those symbols resolve at dlopen.
            steps[1][2:2] = ["-undefined", "dynamic_lookup"]
        for cmd in steps:
            self.log(f"  → {' '.join(cmd)}")
            try:
                done = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=300,
                    env=env,
                    cwd=command.directory if command.directory.is_dir() else None,
                )
            except FileNotFoundError:
                self.log(f"✗ Compiler not found: {compiler}")
                return None
            except subprocess.TimeoutExpired:
                self.log("✗ Compiler timed out")
                return None
            if done.returncode != 0:
                self.log(f"✗ Compilation failed:\n{done.stderr}")
                return None
        return lib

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
        trampoline: Optional[bytes] = self.trampoline(new_addr)
        if trampoline is None:
            self.log(f"✗ {name}: unsupported architecture {self.target.GetTriple()}")
            return False

        old_addr: int = old["addr"]
        jump_end: int = old_addr + len(trampoline)
        if old["end"] < jump_end:
            # Writing anyway would overwrite the start of the next function.
            self.log(
                f"✗ {name}: {old['end'] - old_addr} bytes, too small for a "
                f"{len(trampoline)}-byte jump: not patched"
            )
            return False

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

        # -MMD lists the user headers the file includes, to find edited ones.
        lib: Optional[Path] = self.compile_to_shared_lib(source_path, [*extra_flags, "-MMD"])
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
