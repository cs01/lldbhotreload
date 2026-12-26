# LLDB Hot Reload for C++

Edit code while debugging and run the new code without restarting. The process keeps its heap, globals and open files.

## Quick Start

Download hotreload.py:
```
curl -O https://raw.githubusercontent.com/cs01/lldbhotreload/main/src/hotreload.py
```

```bash
$ lldb ./your_program
(lldb) command script import hotreload.py
(lldb) b your_file.cpp:50
(lldb) run

# Edit your_file.cpp in your editor and save
(lldb) hotreload your_file.cpp
(lldb) continue
```

Add `command script import /path/to/hotreload.py` to your `~/.lldbinit` to always have the `hotreload` command.

## Requirements

- Linux (x86_64 or arm64) or macOS (arm64)
- LLDB
- A program built with debug info, without optimization, and with its symbols exported:

```bash
clang++ -g -O0 -rdynamic main.cpp utils.cpp -o myapp
```

`-rdynamic` lets the reloaded code use the functions and globals of the running program.

## `hotreload <file> [flags...]`

Recompiles one source file and replaces every function it defines.

```bash
hotreload your_file.cpp
hotreload src/math.cpp -DDEBUG -I./include
```

Where compiler flags come from:
1. `compile_commands.json`, found by searching up from the current directory and from the source file's directory
2. `clang++ -std=c++17 -g -O0` if there is no entry for the file
3. Flags on the command line are added after those, so they override

## What works

| | |
|---|---|
| Free functions, overloads, namespaces | yes |
| Class methods, constructors, virtual and static methods | yes |
| `static` functions and anonymous namespaces | yes |
| Templates defined in the file | yes, for the instantiations the file uses |
| Inline functions and templates in a header you edited | yes, for the copies the reloaded file uses |
| New helper functions added to the file | yes |
| A function that is on the call stack | yes: the running call finishes on the old code, the next call runs the new code |
| Reloading the same file again and again | yes |
| Variables keep their values: globals, `static` variables, statics inside functions | yes on Linux with Clang. An object with a constructor is not constructed again. A variable the edit adds starts from its initializer |
| Breakpoints by name or by `file:line` | yes: they move to the new code |

## What doesn't

- **Changed signatures.** A function whose parameters changed is a new function. Callers in other files still call the old one until they are reloaded or rebuilt.
- **Changed data layouts.** Adding a field to a struct does not change objects that already exist.
- **A variable whose size changed** starts over from its initializer. A changed type of the same size is not detected.
- **Variables on macOS, or with a compiler other than Clang.** Every variable the reloaded file defines starts over in the new code.
- **`thread_local` variables** start over.
- **`main`**, and code the compiler inlined into other files (build with `-O0`).
- **Header templates used only by other files.** Reload a file that uses them.

## How it works

1. **Compile.** The file is compiled, unchanged, with the flags of your build plus `-fPIC`, and linked into a shared library.
2. **Load.** lldb's expression evaluator calls `dlopen()` inside the stopped process.
3. **Match.** Every function in the new library is matched by mangled name to the copies already in the process. The mangled name carries the class, namespace, parameter types and template arguments, so no source parsing is needed.
4. **Keep data** (Linux, Clang). The file is compiled through LLVM IR. Each variable that already exists in the process, with the same size, is replaced in the new code by a reference through a pointer slot, and after loading the slot is set to the variable's old address. The file's initializers run on a private spare copy, so live objects are left alone.
5. **Patch.** The first bytes of each old function are overwritten with a jump to the new one:

```
x86_64:  movabsq $new, %rax ; jmp *%rax        (12 bytes)
arm64:   ldr x16, #8 ; br x16 ; .quad new      (16 bytes)
```

An arm64 function shorter than 16 bytes gets a single branch to a full jump placed in a page allocated nearby.

Every existing caller, vtable and stored function pointer still points at the old address and lands in the new code. Only those first bytes change, which is why a call already in progress can finish normally.

Libraries from earlier reloads stay loaded, and their functions are patched to jump to the newest code too.

## Tests

`tests/run.sh` runs each case in `tests/cases` in a real lldb session: build, stop, edit, `hotreload`, continue, compare the program's output. CI runs it on Linux x86_64 on every push. `expect.Darwin.txt` files pin what macOS does differently.

## Examples

See [examples/](examples/):
- **[simple/](examples/simple/)**: single-file hot reload
- **[inter-file-deps/](examples/inter-file-deps/)**: reloaded functions calling other files
