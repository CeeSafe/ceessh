# What got in the way in CeeSafe

Found while writing ceessh, with ceesafec 0.95.118.

1. **`String.format` does not compile in a package with `out-of-memory = "panic"`**: `error[N0265]: cannot infer 'F' for
   'finished' here`, for every use, with a template or a `$"…"`. In use here: `var s = String.create(); s.format($"…");`.
2. **`@cfg("target.linux")` on a field of an imported struct** is N0292 ("not a C identifier"), though
   `spec/type-system.md` §28.4 says a target condition is allowed there. In use here: a `@repr(C)` struct of our own for
   Linux's `struct termios` (`unix/src/terminal.cee`).
3. **No sources for one system only.** A `[target.OS]` table takes `links` but not `sources`, and a `@cfg` block may hold no
   struct or constant, so Unix and Windows code must be two packages.
4. **No condition for the C library.** `ioctl`'s second parameter is `unsigned long` in glibc and `int` in musl, and
   `@cfg("__GLIBC__")` is refused as a reserved name, so one declaration cannot suit both. In use here:
   `syscall(SYS_ioctl, …)` on Linux.
5. **The runtime includes `<linux/vm_sockets.h>` without `__has_include`**, so the emitted C does not build where the
   kernel's headers are not installed beside musl's. In use here: a small header of our own (`dist/include`).
6. **Files on Windows.** `File.status`, `Directory.entries`, the times, links and permissions of `lib/std` are
   "unsupported" there. In use here: Win32's functions (`windows/src/files.cee`).
7. **Fixed in 0.95.121** (CeeSafe's ADR 0438): the C for Windows could not be made on Linux or macOS, because `CLong` and
   `CULong` had the width they have where ceesafec runs, 64 bits. With `--target windows` they have Windows' 32
   (`tools/windows.sh`), and the C is the same, byte for byte, as `ceesafec.exe` writes on Windows.
8. **No C enum and no struct by value in `extern "C"`.** Windows has functions with either (`GetTokenInformation`,
   `CreatePseudoConsole`). In use here: `GetProcAddress` and a function type with plain integers (`windows/src/calls.cee`).
9. **`File.write` first tries `send`** and goes on to `write` only when that says ENOTSOCK. A system whose `send` says
   anything else for a file (CosmoOS said EBADF, until fixed) cannot write one.
10. **No condition for the processor.** `@cfg` knows systems and not machines, and the numbers of Linux's system calls differ
    between them. In use here: the number of `read` tells which it is (`unix/src/rights.cee`).
11. **`@cfg` is refused on C constants and structs** (N0290), so a constant that one system's headers lack cannot be named at
    all. In use here: only constants that every Unix has, and sums for the rest (`unix/src/records.cee`).
12. **One declaration for a C name, whatever the system.** `umask`, `poll`, `clock_gettime`, `initgroups` and `setgroups`
    take other integer types on macOS than on Linux, and two `@cfg` declarations of one name are N0201. In use here: a C
    file with one set of types (`unix/c/system.c`).
13. **A `@repr(C)` struct whose only field is an array**, made with a repeated value (`Modes { words: [0u32; 32] }`), becomes
    C that does not compile: "field designator cannot initialize a non-struct". In use here: a second field
    (`unix/src/terminal.cee`).
14. **`ceesafec build --arch x86_64` on an ARM Mac** writes the C for that processor and compiles it for the machine's own.
    In use here: `--cflag -arch --cflag x86_64` (`install/macos/build.sh`).
