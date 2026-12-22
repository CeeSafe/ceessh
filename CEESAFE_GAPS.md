# What got in the way in CeeSafe

Found while writing ceessh, with ceesafec 0.95.118.

1. **`String.format` does not compile in a package with `out-of-memory = "panic"`**: `error[N0265]: cannot infer 'F' for
   'finished' here`, for every use, with a template or a `$"…"`. In use here: `var s = String.create(); s.format($"…");`.
2. **`@cfg("target.linux")` on a field of an imported struct** is N0292 ("not a C identifier"), though
   `spec/type-system.md` §28.4 says a target condition is allowed there. In use here: a `@repr(C)` struct of our own for
   Linux's `struct termios` (`unix/src/terminal.cee`).
3. **No sources for one system only.** A `[target.OS]` table takes `links` but not `sources`, and a `@cfg` block may hold no
   struct or constant, so Unix and Windows code must be two packages.
