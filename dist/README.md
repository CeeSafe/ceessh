# ceessh, as generated C

`ceessh-0.1.0.tar.gz` builds `ceesshd` with a C compiler alone, for systems without this `ceesafec`. CosmoOS's port
fetches it from here, by commit and SHA-256. `VERSION` in it names the commit it was made from.

| Archive | Made from | SHA-256 |
|---|---|---|
| `ceessh-0.1.0.tar.gz` | d36940d88cd077c17366e8d835b6864fa5ad4d86 | `b813fa0563ae0d143141ebaa6793ad2b2d91f97199f3a84c7080df133168f601` |

`tools/dist.sh dist/ceessh-VERSION.tar.gz` makes one. The other files here are what it packs beside the generated C: the
`Makefile`, `include/`, and the license of CeeSafe's runtime and core library (`COPYING`, `COPYING.RUNTIME`).
