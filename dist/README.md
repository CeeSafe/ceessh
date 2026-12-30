# ceessh, as generated C

`ceessh-0.1.10.tar.gz` builds `ceesshd` with a C compiler alone, for systems without this `ceesafec`. CosmoOS's port
fetches it from here, by commit and SHA-256. `VERSION` in it names the commit it was made from.

| Archive | Made from | SHA-256 |
|---|---|---|
| `ceessh-0.1.10.tar.gz` | adb4fcd82cc083bd16eeb3df3220b06540488d85 | `188b3362ec82bcb5a302294326570bfc613d2faf58e405b04115a516c940aced` |
| `ceessh-0.1.6.tar.gz` | a6427334c16b4758ddd34bdda45d58529276563a | `04622bdf528f02c30d7cb4ce9f4e5dcf67b01de3063514790d6fed42d324a9d3` |
| `ceessh-0.1.5.tar.gz` | 7b942112957241a74e855904a0762de2b71373b9 | `4cae634f58f5f932b2ab742bc648d778d29c7c2abaf91e79bded89f6d10a0b9b` |
| `ceessh-0.1.3.tar.gz` | d3470815cafd9ddeae8f505131e9ba1d82255759 | `c907e2c33bf55a690aaa9638ca899ad762dccc6e40ff28a1230b51771b7634e5` |
| `ceessh-0.1.2.tar.gz` | 11602ac2298d3f0f51aa628a1109b3ac5d8243bb | `c68fdbe2687ab12ad3e7dd34d6d6a5a2c8d59cf99125a38fe9aba49e5dffb733` |
| `ceessh-0.1.1.tar.gz` | 3dfff0178c28db51d80899d67dfc4cb7d6db975e | `180bc85b61edd530bc15dfe9d5601b4a3995db816ab13e8116cf56b7be50abed` |
| `ceessh-0.1.0.tar.gz` | d36940d88cd077c17366e8d835b6864fa5ad4d86 | `b813fa0563ae0d143141ebaa6793ad2b2d91f97199f3a84c7080df133168f601` |

In 0.1.0, a file that was open when the server was started could be read by everyone who logged in: use a later one.

`tools/dist.sh dist/ceessh-VERSION.tar.gz` makes one. The other files here are what it packs beside the generated C: the
`Makefile`, `include/`, and the license of CeeSafe's runtime and core library (`COPYING`, `COPYING.RUNTIME`).
