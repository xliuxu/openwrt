# Airoha xPON MAC local C fork

This package is based on `airoha-xpon` from the pinned PON driver feed commit
`e5194d2dfd169eef8f4a944fdc3f929e0287b680`. Both the xPON MAC and separate PON
frontend-core packages are maintained directly under `package/pon/`; the pinned
feed remains as provenance. This keeps their changes aligned with the local
Ethernet/QDMA API without an accumulating patch stack on the feed.

The local API adaptation updates `wake_control_tx` to receive the recovered
QDMA queue ID and wakes the selected OMCI or OAM netdev only for queue 0, the
only TX queue exposed by those control netdevs. The callback is required by the
matching local Ethernet registration contract.

The driver source remains GPL-2.0-only. The frontend firmware-bearing package
is not selected by the PON candidate seed while redistribution rights remain
unresolved.
