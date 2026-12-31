# FlightSchool hooks

A hook tells FlightSchool that the host has something better to do. While it does, no run takes slot 2
or higher. Slot 1 never asks. These are examples, and **none is used until you name it** in
`FLIGHTSCHOOL_BUSY_HOOKS` or `FLIGHTSCHOOL_UPS_HOOK` (see [`config.example.env`](../config.example.env)).

| Exit status | Meaning |
| --- | --- |
| `0` | Not busy (UPS hook: on mains power) |
| `1` | Busy (UPS hook: on battery). The first line of output is shown as the reason |
| anything else, or too slow | The hook is broken. The slot is held back and the reason says so |

A hook runs as the user who starts the test, without arguments, on every poll of the first run in line.
So keep it quick and read-only. A hook that everybody can write to is refused.

| Example | Busy while |
| --- | --- |
| `media-transcode.sh` | a media server is transcoding |
| `build-cache.sh` | a Bazel command is running (an idle Bazel server does not count) |
| `storage-busy.sh` | a storage mover, a parity check or a RAID resync is running |
| `scan-window.sh` | the clock is inside a daily window, for example for a vulnerability scan |
| `backup-running.sh` | a common backup program is running |
| `ups-nut.sh` | Network UPS Tools reports `OB` (for `FLIGHTSCHOOL_UPS_HOOK`) |

Each script starts with the settings it understands. They come from the environment, not from
`config.env`. To change one for good, copy the script and edit the copy.
