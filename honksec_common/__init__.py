"""
Shared helpers for HonkSec plugins. Standard library only, Python 3.9 or newer.

  rattle_runner   run a compiled Rattle scorer once for a whole batch
  sensor_health   record how each plugin's last run went, and read it back
  run_report      tell GooseWatch and the health store how a plugin's run went
  plugin_settings report a plugin's approved, non-sensitive settings
  entity_lookup   what other plugins already know about a device, container or IP
  suppressions    check an event against suppression rules and maintenance windows

Import the module you need, for example `from honksec_common import rattle_runner`.
See README.md in this folder for examples.
"""
