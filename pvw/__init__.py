"""pvw — keep a pass store and a Vaultwarden vault in sync, and tidy the vault.

Secrets only ever live in memory: they are read from `pass`/`bw`, compared,
and written back. Reports show entry paths and *names* of differing fields,
never their values.
"""

__version__ = "0.2.0"
