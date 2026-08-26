"""frostpy: a deny-by-default capability linter for Python.

The sibling of frostjs. You write a policy that says what a project may do -
run a subprocess, reach the network, deserialize with pickle - and the check
fails on anything the code reaches for that the policy does not grant.
"""

__version__ = "0.4.0"
