"""Deterministic SRv6 generation-coherence and failover validator.

The package is an offline reference model: it does not configure real routers
or send SRv6 packets.  It models generation-fenced segment lists, TE policies,
locator bindings, replay/tombstone behaviour and deterministic traffic.
"""

from .acceptance import run_acceptance, run_campaign
from .engine import run_simulation
from .model import ResourceLimits, RunReport
from .scenario import canonical_scenario

__version__ = "1.0.0"

__all__ = [
    "ResourceLimits",
    "RunReport",
    "canonical_scenario",
    "run_acceptance",
    "run_campaign",
    "run_simulation",
]
