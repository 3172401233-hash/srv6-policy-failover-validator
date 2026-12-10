"""Domain errors for the SRv6 generation validator."""


class Srv6ValidatorError(Exception):
    """Base class for expected validator failures."""


class ResourceLimitError(Srv6ValidatorError):
    """A hard entry or byte memory cap was exceeded."""


class IncompleteGenerationError(Srv6ValidatorError):
    """A generation does not contain one coherent complete bundle."""


class FenceViolationError(Srv6ValidatorError):
    """A stale, branched or cross-generation update crossed a fence."""


class InvalidScenarioError(Srv6ValidatorError):
    """The supplied scenario is internally inconsistent."""
