"""Service failures independent of HTTP routing or framework exceptions."""


class DomainError(Exception):
    pass


class AuthenticationFailure(DomainError):
    pass


class PermissionDenied(DomainError):
    pass


class InvalidInput(DomainError):
    pass


class PayloadTooLarge(DomainError):
    pass


class ResourceMissing(DomainError):
    pass


class StateConflict(DomainError):
    pass


class ResourceExpired(DomainError):
    pass


class DependencyFailure(DomainError):
    pass


class DependencyUnavailable(DomainError):
    pass


class StorageExhausted(DomainError):
    pass
