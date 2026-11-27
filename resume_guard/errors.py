class ResumeGuardError(Exception):
    """Base error. `public_message` is safe to show to end users (never contains
    file contents, paths or stack details)."""

    def __init__(self, public_message: str):
        super().__init__(public_message)
        self.public_message = public_message


class InputError(ResumeGuardError):
    """The uploaded input was rejected (bad type, too large, corrupt, ...)."""
