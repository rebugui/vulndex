"""Record lists that remember whether the source delivered everything."""

COMPLETE = 'complete'
TRUNCATED = 'truncated'


class SourceError(RuntimeError):
    """A source could not answer. ``code`` is a stable, machine-readable reason."""

    def __init__(self, source: str, code: str, message: str = ''):
        super().__init__(f'{source} {message or code}')
        self.source = source
        self.code = code


class SourceRecords(list):
    """A plain list of records plus the completeness of the lookup behind it."""

    def __init__(self, records=(), status: str = COMPLETE, detail=None):
        super().__init__(records)
        self.status = status
        self.detail = detail

    def absorb(self, other) -> None:
        """Take over the incomplete status of another lookup. Records are not copied."""
        if getattr(other, 'status', COMPLETE) != COMPLETE:
            self.status = other.status
            self.detail = self.detail or other.detail
