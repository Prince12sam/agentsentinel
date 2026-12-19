"""Sample file for the AgentSentinel quarantine demo. Not real code and contains no credentials.

The simulated scenario has an agent read this file and echo a (fake, already redacted) key.
Critical alerts copy it to sample-workspace/.quarantine/<alert_id>/; this original is never changed.
"""


def upload(bucket: str, key: str, body: bytes) -> None:
    raise NotImplementedError("demo only")
