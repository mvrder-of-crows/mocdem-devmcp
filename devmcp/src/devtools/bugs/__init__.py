"""Self-contained bug tracker.

JSON store + CLI + pytest enforcement. A bug cannot be marked 'fixed'
unless a test marked @pytest.mark.bug("BUG-NNN") exists and passes.
"""
