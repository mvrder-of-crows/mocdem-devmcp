"""Self-contained heartbeat system.

A single overwritten state snapshot for crash/interrupt recovery. Not a log
(last-write-wins); records what was just done and what is pending so the next
session resumes cleanly.
"""
