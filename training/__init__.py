"""Offline Training, Sanity Control, and Final Evaluation Package.

Enforces strict train/validation/test isolation via LockedTestGuard,
never overwrites original models, and never logs or persists email content.
"""
