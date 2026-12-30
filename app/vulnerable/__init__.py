"""Deliberately insecure training fixtures.

Every function in this package is a *wrong* implementation, written so the
Security Lab can show what the vulnerability actually does on this machine
before showing the hardened code refusing the same input. Nothing outside
``app/blueprints/lab_routes.py`` may import this package: the module is
admin-only, it runs bounded and it cleans up after itself. ``tests/test_app.py``
asserts that no production module imports it.
"""
