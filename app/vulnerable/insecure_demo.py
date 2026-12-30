"""A file that exists to be found by a secret scanner.

The Security Lab scans this file with the same pattern a pre-commit hook or a
CI secret scan would use, so the finding is real and reproducible.

Every value below is a PLANTED LAB VALUE. None of them is a credential for
anything, and each one is written so that a human reading the repository can
tell at a glance that it is fake. They exist only so that the scanner has
something to find and the gate has something to block.
"""
API_KEY = "sk_test_EXAMPLE_NOT_A_REAL_KEY"             # planted lab value (V-11): fails the secret scan on purpose
DB_PASSWORD = "password=EXAMPLE_NOT_A_REAL_PASSWORD"   # planted lab value (V-11): a leaked connection string
LAB_AES_KEY = "EXAMPLE_NOT_A_REAL_AES_KEY_32BYTE"      # planted lab value (V-17): a hardcoded AES-256 key
