# Security policy

## This application is deliberately vulnerable

This repository is a teaching artefact for secure programming. It implements 27 vulnerabilities on purpose, one per area of the lab, and its Security Lab page fires real attacks at the application that serves it.

**Do not deploy it to a public host, a shared server, a staging environment, or anywhere it could hold real data.** It has no place on the internet, and a deployment would not be a misconfiguration to report: it is the design. Run it on `127.0.0.1`, on your own machine, and expect it to be attacked.

The lab attacks are real. They run in-process against the local database and the local filesystem. Do not run the Security Lab against an instance that holds anything you care about.

## What is real and what is fake

- `app/vulnerable/insecure_demo.py` contains planted lab values (`sk_test_EXAMPLE_NOT_A_REAL_KEY` and similar). They exist so the secret scanner has something to find. They are not credentials, they open nothing, and the file says so.
- The real secrets are never committed. `SSMS_SECRET_KEY` and `SSMS_FIELD_KEY` are read from the environment, or generated into `instance/` on first start with mode `0600`. `.gitignore` keeps `instance/`, `*.db`, `field.key`, `demo_accounts.txt`, `logs/` and `.env` out of the repository.
- The demo account passwords in `app/seed.py` and `instance/demo_accounts.txt` are local demo credentials for seeded accounts. They are not used anywhere else, and they are only as strong as a demo needs to be.

## Reporting something

If you find a problem that is *not* one of the 27 intentional flaws, for example a real secret committed by mistake, a leaked credential, or a bug that breaks the security controls the README claims, please report it privately rather than opening a public issue.

Include the file and line, what you did, and what you expected. If the report is about a credential, do not paste the value into the report; name its location instead.

## Scope

In scope: leaked secrets, the secure controls failing, the audit log accepting an `UPDATE` or `DELETE`, a role check that can be bypassed, and anything that would be dangerous if this code were copied into a real project.

Out of scope: the 27 intentional vulnerabilities, the deliberate absence of production hardening (the Flask development server, the self-signed certificate, SQLite), and anything that requires the application to be reachable from another host, since it should never be.
