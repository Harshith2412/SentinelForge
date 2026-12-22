# Third-party notices

SentinelForge source code is MIT-licensed (see LICENSE). It depends on the Python packages below.
They are installed from PyPI by `make bootstrap` and are not redistributed in the package.

The license values below were read from the installed packages' metadata (`importlib.metadata`) in the build
environment on 2026-12-22. They were not legally reviewed. Confirm them against each upstream project before redistribution.

| Package | Version | License (from package metadata) |
|---|---|---|
| fastapi | 0.168.4 | MIT |
| starlette | 1.11.2 | BSD-3-Clause |
| uvicorn | 0.34.0 | BSD-3-Clause |
| sqlalchemy | 2.0.36 | MIT |
| alembic | 1.14.0 | MIT |
| pydantic | 2.10.4 | MIT |
| pydantic-core | 2.27.2 | MIT |
| pyjwt | 2.15.1 | MIT |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause |
| httpx | 0.28.1 | BSD-3-Clause |
| defusedxml | 0.7.1 | PSFL |
| pyyaml | 6.0.3 | MIT |
| pytest | 9.2.0 | MIT |
| pytest-cov | 7.1.0 | MIT |
| ruff | 0.8.4 | MIT |
| bandit | 1.8.0 | Apache-2.0 license |

External tools named in `integrations/manifest.yaml` (Keycloak, Wazuh, Greenbone, Suricata, NetBox, and others) are NOT
bundled. Their license fields in the manifest say "not verified in this build session", because upstream sites were not reachable
from the build environment. OpenSSL (a system binary) is invoked as a subprocess and is not redistributed.
Container image tags in compose.yaml were not pulled.
