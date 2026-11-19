from __future__ import annotations

import time

from config import Config
from core.base import ScanContext
from core.models import HttpObservation
from core.net_guard import SafeResolver
from core.result_merger import AssetStore
from core.scope_validator import ScopeValidator
from modules.tech_fingerprint import TechnologyFingerprintModule


async def test_fingerprints_merge_versioned_and_unversioned_matches(logger) -> None:
    config = Config()
    config.safety.lab_mode = True
    config.safety.allowed_cidrs = ["127.0.0.0/8"]
    scope = ScopeValidator("lab.test", lab_mode=True, allowed_cidrs=["127.0.0.0/8"])
    store = AssetStore()
    store.ensure("www.lab.test", "test")
    store.add_http(
        "www.lab.test",
        HttpObservation(
            scheme="http",
            url="http://www.lab.test/",
            port=80,
            status_code=200,
            final_url="http://www.lab.test/",
            page_title="Acme",
            server_header="nginx/1.24.0",
            headers={
                "server": "nginx/1.24.0",
                "x-powered-by": "PHP/8.1.12",
            },
            body_sample=(
                '<html><head><title>Acme</title>'
                '<meta name="generator" content="WordPress 6.4.3">'
                "</head><body>wp-content</body></html>"
            ),
        ),
    )
    resolver = SafeResolver(scope, overrides={}, timeout=0.1, lifetime=0.1)
    ctx = ScanContext(
        config=config,
        scan_id="00000000-0000-4000-8000-000000000000",
        root_domain="lab.test",
        scope=scope,
        store=store,
        resolver=resolver,
        logger=logger,
        started_monotonic=time.monotonic(),
        deadline_monotonic=time.monotonic() + 30,
    )
    try:
        outcome = await TechnologyFingerprintModule(ctx).run()
    finally:
        await resolver.close()

    assert outcome.status == "ok"
    asset = store.get("www.lab.test")
    assert asset is not None
    by_name = {technology.name: technology for technology in asset.technologies}
    assert by_name["WordPress"].version == "6.4.3"
    assert by_name["nginx"].version == "1.24.0"
    assert by_name["PHP"].version == "8.1.12"
    assert sum(1 for technology in asset.technologies if technology.name == "WordPress") == 1
