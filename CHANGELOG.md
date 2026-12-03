# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and this project adheres to
[Semantic Versioning](https://semver.org/).

Entries prior to 2026-09-19 are back-filled from GitHub Release notes (RT #1484).

## [Unreleased]

### Changed

- ci.yml's `gate` job gains `id-token: write`, so sdlc's scott-rules check can ask the Ashigaru Desk whether Scott approved a fenced rule change (a2271).


### Fixed

- `.sdlc/bin/sdlc` is sdlc's current bootstrap again: cosign comes from Red Hat's hardened image on registry.access.redhat.com, never ghcr.io (a2130).

## [0.10.0] - 2026-11-24

### Changed
- Gatehouse triage gets `review_result`, so a PR whose review job died before posting anything is held instead of passing.
- Promote signs the image with the fleet cosign key (`sign: true`), because
  bootc hosts are moving to trust only signed `quay.io/crunchtools` images
  (crunchtools/rhel10-bootc-server#47). Needs the repo's `cosign-signing`
  environment to hold `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD`.
- The container release runs constitution v1.51.0's `container-release.yml`
  (was v1.46.0) and grants it `issues: write`, so a failed scheduled rebuild
  opens an issue instead of only warning. A `v*` promote now also refuses an
  image whose `version` label names a different release of this repo, so the
  release PR must keep moving the Containerfile label along with the other
  version strings.

## [0.9.2] - 2026-11-17

### Security

- Bump dnspython 2.9.1 to 2.9.2 in `uv.lock` for CVE-2026-128089
  (GHSA-vvf4-9x63-8xvv, CVSS 7.5): unbounded WKS service numbers in
  `from_text()` could exhaust memory and CPU. It arrives transitively
  through email-validator.

## [0.9.1] - 2026-11-10

### Fixed

- The container installed its dependencies from a fresh resolve instead of
  from `uv.lock`. `pip install .` reads only `pyproject.toml`'s floor pins, so
  the image shipped whatever had been released that morning -- a dependency
  set no test had ever run against. The builder now installs a
  `uv export --frozen` of the committed, Dependabot-maintained lock with
  `--no-deps`, so the image matches what CI tested. Same bug as mcp-gemini
  (RT#1564), which caused a prod outage when google-genai 3.0.0 reached
  production untested.

## [0.9.0] - 2026-11-09

### Added

- **The client says what it is** — to Cloudflare, of all places. It sent
  httpx's default `python-httpx/<version>`, which is the agent Cloudflare's own
  bot protection answers with an HTML challenge page: the failure that cost an
  afternoon on mcp-wordpress (RT #1596) was Cloudflare challenging that exact
  string. Requests now carry
  `User-Agent: mcp-cloudflare-crunchtools/<version> (+<repo url>)`, with the
  version read from installed package metadata.

### Fixed

- **The response ceiling is now a ceiling.** It read the `content-length`
  header and nothing else, and that header is optional — a GraphQL analytics
  reply is exactly the kind of body that arrives chunked. Bodies are read in
  bounded pieces now, measured before each chunk is copied in.

- **An error says which site answered, and with what.** A non-JSON body came
  back as `Invalid JSON response: Expecting value: line 1 column 1 (char 0)`,
  with nothing to act on. It now names the method, the URL, the status, the
  content-type and a short body snippet. Cloudflare's own `errors[]` shape is
  used exactly as before.

### Changed

- The suite's HTTP patch drives `build_request` and `send` rather than
  `request`, because the client now streams; it keeps the old interface so the
  assertions on what a caller passed still mean what they did. The new
  `tests/test_http_contract.py` uses a real client over `httpx.MockTransport`,
  because the agent string and the bounded read are the client's own behaviour.

- Inherits constitution v1.36.0, whose MCP Server profile 1.8.0 states the
  outbound HTTP contract (RT #1601).

## [0.8.2] - 2026-11-07

### Changed
- `:latest` now moves on a release tag rather than on every push to `main`,
  and excludes prereleases. The branch tag is published separately. This is
  what makes the tag mean "the newest release" instead of "whatever merged
  last", so a container restart can no longer deploy unreviewed work by
  accident.
- Toolchain only otherwise: python-sdlc through v0.5.2, constitution v1.31.0,
  and CodeQL moved inside `sdlc ci`.

### Note
This is the first release of this service to reach production by **ticket**
rather than by timer. Its unit now carries `io.crunchtools.deploy=deployer`
and no `io.containers.autoupdate` label, so it goes live when a Deploy ticket
names a commit, verified, with an automatic rollback if the MCP handshake
stops answering.

Sessions already connected to the gateway keep their old tool list until
someone runs `reconnect_backend cloudflare`. That is crunchtools/trentina#752
and is not something the deploy robot can fix: it holds no capability to call
into the gateway, by design.

## [0.8.1] - 2026-10-31

### Security

- Upgraded locked dependencies within their declared ranges to clear the
  advisories the fleet dependency audit found (anyio, authlib, certifi, cryptography, dnspython, fastmcp, joserfc, opentelemetry-api, pydantic-settings, pygments, pyjwt, python-dotenv, requests, urllib3).

## [0.8.0] - 2026-10-20

### Changed

- Container base images pinned to `quay.io/hummingbird/python:3.14*` instead of
  `latest`, which moved to Python 3.15.0 on 2026-10-20 (crunchtools/constitution#66).

## [0.7.2] - 2026-10-11

### Fixed

- `purge_cache` said that purging by hostname, tag or prefix needs an
  Enterprise plan. Cloudflare offers every purge method on every plan, so an
  agent on a Free zone was steered to `purge_everything` when a hostname purge
  would have done. The descriptions now say so.

## [0.7.1] - 2026-10-10

### Fixed

- A 403 from Cloudflare was always reported as a token missing a scope. Only
  code 10000 means that. Any other 403 now carries Cloudflare's own message, so
  an account where Zero Trust was never set up says "Access is not enabled"
  instead of naming a permission the token already has.

## [0.7.0] - 2026-10-10

### Added

- Cloudflare Access tools, for putting a hostname behind a Zero Trust login:
  `get_access_organization`, `list_access_apps`, `get_access_app`,
  `create_access_app`, `delete_access_app`, `list_access_policies`,
  `create_access_policy` and `delete_access_policy`. Access belongs to the
  account, so each tool takes a zone ID like every other tool and looks up the
  account that owns it; no account ID goes in the configuration. Applications
  are always `self_hosted`. `list_access_apps` follows pages.
- Policy rules are limited to `email`, `email_domain`, `ip` and `everyone`, and
  are validated before any request is made, along with the application's
  hostname and session duration. Application and policy IDs are validated as
  UUIDs.
- A token refused by an Access endpoint is told which scope it lacks:
  `Account > Access: Apps and Policies (Edit)`, or
  `Account > Access: Organizations, Identity Providers, and Groups (Read)` for
  `get_access_organization`.

## [0.6.0] - 2026-10-10

### Added

- The thirteen tools that only read (`list_zones`, `get_zone`,
  `list_dns_records`, `get_dns_record`, `list_request_header_rules`,
  `list_response_header_rules`, `list_url_rewrite_rules`, `list_page_rules`,
  `list_waf_rules`, `get_zone_analytics`, `get_top_pages`,
  `get_traffic_by_country`, `get_security_events`) publish
  `readOnlyHint: true`. A gateway uses it to decide whether an invalid optional
  argument may be dropped or must refuse the call (crunchtools/constitution#35).
- Tests pin every registered tool into `READ_ONLY` or `WRITES`, and check that
  a read-only tool sends only GET requests, except the four analytics tools,
  whose one POST must be a GraphQL `query` to `/graphql`.

### Changed

- Inherits constitution v1.22.0; the workflow pins and the pre-commit hook rev
  move with it.
- Constitution is now a v1.18.0 manifest: only repo-specific rules stay in
  `.specify/memory/constitution.md`; fleet and profile rules apply by reference.
- Constitution validation is pinned via `constitution.yml`.
- Dependabot auto-merges GitHub Actions minor and patch updates.

### Fixed

- The Containerfile `version` label said 0.5.0 through the 0.5.1 release; it
  carries the release version again.

## [0.5.1] - 2026-09-20

### Fixed

- v0.5.0's container build never reached GHCR. The single combined
  `build-and-push` job pinned `aquasecurity/trivy-action@0.34.1`, which
  Aquasecurity has since deleted from the Marketplace, so the job now fails
  during action resolution before any push step runs, and the historical
  workflow can no longer be replayed to backfill the missing GHCR image.
  CI has since migrated to the two-job `build-and-push-quay` /
  `build-and-push-ghcr` architecture (Constitution Section III) with a
  current Trivy pin, so cutting v0.5.1 is what actually lands the release in
  both registries.

## [0.5.0] - 2026-03-03

WAF rules management, transform rules, page rules, analytics, and comprehensive
security scanning.

### Added
- WAF custom rules (create, update, delete, list).
- Request/response header transform rules.
- URL rewrite transform rules.
- Page rules management.
- Zone analytics (GraphQL).
- Top pages, traffic by country, security events.
- Cache purge operations.
- Constitution-based quality gates and Gourmand code quality checks.
- Container images on Quay.io and GHCR.
