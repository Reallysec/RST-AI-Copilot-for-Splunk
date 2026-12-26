# Contributing

Bug reports, feature requests and pull requests are welcome, in English or Chinese.

- **Security issues** go to the private channel in [SECURITY.md](SECURITY.md), never to a
  public issue.
- For anything bigger than a small fix, open an issue first so that we can agree on the
  approach before you spend time on it.
- Enterprise features are developed outside this repository. Pull requests here change the
  open source core only. See [EDITIONS.md](EDITIONS.md) for what belongs where.

## Development

You need Python 3.13, Node 20 and, to try the app, a Splunk Enterprise 10 test instance.

```bash
pip install -r requirements-dev.txt
cd frontend && npm ci && npm run build      # writes appserver/static/copilot_ui
```

To run it, copy or link this directory to `$SPLUNK_HOME/etc/apps/rst_splunk_ai_copilot`,
delete `appserver/static/copilot_ui/index.html`, run
`SPLUNK_HOME=/opt/splunk bash scripts/vendor_agentic.sh` on the Splunk host for the Python
dependencies, and restart Splunk. See [docs/INSTALL.md](docs/INSTALL.md).

Before opening a pull request, run what your change touches:

```bash
python -m ruff check . && python -m pytest -q
cd frontend && npm run typecheck && npm run lint && npm test && npm run build
python3 scripts/spdx.py      # adds the license header to new source files
```

CI runs everything.

## Pull requests

- One change per pull request. Say what changed, why, and how you tested it.
- Commit messages follow `<type>: <description>`, where type is one of `feat`, `fix`,
  `refactor`, `docs`, `test`, `chore`, `perf`, `ci`.
- If an AI tool wrote part of the change, review it as your own work and mention it.
- This repository is published from our development tree, one commit per release. We apply an
  accepted pull request there and credit you in the commit and the release notes; the pull
  request is then closed and the change appears here with the next release.

## Contributor License Agreement

Before we can accept your first pull request, read the [Contributor License Agreement](CLA.md)
and post the comment it gives you. Once is enough for all later contributions. If you
contribute for your employer, see Section 8 of the CLA.

Why: the core is licensed under the AGPL-3.0, and we also offer it under a commercial license.
The CLA lets us include your contribution in both. You keep the copyright in your work.
