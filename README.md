# urirun-connector-fixos

Safe UriRun access to [FixOS](https://github.com/semcod/fixos) storage diagnostics.
The connector uses FixOS as a Python library. It does not expose a generic shell or
free-form argv execution surface.

## Routes

| URI | Effect | Purpose |
|---|---|---|
| `fixos://host/doctor/query/report` | query | Verify connector and FixOS readiness. |
| `fixos://host/storage/query/status` | query | Return current filesystem capacity. |
| `fixos://host/storage/query/plan` | query | Build a FixOS cleanup plan with three risk tiers. |
| `fixos://host/storage/query/preview` | query | Preview one allow-listed cache cleanup. |
| `fixos://host/storage/command/cleanup-cache` | command | Clean one explicitly selected safe cache. |

The command route has three independent gates:

1. the service must be in the connector's conservative cache allow-list;
2. FixOS must classify every discovered path for that service as `safe`;
3. the request must contain the exact confirmation `CLEAN SAFE CACHE` and be run in
   UriRun execute mode.

Container data, VM disks, AI models, backups, application data and unknown paths are
never accepted by the command route.

## Development against the local FixOS checkout

```bash
python -m venv .venv
.venv/bin/pip install -e /path/to/if-uri/urirun/adapters/python
.venv/bin/pip install -e /path/to/semcod/fixOS
.venv/bin/pip install -e '.[test]'
.venv/bin/pytest
```

## LLM integration

Storage scanning and cleanup planning do not require an LLM. A host can send the
structured plan to `urirun-connector-llm` and keep provider credentials in UriRun's
secret resolver. This connector neither reads API-key environment variables nor writes
FixOS `.env` files.

Apache-2.0
