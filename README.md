# CICD-Project — ReleaseGuard

Context-aware security risk assessment and deployment gate for CI/CD pipelines.

| Path | Contents |
|---|---|
| [`releaseguard_v2/`](releaseguard_v2/) | The application: gate API, dashboard, CLI, demo data, tests, docs and reports. Start with its [README](releaseguard_v2/README.md). |
| [`.github/workflows/`](.github/workflows/) | CI (tests + research replay), CD (8-scenario gate and deployment matrix) and the manual live scanner pipeline. They run inside `releaseguard_v2/`. |

Fastest way to see it:

```bash
cd releaseguard_v2
docker compose -f compose.demo.yaml up --build    # → http://127.0.0.1:8000, click "reviewer"
```

You can also follow the native Python quick demo in [`releaseguard_v2/README.md`](releaseguard_v2/README.md#quick-demo-about-2-minutes).
