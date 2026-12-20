## OpenShell live run in CI

`.github/workflows/openshell-live.yml` installs NVIDIA OpenShell
**v0.1.12** on a GitHub ubuntu runner (Docker preinstalled). The version
is pinned because v0.1.13 dropped Debian/RPM packages, so the official
Linux installer cannot install that release; v0.1.12 is the last release
with a `.deb` package. It then creates a sandbox from
`ci/Dockerfile.ci` under the deny-by-default `openshell-policy.yaml`,
then runs `ci/openshell_probe.py` **inside** the sandbox. The probe
verifies from inside the boundary: network blocked, `/app` and `/etc`
not writable, `/sandbox` and `/tmp` writable, unprivileged user, no
credential-like environment variables — and runs the real triage on
the fictional demo data. Each run uploads an
`openshell-live-receipt` artifact (probe verdict, triage report,
effective policy, versions, commit, SHA-256 sums) that anyone can
reproduce from the Actions tab.

Honest scope: a green run proves real OpenShell execution in CI. It
is not an entry for the North Pole Security award, which is limited
to residents of specific countries (Egypt is not among them).
