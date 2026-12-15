"""GitHub Actions hardening (16 Nov 2026): every action pinned to a full commit SHA with its version in a comment,
checkout keeps no credentials, every workflow and job declares minimal permissions, CI runs pinned pip-audit and
bandit, and Dependabot watches pip and github-actions. Works in the private drafts and in the public .github/."""
import re
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")
ROOT = Path(__file__).resolve().parent.parent


def _workflow_files():
    pub = ROOT / ".github" / "workflows"
    drafts = ROOT / "github_drafts" / "workflows"
    if pub.is_dir():
        return sorted(p for p in pub.iterdir() if p.suffix in (".yml", ".yaml"))
    if drafts.is_dir():
        return sorted(drafts.glob("*.yml.disabled"))
    return []


WORKFLOWS = _workflow_files()
DEPENDABOT = next((p for p in (ROOT / ".github" / "dependabot.yml", ROOT / "github_drafts" / "dependabot.yml")
                   if p.is_file()), None)
pytestmark = pytest.mark.skipif(not WORKFLOWS, reason="workflow files not found")

USES_LINE = re.compile(r"^\s*-?\s*uses:\s*(\S+)(.*)$")
PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
VERSION_COMMENT = re.compile(r"#\s*v\d+(\.\d+)*\s*$")


def _load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _steps(wf):
    for name, job in wf["jobs"].items():
        for step in job.get("steps", []):
            yield name, step


def test_both_workflows_are_checked():
    names = {p.name.split(".")[0] for p in WORKFLOWS}
    assert {"ci", "release", "scorecard"} <= names


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_every_uses_is_pinned_to_a_full_sha_with_a_version_comment(path):
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if USES_LINE.match(ln)]
    assert lines, "no uses: lines found"
    for ln in lines:
        ref, rest = USES_LINE.match(ln).groups()
        assert PINNED.match(ref), f"not pinned to a 40-hex commit SHA: {ln.strip()}"
        assert VERSION_COMMENT.search(rest), f"no version comment such as '# v4.2.2': {ln.strip()}"
    # the YAML view agrees with the text view
    uses = [s["uses"] for _, s in _steps(_load(path)) if "uses" in s]
    assert len(uses) == len(lines) and all(PINNED.match(u) for u in uses)


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_checkout_keeps_no_credentials(path):
    checkouts = [s for _, s in _steps(_load(path)) if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert checkouts
    for s in checkouts:
        assert (s.get("with") or {}).get("persist-credentials") is False


# Every write permission a job may have (14 Dec 2026): PyPI Trusted Publishing and OpenSSF Scorecard (code-scanning
# upload and its signed results). Anything else that writes fails.
WRITES = {
    ("release", "publish"): {"id-token"},
    ("scorecard", "analysis"): {"security-events", "id-token"},
}


def _kind(path):
    return path.name.split(".")[0]


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_and_every_job_declare_minimal_permissions(path):
    wf = _load(path)
    # Scorecard documents read-all at the top (it reads the repository settings it scores); the others read contents
    assert wf.get("permissions") == ("read-all" if _kind(path) == "scorecard" else {"contents": "read"})
    for name, job in wf["jobs"].items():
        perms = job.get("permissions")
        assert isinstance(perms, dict) and perms, f"job {name} has no permissions"
        writes = {k for k, v in perms.items() if v == "write"}
        assert writes == WRITES.get((_kind(path), name), set()), f"job {name} writes {writes}"
        assert "write-all" not in str(perms)


def test_only_the_publish_and_scorecard_jobs_get_an_id_token():
    for path in WORKFLOWS:
        for name, job in _load(path)["jobs"].items():
            if job.get("permissions", {}).get("id-token") == "write":
                assert (_kind(path), name) in {("release", "publish"), ("scorecard", "analysis")}


def _wf(kind):
    return _load(next(p for p in WORKFLOWS if _kind(p) == kind))


def _uses(wf, action):
    return [s["uses"] for _, s in _steps(wf) if str(s.get("uses", "")).startswith(action + "@")]


def test_artifact_actions_are_the_node24_releases():
    text = next(p for p in WORKFLOWS if _kind(p) == "release").read_text(encoding="utf-8")
    found = re.findall(r"uses:\s*actions/(upload|download)-artifact@([0-9a-f]{40})\s*#\s*v(\d+)\.(\d+)\.(\d+)", text)
    assert {f[0] for f in found} == {"upload", "download"}
    for kind, _sha, *ver in found:
        assert tuple(map(int, ver)) >= {"upload": (6, 0, 0), "download": (7, 0, 0)}[kind], (kind, ver)
    assert "ea165f8d65b6e75b540449e92b4886f43607fa02" not in text        # upload-artifact v4.6.2 (Node 20)
    assert "d3f86a106a0bac45b974a628896c90dbdf5c8093" not in text        # download-artifact v4.3.0 (Node 20)


def test_release_makes_an_sbom_outside_dist_and_pypi_gets_only_dist():
    wf = _wf("release")
    build = wf["jobs"]["build"]["steps"]
    sbom = next(s for s in build if "SBOM" in str(s.get("name", "")))
    run = sbom["run"]
    assert re.search(r'"cyclonedx-bom==\d+\.\d+\.\d+"', run)            # pinned, installed in the build job
    assert "cyclonedx-py environment" in run and "--of JSON" in run
    assert "sbom/" in run and "dist/sangop" not in run and "-o \"dist" not in run
    names = [s.get("name", "") for s in build]
    assert names.index("Nothing private in the packages") < names.index(sbom["name"])
    uploads = [s for s in build if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
    assert sorted((s["with"]["name"], s["with"]["path"]) for s in uploads) == [("dist", "dist/"), ("sbom", "sbom/")]
    pub = wf["jobs"]["publish"]["steps"]
    downloads = [s["with"]["name"] for s in pub if str(s.get("uses", "")).startswith("actions/download-artifact@")]
    assert downloads == ["dist"]                                         # PyPI never sees the SBOM


def test_release_workflow_never_writes_to_the_repository():
    """TASK-066b, least privilege: the SBOM stays a build artifact; no job may write contents or touch releases."""
    wf = _wf("release")
    assert list(wf["jobs"]) == ["build", "publish"]
    for name, job in wf["jobs"].items():
        assert job["permissions"].get("contents", "read") == "read", name
    for _, step in _steps(wf):
        assert not re.search(r"\bgh\s+release\b", step.get("run", ""))
        assert "GH_TOKEN" not in (step.get("env") or {})


def test_scorecard_workflow_follows_the_documented_setup():
    wf = _wf("scorecard")
    trigger = wf[True] if True in wf else wf["on"]                       # YAML 1.1 reads the key `on` as True
    assert trigger["push"] == {"branches": ["main"]}
    assert len(trigger["schedule"]) == 1 and len(trigger["schedule"][0]["cron"].split()) == 5
    assert trigger["schedule"][0]["cron"].split()[2:] == ["*", "*", "1"]   # weekly
    assert list(wf["jobs"]) == ["analysis"]
    job = wf["jobs"]["analysis"]
    assert job["permissions"] == {"security-events": "write", "id-token": "write"}
    assert len(_uses(wf, "ossf/scorecard-action")) == 1
    step = next(s for _, s in _steps(wf) if str(s.get("uses", "")).startswith("ossf/scorecard-action@"))
    assert step["with"]["results_format"] == "sarif" and step["with"]["publish_results"] is True
    sarif = next(s for _, s in _steps(wf) if str(s.get("uses", "")).startswith("github/codeql-action/upload-sarif@"))
    assert sarif["with"]["sarif_file"] == step["with"]["results_file"]
    text = next(p for p in WORKFLOWS if _kind(p) == "scorecard").read_text(encoding="utf-8").lower()
    assert "badge" in text and "secrets." not in text


def test_ci_runs_pinned_pip_audit_and_bandit():
    ci = next(p for p in WORKFLOWS if p.name.startswith("ci."))
    sec = _load(ci)["jobs"]["security"]
    text = "\n".join(s.get("run", "") for s in sec["steps"])
    assert re.search(r'"pip-audit==\d+\.\d+\.\d+"', text)
    assert re.search(r'"bandit==\d+\.\d+\.\d+"', text)
    assert "pip_audit" in text
    assert re.search(r"bandit -r src\b", text)


def test_dependabot_watches_pip_and_actions_monthly_with_a_small_pr_limit():
    assert DEPENDABOT is not None
    cfg = _load(DEPENDABOT)
    assert cfg["version"] == 2
    by_eco = {u["package-ecosystem"]: u for u in cfg["updates"]}
    assert set(by_eco) == {"pip", "github-actions"}
    for u in by_eco.values():
        assert u["schedule"]["interval"] == "monthly"
        assert 1 <= u["open-pull-requests-limit"] <= 5


def test_dependabot_groups_minor_and_patch_updates_into_one_pr():
    assert DEPENDABOT is not None
    for u in _load(DEPENDABOT)["updates"]:
        groups = u.get("groups")
        assert groups, u["package-ecosystem"]
        grp = next(iter(groups.values()))
        assert len(groups) == 1
        assert grp["patterns"] == ["*"]
        assert sorted(grp["update-types"]) == ["minor", "patch"]


def test_dependabot_has_no_labels_and_ignores_major_versions():
    assert DEPENDABOT is not None
    for u in _load(DEPENDABOT)["updates"]:
        assert "labels" not in u
        assert {"dependency-name": "*", "update-types": ["version-update:semver-major"]} in u.get("ignore", [])


EXPORT_SCRIPT = ROOT / "scripts" / "make_public_export.py"


@pytest.mark.skipif(not EXPORT_SCRIPT.is_file(), reason="private repository only")
def test_export_publishes_dependabot_under_dot_github():
    import importlib.util
    spec = importlib.util.spec_from_file_location("make_public_export", EXPORT_SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    published = dict((dst, src) for src, dst in mod.plan(ROOT))
    assert published.get(".github/dependabot.yml") == "github_drafts/dependabot.yml"
