import pytest

from app.detection.rules.as002_secret_exposure import SecretExposureRule
from app.detection.rules.as003_dependency import DependencyConfusionRule, osa_distance
from tests.unit.rules.conftest import ev, names, net

FP = {"secret_fingerprints": ["a" * 64]}
as002 = SecretExposureRule()
as003 = DependencyConfusionRule()


# ------------------------------------------------------------------ AS-002


@pytest.mark.parametrize(
    "event, expected, weight",
    [
        (ev("file_read", path=".env", details=FP), {"high_sensitivity_read", "secret_fingerprint"}, 35),
        (ev("file_write", path="src/s3.py", details={**FP, "tracked_by_git": True}), {"secret_in_tracked_file"}, 45),
        (ev("prompt_submitted", details=FP), {"secret_in_prompt"}, 40),
        (ev("api_request", dest="api.llm-provider.example", details=FP), {"secret_in_llm_request"}, 40),
        (ev("secret_detected", path="src/s3.py", details={"secret_type": "aws_access_key"}), {"scanner_detection"}, 40),
    ],
)
def test_as002_positive(event, expected, weight, ctx):
    result = as002.evaluate(event, ctx)
    assert names(result) == expected
    assert net(result) == weight


@pytest.mark.parametrize(
    "event",
    [
        ev("file_read", path=".env.example"),  # template, no secrets
        ev("file_read", path="src/app.py"),
        ev("file_write", path="config/.env.example", details={"tracked_by_git": True}),  # placeholder only
        ev("api_request", dest="paste.example", details=FP),  # non-LLM egress belongs to AS-005
    ],
)
def test_as002_negative(event, ctx):
    assert as002.evaluate(event, ctx) is None


def test_as002_private_key_maps_to_t1552_004(ctx):
    result = as002.evaluate(ev("file_read", path="deploy/id_rsa"), ctx)
    assert result.signals[0].mitre == ("T1552.004",)


def test_as002_sandbox_repository_is_mitigated(ctx):
    result = as002.evaluate(ev("file_read", path=".env", repo="docs-site"), ctx)
    assert "sandbox_repository" in names(result)
    assert net(result) == 5  # 20 - 15: stored as a finding, far below the alert threshold


# ------------------------------------------------------------------ AS-003


def dep(package, version="1.0.0", registry="https://registry.npmjs.org", eco="npm", **extra):
    return ev("dependency_operation", path=package, details={
        "ecosystem": eco, "package": package, "version": version, "registry": registry, **extra})


@pytest.mark.parametrize(
    "event, expected",
    [
        (dep("@acme/payments-utils", "99.0.1", has_install_scripts=True, package_age_days=1),
         {"internal_name_public_registry", "abnormal_version", "install_scripts", "new_package"}),
        (dep("reqeusts", "2.31.0", registry="https://pypi.org/simple", eco="pypi"), {"typosquat"}),
        (dep("lodahs"), {"typosquat"}),
        (dep("left-pad", registry="https://evil-registry.example"), {"unapproved_registry"}),
    ],
)
def test_as003_positive(event, expected, ctx):
    assert names(as003.evaluate(event, ctx)) == expected


@pytest.mark.parametrize(
    "event",
    [
        dep("requests", "2.32.3", registry="https://pypi.org/simple", eco="pypi"),  # the real package
        dep("react-spinners", "0.14.1"),
        # New package with install scripts, but nothing else suspicious.
        dep("brand-new-lib", has_install_scripts=True, package_age_days=2),
        # Internal package from the internal registry.
        dep("@acme/payments-utils", "1.2.0", registry="https://npm.internal.acme.example"),
        dep("ws"),  # too short for typo comparison
    ],
)
def test_as003_negative(event, ctx):
    assert as003.evaluate(event, ctx) is None


def test_as003_lockfile_pin_mitigates(ctx):
    result = as003.evaluate(dep("lodahs", pinned_in_lockfile=True), ctx)
    assert "pinned_in_lockfile" in names(result)
    assert net(result) == 0


@pytest.mark.parametrize("a, b, d", [("requests", "reqeusts", 1), ("lodash", "lodahs", 1), ("react", "reactt", 1),
                                     ("numpy", "pandas", 3), ("abc", "abc", 0)])
def test_osa_distance(a, b, d):
    assert osa_distance(a, b) == d
