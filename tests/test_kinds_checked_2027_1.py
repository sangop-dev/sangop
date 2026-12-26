"""``@guard(kinds=...)`` with a name that no rule has used to run, and masked nothing. Now it is refused."""
import pytest
import synthetic

import sangop
from sangop import guard, plugins
from sangop.detectors import Detector


@pytest.mark.parametrize("kinds", ["PAN", "", (), [], ("AADHAR",), ("pan",), ("PAN", "PHONE"), ["PAN", "email"], (None,), iter(())])
def test_kinds_that_mask_nothing_are_refused(kinds):
    with pytest.raises(ValueError, match="kinds must be"):
        guard(purpose="x", kinds=kinds)


@pytest.mark.parametrize("kinds", [("PAN",), ["PAN"], {"PAN", "EMAIL"}, frozenset({"PAN"}), iter(["PAN"])])
def test_known_kinds_work_as_before(kinds):
    pan, phone = synthetic.pan(), synthetic.mobile()
    out = guard(purpose="x", kinds=kinds)(lambda: f"{pan} {phone}")()
    assert out.startswith("[PII_PAN_") and out.endswith(phone)


def test_the_kinds_of_a_plugin_are_known():
    import re

    def register(api):
        api.set_detectors((Detector("BADGE", "pii", re.compile(r"badge-\d{4}")),), name="badges", version="1")
    plugins._load_for_tests([("badges", register)])
    try:
        assert guard(purpose="x", kinds=("BADGE",))(lambda: "my badge-1234")().startswith("my [PII_BADGE_")
        with pytest.raises(ValueError):
            guard(purpose="x", kinds=("PAN",))
    finally:
        plugins._load_for_tests(None)


@pytest.mark.parametrize("call", [
    lambda text: sangop.find_all(text, "PAN"), lambda text: sangop.scrub_text(text, sangop.Vault(), kinds="PAN"),
    lambda text: sangop.scrub_obj([text], sangop.Vault(), kinds="PAN")])
def test_one_name_given_as_text_is_refused_by_the_functions_too(call):
    """It was read as the letters P, A and N, and nothing was found."""
    with pytest.raises(ValueError, match="kinds must be"):
        call(synthetic.pan())
