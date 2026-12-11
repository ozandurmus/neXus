from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[2]


def _assert_proxy_block(containerfile: Path, gradle_home: str) -> None:
    text = containerfile.read_text()

    assert "ARG HTTPS_PROXY" in text
    assert "ARG HTTP_PROXY" in text
    assert "systemProp.https.proxyHost" in text
    assert "systemProp.https.proxyPort" in text
    assert "systemProp.http.proxyHost" in text
    assert "systemProp.http.proxyPort" in text
    assert gradle_home in text
    assert "gradle.properties" in text
    assert "nonProxyHosts" not in text
    # Only the printf format may follow `proxyHost=` / `proxyPort=`: no literal proxy host or port in the file.
    assert re.findall(r"proxy(?:Host|Port)=(?!%s)", text) == []

    first_gradle = text.find("./gradlew --no-daemon")
    assert first_gradle >= 0
    assert text.find("systemProp.https.proxyHost") < first_gradle
    assert text.find("ARG HTTPS_PROXY") < first_gradle
    assert text.find("ARG HTTP_PROXY") < first_gradle


def test_service_containerfile_writes_proxy_to_user_gradle_home() -> None:
    _assert_proxy_block(ROOT / "ui2" / "Containerfile", "$GRADLE_USER_HOME")


def test_test_runner_containerfile_writes_proxy_to_user_gradle_home() -> None:
    _assert_proxy_block(ROOT / "ui2" / "Containerfile.test-runner", "$GRADLE_USER_HOME")


def test_kaniko_cache_ttl_is_extended() -> None:
    text = (ROOT / "tools" / "e2e" / "hosta_e2e_image.py").read_text()
    assert 'KANIKO_CACHE_TTL = "168h"' in text
