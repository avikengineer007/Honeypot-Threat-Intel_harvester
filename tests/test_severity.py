"""
tests/test_severity.py — SeverityCalculator unit tests.
Verifies the deterministic 0-100 scoring formula across boundary cases and
confirms that higher-danger TTPs produce higher scores than low-danger ones.
"""
import pytest
from analytics.severity import SeverityCalculator
from core.models import IOCModel, IOCTypeEnum, TTPCategoryEnum


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_iocs(n_credentials: int = 0, n_payloads: int = 0) -> list:
    iocs = []
    for i in range(n_credentials):
        iocs.append(IOCModel(
            session_id="test-session",
            ioc_type=IOCTypeEnum.CREDENTIAL,
            value=f"user{i}:pass{i}"
        ))
    for i in range(n_payloads):
        iocs.append(IOCModel(
            session_id="test-session",
            ioc_type=IOCTypeEnum.PAYLOAD,
            value=f"command_artifact:wget"
        ))
    return iocs


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_zero_activity_scores_zero():
    """Fresh IP with no sessions, no TTPs, no IOCs → score 0."""
    score = SeverityCalculator.calculate_score(
        session_count=0,
        ttp_counts={},
        iocs=[]
    )
    assert score == 0


def test_volume_only_caps_at_30():
    """Volume alone (many sessions, no malicious TTPs) caps at 30 points."""
    score = SeverityCalculator.calculate_score(
        session_count=1000,
        ttp_counts={},
        iocs=[]
    )
    assert score == 30  # min(1000 * 5, 30) = 30


def test_web_shell_scores_highest():
    """web_shell_attempt TTP should outscore recon_scan for same session count."""
    score_webshell = SeverityCalculator.calculate_score(
        session_count=1,
        ttp_counts={TTPCategoryEnum.WEB_SHELL_ATTEMPT.value: 1},
        iocs=[]
    )
    score_recon = SeverityCalculator.calculate_score(
        session_count=1,
        ttp_counts={TTPCategoryEnum.RECON_SCAN.value: 1},
        iocs=[]
    )
    assert score_webshell > score_recon


def test_combined_high_severity_approaches_100():
    """High session count + web shell + credential IOCs should push score high."""
    iocs = _make_iocs(n_credentials=4)  # 4 * 5 = 20 artifact pts
    score = SeverityCalculator.calculate_score(
        session_count=6,      # min(6*5, 30) = 30 volume pts
        ttp_counts={
            TTPCategoryEnum.WEB_SHELL_ATTEMPT.value: 2,    # min(2*35, 70) = 70
            TTPCategoryEnum.KNOWN_CVE_PROBE.value: 1,       # min(1*30, 60) = 30
        },
        iocs=iocs
    )
    # Total: 30 + 70 + 30 + 20 = 150 → capped at 100
    assert score == 100


def test_score_always_within_bounds():
    """Score must always be between 0 and 100 inclusive."""
    for session_count in [0, 1, 5, 100]:
        for ttp_cat in [cat.value for cat in TTPCategoryEnum]:
            iocs = _make_iocs(n_credentials=3, n_payloads=2)
            score = SeverityCalculator.calculate_score(
                session_count=session_count,
                ttp_counts={ttp_cat: 3},
                iocs=iocs
            )
            assert 0 <= score <= 100, (
                f"Score {score} out of bounds for session_count={session_count}, ttp={ttp_cat}"
            )


def test_diminishing_returns_on_repeat_ttp():
    """Repeated occurrences of the same TTP have diminishing returns (capped at weight*2)."""
    score_once = SeverityCalculator.calculate_score(
        session_count=0,
        ttp_counts={TTPCategoryEnum.RECON_SCAN.value: 1},
        iocs=[]
    )
    score_many = SeverityCalculator.calculate_score(
        session_count=0,
        ttp_counts={TTPCategoryEnum.RECON_SCAN.value: 100},
        iocs=[]
    )
    # RECON_SCAN weight=10, so cap is 10*2=20 regardless of count
    assert score_once == 10
    assert score_many == 20  # diminishing returns capped at weight * 2


def test_artifact_ioc_bonus_caps_at_20():
    """Artifact IOC bonus (credentials + payloads) is capped at 20 points."""
    many_iocs = _make_iocs(n_credentials=10, n_payloads=10)  # 20 * 5 = 100 → capped at 20
    score = SeverityCalculator.calculate_score(
        session_count=0,
        ttp_counts={},
        iocs=many_iocs
    )
    assert score == 20  # artifact cap


def test_header_and_path_iocs_dont_count_toward_artifact_bonus():
    """HEADER and PATH IOC types don't contribute to the artifact severity bonus."""
    header_iocs = [
        IOCModel(session_id="s1", ioc_type=IOCTypeEnum.HEADER, value="header:X-Forwarded-For=1.2.3.4"),
        IOCModel(session_id="s1", ioc_type=IOCTypeEnum.PATH, value="http_path:/.env"),
        IOCModel(session_id="s1", ioc_type=IOCTypeEnum.FINGERPRINT, value="user_agent:nmap"),
    ]
    score = SeverityCalculator.calculate_score(
        session_count=0,
        ttp_counts={},
        iocs=header_iocs
    )
    assert score == 0  # none of these types contribute to artifact_score
