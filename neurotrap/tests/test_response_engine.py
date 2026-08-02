"""Tests for the autonomous response/engagement engine decision logic.

This platform never blocks, bans, or disconnects attackers — every threshold
breach escalates engagement (deeper capture, bait, digital twins) instead."""

import pytest
from unittest.mock import MagicMock, patch
from src.response.response_engine import ResponseEngine, ResponseDecision


def make_mock_profile(ip="1.2.3.4", score=50.0, intent="reconnaissance", tier="beginner", ttps=None):
    p = MagicMock()
    p.src_ip = ip
    p.threat_score = score
    p.classified_intent = intent
    p.attacker_tier = tier
    p.ttps = ttps or []
    p.is_blocked = False
    return p


@pytest.fixture
def engine():
    db = MagicMock()
    db.__getitem__.return_value = MagicMock()
    return ResponseEngine(db)


def test_low_score_log_only(engine):
    profile = make_mock_profile(score=25.0)
    with patch.object(engine, '_execute_async') as mock_exec:
        decision = engine.evaluate(profile)
    assert decision.action == "log_only"
    mock_exec.assert_not_called()


def test_medium_score_adaptive_delay(engine):
    profile = make_mock_profile(score=55.0)
    with patch.object(engine, '_execute_async') as mock_exec:
        decision = engine.evaluate(profile)
    assert decision.action == "adaptive_delay"
    mock_exec.assert_called_once()


def test_high_score_deep_capture(engine):
    profile = make_mock_profile(score=80.0)
    with patch.object(engine, '_execute_async') as mock_exec:
        decision = engine.evaluate(profile)
    assert decision.action == "deep_capture"


def test_critical_score_escalate_monitoring(engine):
    profile = make_mock_profile(score=95.0)
    with patch.object(engine, '_execute_async') as mock_exec:
        decision = engine.evaluate(profile)
    assert decision.action == "escalate_monitoring"


def test_threshold_boundaries(engine):
    for score, expected in [(39.9, "log_only"), (40.0, "adaptive_delay"), (70.0, "deep_capture"), (90.0, "escalate_monitoring")]:
        profile = make_mock_profile(score=score)
        with patch.object(engine, '_execute_async'):
            decision = engine.evaluate(profile)
        assert decision.action == expected, f"score={score} expected={expected} got={decision.action}"


def test_max_score_never_blocks(engine):
    """A perfect 100 score is the most valuable attacker on the platform —
    still just the highest engagement tier, never a block/disconnect action."""
    profile = make_mock_profile(score=100.0)
    with patch.object(engine, '_execute_async'):
        decision = engine.evaluate(profile)
    assert decision.action == "escalate_monitoring"
    assert not hasattr(engine, '_firewall_block')
    assert not hasattr(engine, '_action_block_emergency')


def test_no_blocking_methods_exist(engine):
    """Blocking/disconnecting methods must not exist on the engine at all."""
    for banned in ("_firewall_block", "_isolate_session", "_action_block_emergency", "_action_isolate_alert"):
        assert not hasattr(engine, banned), f"blocking method {banned} should have been removed"


def test_format_alert_body(engine):
    profile = make_mock_profile(score=75.0, intent="malware_deployment", tier="advanced_human")
    profile.ttps = [{"technique_id": "T1105"}, {"technique_id": "T1003.008"}]
    decision = ResponseDecision("deep_capture", "1.2.3.4", 75.0)
    body = engine._format_alert_body(profile, decision)
    assert "1.2.3.4" in body
    assert "malware_deployment" in body
    assert "T1105" in body
