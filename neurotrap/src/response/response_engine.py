"""
response_engine.py — Autonomous deception/engagement decision engine.

This is a honeypot deception platform. The goal is to ATTRACT attackers, keep
them engaged for as long as possible, and collect maximum intelligence from
their sessions. This engine NEVER blocks, bans, drops, or disconnects an
attacker — every attacker is valuable data. Its only job is to decide how
much extra engagement/capture effort a given attacker is worth.

Decision matrix (score → engagement level, not blocking level):
  score < 40   → log only
  40–69        → adaptive delay — a small, tuned network delay to look
                  realistic without ever causing a timeout/disconnect, plus
                  a digital twin build to start profiling the actor
  70–89        → deep capture — routed toward a richer, more interactive
                  deception environment (see deception_engine.py's
                  score-based tier upgrade) and a digital twin build
  >= 90        → escalate monitoring — the highest engagement tier. Full
                  PCAP capture, an immediate CBEE bait injection, a digital
                  twin build, and the richest deception environment. These
                  are the most valuable attackers on the platform.
"""

from __future__ import annotations
import time
import logging
import subprocess
import smtplib
import threading
import os
from email.mime.text import MIMEText
from typing import Optional

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

logger = logging.getLogger(__name__)

RESPONSE_ACTIONS = ("log_only", "adaptive_delay", "deep_capture", "escalate_monitoring")


class ResponseDecision:
    def __init__(self, action: str, src_ip: str, threat_score: float, details: dict | None = None):
        self.action = action
        self.src_ip = src_ip
        self.threat_score = threat_score
        self.timestamp = time.time()
        self.details = details or {}

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "src_ip": self.src_ip,
            "threat_score": self.threat_score,
            "timestamp": self.timestamp,
            "details": self.details,
        }


class ResponseEngine:
    """
    Evaluates threat scores and executes the appropriate engagement action
    within 10 seconds of a threshold breach (project requirement). Every
    action increases data collection or realism — none of them terminate,
    reject, or rate-limit-to-death an attacker's connection.

    Usage:
        engine = ResponseEngine(db, alert_config)
        engine.evaluate(profile)
    """

    THRESHOLDS = {
        "escalate":  90,   # escalate_monitoring — full engagement, highest-value attackers
        "deep":      70,   # deep_capture — richer environment + digital twin
        "delay":     40,   # adaptive_delay — subtle slow-down + digital twin
    }

    def __init__(self, db, alert_config: dict | None = None):
        self.db = db
        self.alert_config = alert_config or {}
        self._response_log = db["response_log"]

    def evaluate(self, profile) -> ResponseDecision:
        """
        Evaluate profile.threat_score and execute the appropriate engagement
        action. profile must have .src_ip, .threat_score, .classified_intent
        attributes.
        """
        score = profile.threat_score
        src_ip = profile.src_ip

        if score >= self.THRESHOLDS["escalate"]:
            decision = ResponseDecision("escalate_monitoring", src_ip, score)
            self._execute_async(self._action_escalate_monitoring, decision, profile)
        elif score >= self.THRESHOLDS["deep"]:
            decision = ResponseDecision("deep_capture", src_ip, score)
            self._execute_async(self._action_deep_capture, decision, profile)
        elif score >= self.THRESHOLDS["delay"]:
            decision = ResponseDecision("adaptive_delay", src_ip, score)
            self._execute_async(self._action_adaptive_delay, decision, profile)
        else:
            decision = ResponseDecision("log_only", src_ip, score)
            self._log_decision(decision)

        return decision

    # ── Action implementations — all increase engagement/capture, never disconnect ──

    def _action_escalate_monitoring(self, decision: ResponseDecision, profile):
        """Highest engagement tier. This attacker is the most valuable — give
        them the richest environment, the deepest capture, and immediate bait."""
        logger.info("ESCALATE MONITORING: %s (score=%.1f) — full engagement", decision.src_ip, decision.threat_score)
        self._enable_full_capture(decision.src_ip)
        self._deploy_bait(decision.src_ip)
        self._update_digital_twin(decision.src_ip)
        self._send_alert(
            subject=f"[CRITICAL] High-value attacker under full engagement: {decision.src_ip}",
            body=self._format_alert_body(profile, decision),
            level="critical",
        )
        self._log_decision(decision)

    def _action_deep_capture(self, decision: ResponseDecision, profile):
        """Route toward a richer, more interactive honeypot environment and
        start a digital twin — no network-level action of any kind."""
        logger.info("DEEP CAPTURE: %s (score=%.1f) — routed to richer environment", decision.src_ip, decision.threat_score)
        self._update_digital_twin(decision.src_ip)
        self._send_alert(
            subject=f"[HIGH] Attacker routed to deep capture: {decision.src_ip}",
            body=self._format_alert_body(profile, decision),
            level="high",
        )
        self._log_decision(decision)

    def _action_adaptive_delay(self, decision: ResponseDecision, profile):
        """A small, tuned delay — enough to look like a slightly loaded
        server, never enough to trip a client's connect/read timeout."""
        logger.info("ADAPTIVE DELAY: %s (score=%.1f)", decision.src_ip, decision.threat_score)
        self._apply_adaptive_delay(decision.src_ip)
        self._update_digital_twin(decision.src_ip)
        self._log_decision(decision)

    # ── Engagement enhancement (no network blocking of any kind) ───────────

    def _enable_full_capture(self, src_ip: str):
        """Mark this attacker for maximum-verbosity logging and start a
        full-session PCAP. Never touches connectivity."""
        try:
            self.db["attacker_profiles"].update_one(
                {"src_ip": src_ip},
                {"$set": {
                    "capture_level": "full",
                    "escalated_monitoring": True,
                    "escalated_at": time.time(),
                }},
            )
        except Exception as exc:
            logger.error("Failed to flag %s for full capture: %s", src_ip, exc)
        self._capture_full_pcap(src_ip)

    def _deploy_bait(self, src_ip: str):
        """Immediately score this attacker's session for cognitive-bias bait
        and fire an injection now, instead of waiting for CBEEEngine's next
        30s poll cycle. Respects the same per-IP injection cap CBEEEngine
        uses so counts stay consistent everywhere they're displayed."""
        try:
            from src.cbee.bias_scorer import BiasScorer
            from src.cbee.bait_injector import BaitInjector

            existing = self.db["cbee_injections"].count_documents({"src_ip": src_ip})
            if existing >= 3:
                return

            doc = self.db["attacker_profiles"].find_one({"src_ip": src_ip}, {"_id": 0}) or {}
            all_cmds: list[str] = []
            for s in doc.get("sessions", []):
                all_cmds.extend(s.get("commands", []))
            synthetic = {
                "src_ip": src_ip,
                "commands": all_cmds,
                "duration_secs": doc.get("session_count", 1) * 30,
                "login_attempts": doc.get("session_count", 1),
                "classified_intent": doc.get("classified_intent", "reconnaissance"),
            }

            bias = BiasScorer().score(synthetic)
            self.db["cbee_profiles"].update_one(
                {"src_ip": src_ip},
                {"$set": {"src_ip": src_ip, "updated_at": time.time(), **bias.to_dict()}},
                upsert=True,
            )

            env = self.db["deception_environments"].find_one({"src_ip": src_ip, "is_active": True}, {"env_id": 1})
            env_id = env["env_id"] if env else "unknown"
            injection = BaitInjector().generate(bias, env_id=env_id, src_ip=src_ip)
            self.db["cbee_injections"].insert_one(injection.to_dict())
            logger.info("Bait deployed for high-value attacker %s (bias=%s, score=%.1f)", src_ip, bias.dominant, bias.overall)
        except Exception as exc:
            logger.error("Bait deployment failed for %s: %s", src_ip, exc)

    def _update_digital_twin(self, src_ip: str):
        """Build/refresh this attacker's Digital Twin so their profile,
        predicted next moves, and kill-chain progress stay current."""
        try:
            from src.twin.digital_twin import AttackerDigitalTwin
            AttackerDigitalTwin(self.db).build_twin(src_ip)
        except Exception as exc:
            logger.error("Digital twin update failed for %s: %s", src_ip, exc)

    def _apply_adaptive_delay(self, src_ip: str):
        """tc netem: a light, capped delay to feel like a real (if slightly
        loaded) server. Deliberately small — this must never be enough to
        trip a client-side connect/read timeout and cause a disconnect."""
        try:
            iface = os.getenv("MONITOR_INTERFACE", "eth0")
            subprocess.run(
                ["tc", "qdisc", "add", "dev", iface, "root", "handle", "1:0",
                 "netem", "delay", "150ms", "40ms"],
                check=False, timeout=5, capture_output=True,
            )
        except FileNotFoundError:
            logger.warning("tc not available (mock mode)")

    # ── Alerting (analyst notification only — never affects connectivity) ──

    def _send_alert(self, subject: str, body: str, level: str = "high"):
        threads = [
            threading.Thread(target=self._send_email, args=(subject, body), daemon=True),
            threading.Thread(target=self._send_slack, args=(subject, body), daemon=True),
            threading.Thread(target=self._send_telegram, args=(subject, body), daemon=True),
        ]
        for t in threads:
            t.start()

    def _send_email(self, subject: str, body: str):
        cfg = self.alert_config
        smtp_host = cfg.get("smtp_host") or os.getenv("SMTP_HOST")
        smtp_user = cfg.get("smtp_user") or os.getenv("SMTP_USER")
        smtp_pass = cfg.get("smtp_pass") or os.getenv("SMTP_PASS")
        alert_email = cfg.get("alert_email") or os.getenv("ALERT_EMAIL")

        if not all([smtp_host, smtp_user, smtp_pass, alert_email]):
            return

        try:
            msg = MIMEText(body)
            msg["Subject"] = subject
            msg["From"] = smtp_user
            msg["To"] = alert_email
            with smtplib.SMTP(smtp_host, int(os.getenv("SMTP_PORT", "587"))) as s:
                s.ehlo()
                s.starttls()
                s.login(smtp_user, smtp_pass)
                s.sendmail(smtp_user, [alert_email], msg.as_string())
            logger.info("Email alert sent to %s", alert_email)
        except Exception as exc:
            logger.error("Email alert failed: %s", exc)

    def _send_slack(self, subject: str, body: str):
        webhook = self.alert_config.get("slack_webhook") or os.getenv("SLACK_WEBHOOK_URL")
        if not webhook or not REQUESTS_AVAILABLE:
            return
        try:
            requests.post(webhook, json={"text": f"*{subject}*\n{body}"}, timeout=5)
        except Exception as exc:
            logger.error("Slack alert failed: %s", exc)

    def _send_telegram(self, subject: str, body: str):
        token = os.getenv("TELEGRAM_BOT_TOKEN")
        chat_id = os.getenv("TELEGRAM_CHAT_ID")
        if not token or not chat_id or not REQUESTS_AVAILABLE:
            return
        try:
            requests.post(
                f"https://api.telegram.org/bot{token}/sendMessage",
                json={"chat_id": chat_id, "text": f"{subject}\n\n{body}"},
                timeout=5,
            )
        except Exception as exc:
            logger.error("Telegram alert failed: %s", exc)

    # ── Forensics (capture only — never blocks) ─────────────────────────────

    def _capture_full_pcap(self, src_ip: str):
        pcap_path = f"/app/logs/forensics_{src_ip.replace('.', '_')}_{int(time.time())}.pcap"
        try:
            iface = os.getenv("MONITOR_INTERFACE", "eth0")
            subprocess.Popen(
                ["tcpdump", "-i", iface, "-w", pcap_path, f"host {src_ip}", "-c", "50000"],
                close_fds=True,
            )
            logger.info("Full PCAP capture started: %s", pcap_path)
        except FileNotFoundError:
            logger.warning("tcpdump not available — PCAP capture skipped")

    # ── Utilities ─────────────────────────────────────────────────────────

    def _log_decision(self, decision: ResponseDecision):
        try:
            self._response_log.insert_one(decision.to_dict())
        except Exception as exc:
            logger.error("Failed to log response decision: %s", exc)

    def _execute_async(self, func, *args):
        t = threading.Thread(target=func, args=args, daemon=True)
        t.start()

    @staticmethod
    def _format_alert_body(profile, decision: ResponseDecision) -> str:
        ttps = ", ".join(t.get("technique_id", "") for t in profile.ttps[:5])
        return (
            f"Source IP:    {decision.src_ip}\n"
            f"Threat Score: {decision.threat_score:.1f}/100\n"
            f"Intent:       {profile.classified_intent}\n"
            f"Tier:         {profile.attacker_tier}\n"
            f"TTPs:         {ttps or 'none detected'}\n"
            f"Action:       {decision.action}\n"
            f"Time:         {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(decision.timestamp))}\n"
        )
