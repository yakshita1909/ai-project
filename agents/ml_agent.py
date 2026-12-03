"""Agent 1: Scikit-learn TF-IDF + Naive Bayes baseline on labeled demo dataset.

CALIBRATION STATUS: ALWAYS DEMO_ONLY. NEVER CALL IT PRODUCTION-GRADE.
"""
import json
import os
from typing import Any, Dict, List, Optional, Tuple
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
import numpy as np

from agents.base import BaseAgent
from core.models import (
    AgentReport,
    AvailabilityStatus,
    CalibrationStatus,
    DebateMessage,
    EvidenceCategory,
    EvidenceItem,
    Finding,
    Verdict,
)

DEMO_DATA_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "demo_dataset.json")
MODEL_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "models"))
MODEL_PATH = os.path.join(MODEL_DIR, "ml_baseline.joblib")
ACTIVE_MODELS_CONFIG_PATH = os.path.join(os.path.dirname(__file__), "..", "config", "active_models.json")


def _resolve_active_ml_model(
    explicit_model_path: Optional[str] = None,
    active_config_path: str = ACTIVE_MODELS_CONFIG_PATH,
) -> Tuple[str, Optional[str], CalibrationStatus, bool, Dict[str, Any]]:
    meta: Dict[str, Any] = {}
    if explicit_model_path is not None and os.path.abspath(explicit_model_path) != os.path.abspath(MODEL_PATH):
        abs_p = os.path.abspath(explicit_model_path)
        run_id = os.path.basename(os.path.dirname(abs_p))
        cal = CalibrationStatus.UNVALIDATED
        manifest_p = os.path.join(os.path.dirname(abs_p), "manifest.json")
        if os.path.isfile(manifest_p):
            try:
                m = json.load(open(manifest_p, "r", encoding="utf-8"))
                run_id = m.get("run_id") or run_id
                cal_str = str(m.get("calibration_status", "UNVALIDATED")).upper()
                if cal_str in CalibrationStatus._value2member_map_:
                    cal = CalibrationStatus(cal_str)
                meta = m
            except Exception:
                pass
        return abs_p, run_id, cal, False, meta

    if active_config_path and os.path.isfile(active_config_path):
        try:
            doc = json.load(open(active_config_path, "r", encoding="utf-8"))
            ml_entry = doc.get("ml") or {}
            if ml_entry.get("mode") == "trained" and ml_entry.get("run_id"):
                rid = str(ml_entry["run_id"]).strip()
                m_path = os.path.join(MODEL_DIR, "ml", rid, "model.joblib")
                use_cal = bool(ml_entry.get("use_calibrated", False))
                cal = CalibrationStatus.UNVALIDATED
                manifest_p = os.path.join(MODEL_DIR, "ml", rid, "manifest.json")
                if os.path.isfile(manifest_p):
                    m = json.load(open(manifest_p, "r", encoding="utf-8"))
                    cal_str = str(m.get("calibration_status", "UNVALIDATED")).upper()
                    if cal_str in CalibrationStatus._value2member_map_:
                        cal = CalibrationStatus(cal_str)
                    meta = m
                return m_path, rid, cal, use_cal, meta
        except Exception:
            pass
    return os.path.abspath(MODEL_PATH), None, CalibrationStatus.DEMO_ONLY, False, meta


class MLAgent(BaseAgent):
    """TF-IDF + Multinomial Naive Bayes classifier (original demo baseline by default; opt-in trained switching)."""

    def __init__(
        self,
        data_path: str = DEMO_DATA_PATH,
        model_path: str = MODEL_PATH,
        active_models_config: str = ACTIVE_MODELS_CONFIG_PATH,
    ):
        super().__init__(agent_id="ml")
        self.data_path = os.path.abspath(data_path)
        resolved_path, resolved_run_id, resolved_cal, use_cal, manifest_meta = _resolve_active_ml_model(
            explicit_model_path=model_path,
            active_config_path=active_models_config,
        )
        self.model_path = resolved_path
        self.trained_run_id: Optional[str] = resolved_run_id
        self.is_custom_trained: bool = bool(resolved_run_id)
        self.use_calibrated: bool = bool(use_cal and self.is_custom_trained)
        self.calibration_status: CalibrationStatus = resolved_cal
        self.calibration_scope: Optional[str] = manifest_meta.get("calibration_scope")
        self.calibration_eval_run_id: Optional[str] = manifest_meta.get("calibration_eval_run_id")
        self.calibration_limitations: List[str] = list(manifest_meta.get("calibration_limitations") or [])
        self.display_label: str = (
            f"Agent 1: Trained ML Model (run {resolved_run_id})"
            if self.is_custom_trained
            else "Agent 1: Lightweight ML Baseline (Naive Bayes + TF-IDF)"
        )
        self.vectorizer = TfidfVectorizer(ngram_range=(1, 2), stop_words="english", max_features=1000)
        self.classifier = MultinomialNB(alpha=0.5)
        self.calibrator = None
        self.is_trained = False
        self.sample_count = int(manifest_meta.get("train_count", 0))
        self.data_origin = (
            f"Historical labeled corpora ({manifest_meta.get('train_count', 0)} train emails, run {resolved_run_id})"
            if self.is_custom_trained
            else "Synthetic demo dataset"
        )
        self._load_or_train_demo_model()

    def _load_or_train_demo_model(self):
        # Check if saved model already exists
        if os.path.exists(self.model_path):
            try:
                artifact = joblib.load(self.model_path)
                self.vectorizer = artifact["vectorizer"]
                self.classifier = artifact["classifier"]
                self.calibrator = artifact.get("calibrator")
                if not self.is_custom_trained:
                    self.sample_count = artifact.get("sample_count", 14)
                    self.data_origin = artifact.get("data_origin", "Synthetic demo dataset (data/demo_dataset.json)")
                else:
                    self.sample_count = self.sample_count or int(artifact.get("train_count", 0))
                self.is_trained = True
                return
            except Exception:
                # If loading fails, train from raw data
                pass

        if not os.path.exists(self.data_path):
            self.is_trained = False
            return

        with open(self.data_path, "r", encoding="utf-8") as f:
            demo_items = json.load(f)

        self.sample_count = len(demo_items)
        self.data_origin = "Synthetic demo dataset (data/demo_dataset.json)"
        texts = [item["text"] for item in demo_items]
        labels = [item["label"] for item in demo_items]

        X = self.vectorizer.fit_transform(texts)
        self.classifier.fit(X, labels)
        self.is_trained = True

        # Store trained model artifact
        try:
            os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
            joblib.dump({
                "vectorizer": self.vectorizer,
                "classifier": self.classifier,
                "sample_count": self.sample_count,
                "data_origin": self.data_origin,
                "calibration_status": "DEMO_ONLY",
            }, self.model_path)
        except Exception:
            pass

    def check_availability(self) -> Tuple[AvailabilityStatus, Optional[str]]:
        if not self.is_trained:
            return AvailabilityStatus.UNAVAILABLE, "Demo training dataset missing or uninitialized"
        return AvailabilityStatus.AVAILABLE, None

    def _map_label_to_verdict(self, label: str) -> Verdict:
        label = label.upper()
        if label == "PHISHING":
            return Verdict.PHISHING
        elif label == "SPAM":
            return Verdict.SPAM
        elif label == "SUSPICIOUS":
            return Verdict.SUSPICIOUS
        elif label == "LEGITIMATE":
            return Verdict.LEGITIMATE
        return Verdict.SUSPICIOUS

    async def analyze_round1(
        self,
        parsed_metadata: Dict[str, Any],
        evidence: List[EvidenceItem],
    ) -> AgentReport:
        avail, reason = self.check_availability()
        if avail != AvailabilityStatus.AVAILABLE:
            return AgentReport(
                agent_id="ml",
                round=1,
                verdict=Verdict.ABSTAIN,
                confidence=0.0,
                calibration_status=CalibrationStatus.DEMO_ONLY,
                availability=avail,
                availability_reason=reason,
                limitations=["Agent unavailable"],
                model_identifiers={"model": "TFIDF_MultinomialNB", "status": "untrained"},
            )

        text_to_eval = f"{parsed_metadata.get('subject', '')} {parsed_metadata.get('body_plain', '')}"
        X_test = self.vectorizer.transform([text_to_eval])
        raw_probs_matrix = self.classifier.predict_proba(X_test)
        calibrator_applied = False
        if self.use_calibrated and self.calibrator is not None:
            probs = self.calibrator.predict_proba(raw_probs_matrix)[0]
            classes = getattr(self.calibrator, "classes_", self.classifier.classes_)
            calibrator_applied = True
        else:
            probs = raw_probs_matrix[0]
            classes = self.classifier.classes_

        top_idx = int(np.argmax(probs))
        predicted_label = classes[top_idx]
        top_prob = float(probs[top_idx])

        # Link findings to available evidence IDs
        findings: List[Finding] = []
        ev_id_map = {e.evidence_id: e for e in evidence}

        # Check for matching evidence items
        url_evs = [e.evidence_id for e in evidence if e.category == EvidenceCategory.URL_ANALYSIS]
        hdr_evs = [e.evidence_id for e in evidence if e.category == EvidenceCategory.HEADER_MISMATCH]
        att_evs = [e.evidence_id for e in evidence if e.category == EvidenceCategory.ATTACHMENT_ANALYSIS]

        verdict = self._map_label_to_verdict(predicted_label)

        if verdict == Verdict.PHISHING:
            cited = (url_evs + hdr_evs + att_evs)[:2]
            findings.append(Finding(
                text=f"TF-IDF lexical model detected phishing patterns (prob: {top_prob:.2f})",
                evidence_ids=cited,
            ))
        elif verdict == Verdict.SPAM:
            findings.append(Finding(
                text=f"Lexical frequency matches bulk promotional or unsolicited spam profile (prob: {top_prob:.2f})",
                evidence_ids=url_evs[:1],
            ))
        elif verdict == Verdict.LEGITIMATE:
            findings.append(Finding(
                text=f"Email vocabulary aligns with benign operational communications (prob: {top_prob:.2f})",
                evidence_ids=[],
            ))
        else:
            findings.append(Finding(
                text=f"Ambiguous lexical features resulted in suspicious classification (prob: {top_prob:.2f})",
                evidence_ids=(hdr_evs or url_evs)[:1],
            ))

        if self.is_custom_trained:
            limitations = list(self.calibration_limitations) or [
                f"Trained on historical labeled email corpora (run {self.trained_run_id}); NOT production-grade.",
            ]
            limitations.append("Bag-of-words / TF-IDF lacks semantic understanding of spoofing or context")
        else:
            limitations = [
                f"Trained exclusively on small synthetic demo corpus ({self.sample_count} samples from {self.data_origin}); DEMO_ONLY; never use in production",
                "Bag-of-words / TF-IDF lacks semantic understanding of spoofing or context",
            ]

        return AgentReport(
            agent_id="ml",
            round=1,
            verdict=verdict,
            confidence=round(top_prob, 3),
            calibration_status=self.calibration_status,
            findings=findings,
            limitations=limitations,
            availability=AvailabilityStatus.AVAILABLE,
            model_identifiers={
                "model": "scikit-learn TF-IDF + MultinomialNB",
                "training_samples": self.sample_count,
                "training_origin": self.data_origin,
                "classes": list(classes),
                "features": int(X_test.shape[1]),
                "calibration_status": self.calibration_status.value,
                "calibrator_applied": calibrator_applied,
                "trained_run_id": self.trained_run_id,
                "calibration_scope": self.calibration_scope,
                "storage_path": self.model_path,
            },
            raw_output={c: round(float(p), 4) for c, p in zip(classes, probs)},
        )

    async def analyze_round2(
        self,
        parsed_metadata: Dict[str, Any],
        evidence: List[EvidenceItem],
        round1_reports: List[AgentReport],
        debate_messages: List[DebateMessage],
    ) -> AgentReport:
        # Fetch round 1 ML report
        r1_report = next((r for r in round1_reports if r.agent_id == "ml"), None)
        if not r1_report or r1_report.availability != AvailabilityStatus.AVAILABLE:
            return await self.analyze_round1(parsed_metadata, evidence)

        initial_verdict = r1_report.verdict
        initial_conf = r1_report.confidence
        new_verdict = initial_verdict
        new_conf = initial_conf
        revised = False

        # In Round 2, review peer findings and cited evidence
        critical_evidence_cited = []
        for msg in debate_messages:
            for eid in msg.cited_evidence_ids:
                matching_ev = next((e for e in evidence if e.evidence_id == eid), None)
                if matching_ev and matching_ev.severity in {"CRITICAL", "HIGH"}:
                    critical_evidence_cited.append(eid)

        # If peer agents identified severe objective evidence (e.g. auth fail, brand spoof url)
        # and ML initially labeled it LEGITIMATE or SPAM, revise toward SUSPICIOUS or PHISHING
        if critical_evidence_cited:
            if initial_verdict in {Verdict.LEGITIMATE, Verdict.SPAM}:
                new_verdict = Verdict.SUSPICIOUS
                new_conf = max(initial_conf, 0.70)
                revised = True

        findings = list(r1_report.findings)
        if revised:
            findings.append(Finding(
                text=f"Round 2 revision: adjusted verdict to {new_verdict.value} due to corroborated high-severity peer evidence",
                evidence_ids=critical_evidence_cited[:2],
            ))

        return AgentReport(
            agent_id="ml",
            round=2,
            verdict=new_verdict,
            confidence=round(new_conf, 3),
            calibration_status=self.calibration_status,
            findings=findings,
            limitations=r1_report.limitations,
            availability=AvailabilityStatus.AVAILABLE,
            model_identifiers=r1_report.model_identifiers,
            raw_output=r1_report.raw_output,
            revised_from_round1=revised,
        )
