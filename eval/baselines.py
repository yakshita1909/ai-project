"""Simple reference baselines evaluated on the exact same locked test split.

1. MajorityClassBaseline:
   Always predicts the most frequent class in the train-reserved split (ties broken alphabetically).
   Never inspects test labels.

2. KeywordRuleBaseline:
   Deterministic, fully documented lexical rule baseline with zero ML training:
   - PHISHING if >= 2 phishing credential/account-takeover cues appear (or 1 credential cue + urgent threat cue)
   - SPAM if >= 2 bulk promotional / marketing cues appear
   - SUSPICIOUS if >= 1 wire-transfer / payment-redirect cue appears
   - LEGITIMATE otherwise
"""
from collections import Counter
import re
from typing import Any, Dict, List, Optional, Tuple


PHISHING_CREDENTIAL_PATTERNS = [
    re.compile(r"\bverify\s+your\s+(?:account|identity|password|credentials)\b", re.IGNORECASE),
    re.compile(r"\bconfirm\s+your\s+(?:identity|account|password|banking)\b", re.IGNORECASE),
    re.compile(r"\bupdate\s+your\s+(?:password|credit\s+card|billing|payment)\b", re.IGNORECASE),
    re.compile(r"\breset\s+your\s+password\b", re.IGNORECASE),
    re.compile(r"\blogin\s+credentials\b", re.IGNORECASE),
    re.compile(r"\bsign[\s-]?in\s+immediately\b", re.IGNORECASE),
]

PHISHING_URGENCY_PATTERNS = [
    re.compile(r"\baccount\s+(?:will\s+be\s+)?(?:suspended|terminated|locked|frozen|closed)\b", re.IGNORECASE),
    re.compile(r"\bwithin\s+(?:24\s+hours|2\s+hours|48\s+hours)\b", re.IGNORECASE),
    re.compile(r"\burgent\s+(?:notice|action\s+required|security\s+alert)\b", re.IGNORECASE),
    re.compile(r"\bunusual\s+sign[\s-]?in\s+activity\b", re.IGNORECASE),
]

SPAM_PATTERNS = [
    re.compile(r"\b(?:save|discount|off)\s+\d{2}%\b", re.IGNORECASE),
    re.compile(r"\b(?:free\s+offer|exclusive\s+offer|limited\s+time\s+offer|special\s+promotion)\b", re.IGNORECASE),
    re.compile(r"\b(?:unsubscribe|opt[\s-]?out|marketing\s+blast|promotional\s+circular)\b", re.IGNORECASE),
    re.compile(r"\b(?:boost\s+your\s+traffic|seo\s+suite|luxury\s+watches|viagra|casino|lottery|prize\s+winner)\b", re.IGNORECASE),
]

SUSPICIOUS_PAYMENT_PATTERNS = [
    re.compile(r"\b(?:wire\s+transfer|routing\s+number|updated\s+bank\s+details|gift\s+cards?)\b", re.IGNORECASE),
    re.compile(r"\b(?:bitcoin|crypto\s+wallet|iban|swift\s+code)\b", re.IGNORECASE),
]


class MajorityClassBaseline:
    """Always predicts the majority class learned exclusively from the train-reserved split."""

    name = "always_majority_class"

    def __init__(self, train_labels: List[str]):
        counts = Counter(train_labels)
        if not counts:
            self.majority_class = "LEGITIMATE"
            self.majority_prior = 0.5
        else:
            self.majority_class = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
            self.majority_prior = counts[self.majority_class] / sum(counts.values())

    def predict(self, parsed_metadata: Dict[str, Any]) -> Tuple[str, float]:
        return self.majority_class, round(float(self.majority_prior), 4)


class KeywordRuleBaseline:
    """Simple documented deterministic lexical heuristic baseline (no ML)."""

    name = "keyword_rule_baseline"
    documentation = (
        "Deterministic lexical rules: PHISHING if >=2 phishing credential cues or (credential cue + urgency threat cue); "
        "SPAM if >=2 promotional/marketing cues; SUSPICIOUS if >=1 payment/wire redirect cue; else LEGITIMATE."
    )

    def predict(self, parsed_metadata: Dict[str, Any]) -> Tuple[str, Optional[float]]:
        text = f"{parsed_metadata.get('subject', '')}\n{parsed_metadata.get('body_plain', '')}"
        cred_hits = sum(1 for p in PHISHING_CREDENTIAL_PATTERNS if p.search(text))
        urg_hits = sum(1 for p in PHISHING_URGENCY_PATTERNS if p.search(text))
        spam_hits = sum(1 for p in SPAM_PATTERNS if p.search(text))
        susp_hits = sum(1 for p in SUSPICIOUS_PAYMENT_PATTERNS if p.search(text))

        if cred_hits >= 2 or (cred_hits >= 1 and urg_hits >= 1):
            return "PHISHING", None
        if spam_hits >= 2:
            return "SPAM", None
        if susp_hits >= 1:
            return "SUSPICIOUS", None
        return "LEGITIMATE", None
