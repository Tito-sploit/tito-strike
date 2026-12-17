"""Findings, severity and the 0-100 score.

The score uses the same weights as Tito Recon so reports from the two tools can
sit side by side: 25 per critical, 15 per high, 8 per medium, 3 per low.
"""

from __future__ import annotations

SEVERITY_WEIGHT = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

CONFIDENCE_LABEL = {
    "confirmed": "Confirmed",
    "likely": "Likely",
    "review": "Needs review",
}


class Finding:
    """One thing worth telling the client about."""

    def __init__(self, category, title, severity, confidence, url, param="",
                 method="GET", evidence="", detail="", recommendation="",
                 request="", response="", cwe="", extra=None):
        self.category = category
        self.title = title
        self.severity = severity
        self.confidence = confidence
        self.url = url
        self.param = param
        self.method = method
        self.evidence = evidence
        self.detail = detail
        self.recommendation = recommendation
        self.request = request
        self.response = response
        self.cwe = cwe
        self.extra = extra or {}
        # The query string is not part of the identity: the same parameter on
        # the same path is the same finding whatever value it carried.
        self.key = "%s|%s|%s|%s" % (category, method, (url or "").split("?")[0], param)

    def as_dict(self):
        return {
            "category": self.category,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "confidence_label": CONFIDENCE_LABEL.get(self.confidence, self.confidence),
            "url": self.url,
            "method": self.method,
            "parameter": self.param,
            "evidence": self.evidence,
            "detail": self.detail,
            "recommendation": self.recommendation,
            "request": self.request,
            "response": self.response,
            "cwe": self.cwe,
            "extra": self.extra,
        }

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<Finding %s %s %s>" % (self.severity, self.category, self.url)


class Findings:
    """Ordered, de-duplicated collection of findings."""

    def __init__(self):
        self.items = []
        self._keys = {}

    def add(self, finding):
        # Keep the strongest version of a duplicate: one finding per
        # (category, method, url, parameter), upgraded if a later test proves
        # more than an earlier one did.
        existing = self._keys.get(finding.key)
        if existing is not None:
            if SEVERITY_WEIGHT[finding.severity] > SEVERITY_WEIGHT[existing.severity]:
                index = self.items.index(existing)
                self.items[index] = finding
                self._keys[finding.key] = finding
            return self._keys[finding.key]
        self._keys[finding.key] = finding
        self.items.append(finding)
        return finding

    def __len__(self):
        return len(self.items)

    def __iter__(self):
        return iter(self.items)

    def counts(self):
        counts = {severity: 0 for severity in SEVERITY_ORDER}
        for finding in self.items:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def sorted(self):
        return sorted(
            self.items,
            key=lambda f: (SEVERITY_ORDER.index(f.severity), f.category, f.url),
        )

    def score(self):
        penalty = sum(SEVERITY_WEIGHT[f.severity] for f in self.items)
        return max(0, 100 - penalty)

    def grade(self):
        score = self.score()
        if score >= 90:
            return "A"
        if score >= 75:
            return "B"
        if score >= 60:
            return "C"
        if score >= 40:
            return "D"
        return "F"


def grade_for(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"
