"""Evidence completeness scoring for unified findings."""

from security_control_plane.models.finding import UnifiedFinding
from security_control_plane.validation.evidence_validator import evidence_completeness_checks


def calculate_evidence_completeness_score(finding: UnifiedFinding) -> int:
    """Calculate evidence completeness as a score from 0 to 100."""

    checks = evidence_completeness_checks(finding)
    if not checks:
        return 0

    passed_checks = sum(1 for passed in checks.values() if passed)
    return int(round((passed_checks / len(checks)) * 100))
