"""PesaGuard Organization Verification Algorithms

Implements the 5 algorithm categories for organization verification:
1. Document Integrity & Forgery Detection
2. OCR & Entity Extraction
3. Fuzzy-Matching & Cross-Validation
4. Tax ID & Registry Checksum
5. Composite Risk-Scoring & Routing
"""

from .document_integrity import DocumentIntegrityChecker
from .ocr_entity_extraction import OCREntityExtractor
from .fuzzy_matching import levenshtein_distance, jaro_winkler_similarity, compare_strings, fuzzy_match_company_names
from .tax_id_checksum import validate_tax_id_pattern, validate_checksum, cross_check_registry, comprehensive_tax_id_check
from .composite_risk_scoring import CompositeRiskScorer, RISK_WEIGHTS, DECISION_THRESHOLDS
from .policy import (
    CASE_STATUSES,
    CHECK_STATUSES,
    VerificationCheck,
    decide_case_status,
    validate_case_transition,
)

__all__ = [
    "DocumentIntegrityChecker",
    "OCREntityExtractor",
    "levenshtein_distance",
    "jaro_winkler_similarity",
    "compare_strings",
    "fuzzy_match_company_names",
    "validate_tax_id_pattern",
    "validate_checksum",
    "cross_check_registry",
    "comprehensive_tax_id_check",
    "CompositeRiskScorer",
    "RISK_WEIGHTS",
    "DECISION_THRESHOLDS",
    "CASE_STATUSES",
    "CHECK_STATUSES",
    "VerificationCheck",
    "decide_case_status",
    "validate_case_transition",
]