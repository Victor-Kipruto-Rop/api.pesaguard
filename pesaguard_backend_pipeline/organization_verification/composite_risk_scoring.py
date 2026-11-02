"""Composite Risk-Scoring & Automated Routing Engine

Implements:
- Weighted Risk Calculation Model: Risk Score = w1(Document Confidence) + w2(Registry Match) + w3(Tampering Flag)
- Conditional workflow routing: 100% match -> Verified; anomalies -> Manual Compliance Review Queue
"""
from typing import Dict, Any, Optional
from .document_integrity import DocumentIntegrityChecker
from .ocr_entity_extraction import OCREntityExtractor
from .fuzzy_matching import compare_strings, fuzzy_match_company_names
from .tax_id_checksum import comprehensive_tax_id_check


# Weight coefficients for the risk model
RISK_WEIGHTS = {
    "document_confidence": 0.4,
    "registry_match": 0.35,
    "tampering_flag": 0.25,
}

# Decision thresholds
DECISION_THRESHOLDS = {
    "verified_threshold": 0.8,
    "manual_review_threshold": 0.5,
    "rejected_threshold": 0.3,
}


class CompositeRiskScorer:
    def __init__(self):
        from .document_integrity import DocumentIntegrityChecker
        self.document_checker = DocumentIntegrityChecker()
        self.weights = RISK_WEIGHTS

    def calculate_risk_score(self,
                             doc_integrity: Dict[str, Any],
                             tax_id_validation: Dict[str, Any],
                             name_comparison: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate weighted risk score based on three components.

        Risk Score = w1(Document Confidence) + w2(Registry Match) + w3(Tampering Flag)

        All components are normalized to 0-1 scale where:
        - Higher = more confident/trustworthy
        - Lower = more risky/suspicious

        The final risk score is inverted to produce a risk percentage.
        """
        doc_confidence = self._extract_component_score(doc_integrity, "overall_integrity_status")
        registry_match = self._extract_component_score(tax_id_validation, "is_valid")
        tampering_flag = self._extract_tampering_flag(doc_integrity)

        w1 = self.weights["document_confidence"]
        w2 = self.weights["registry_match"]
        w3 = self.weights["tampering_flag"]

        trustworthiness = (
            w1 * doc_confidence +
            w2 * registry_match +
            w3 * (1 - tampering_flag)
        )

        risk_score = 1 - trustworthiness

        return {
            "risk_score": round(risk_score, 4),
            "trustworthiness": round(trustworthiness, 4),
            "component_breakdown": {
                "document_confidence": round(doc_confidence, 4),
                "registry_match": round(registry_match, 4),
                "tampering_flag": round(tampering_flag, 4),
                "weight_document_confidence": w1,
                "weight_registry_match": w2,
                "weight_tampering_flag": w3,
            },
            "weights_used": self.weights.copy(),
        }

    def _extract_tampering_flag(self, doc_integrity: Dict[str, Any]) -> float:
        """Extract tampering flag from document integrity result.

        Returns 1.0 if tampering detected, 0.0 if clean, 0.5 if uncertain.
        """
        tampering_indicators = doc_integrity.get("tampering_indicators", [])
        overall_status = doc_integrity.get("overall_integrity_status", "integrity_ok")

        if overall_status == "tampered":
            return 1.0
        if tampering_indicators:
            return 1.0
        if overall_status == "integrity_ok":
            return 0.0
        return 0.5

    def _extract_component_score(self, validation_result: Dict[str, Any], score_key: str) -> float:
        """Extract a 0-1 component score from a validation result."""
        if score_key == "overall_integrity_status":
            status = validation_result.get("overall_integrity_status", "integrity_ok")
            if status == "tampered":
                return 0.0
            elif status == "integrity_ok":
                return 1.0
            else:
                return 0.5

        elif score_key == "is_valid":
            return 1.0 if validation_result.get("is_valid", False) else 0.0

        elif score_key in validation_result:
            val = validation_result[score_key]
            if isinstance(val, (int, float)):
                return min(max(val, 0.0), 1.0)
            return 0.5

        return 0.5

    def assess_organization(self,
                       file_path: str,
                       tax_id: str,
                       registered_name: str,
                       extracted_name: str) -> Dict[str, Any]:
        """Full organization assessment - run all algorithms and produce final decision.

        Args:
            file_path: Path to the organization document
            tax_id: The organization's tax/registration ID
            registered_name: Name as registered in official records
            extracted_name: Name extracted from OCR

        Returns:
            Dict with full assessment results and routing decision
        """
        doc_integrity = self.document_checker.comprehensive_document_check(file_path)
        tax_id_validation = comprehensive_tax_id_check(tax_id)
        name_comparison = fuzzy_match_company_names(extracted_name, registered_name)

        risk_assessment = self.calculate_risk_score(doc_integrity, tax_id_validation, name_comparison)

        verified_threshold = self.thresholds["verified_threshold"]
        manual_review_threshold = self.thresholds["manual_review_threshold"]
        rejected_threshold = self.thresholds["rejected_threshold"]

        risk_score = risk_assessment["risk_score"]

        if risk_score <= rejected_threshold:
            routing_decision = "rejected"
            routing_reason = f"Risk score {risk_score:.2f} too low - organization rejected"
        elif risk_score <= manual_review_threshold:
            routing_decision = "manual_compliance_review"
            routing_reason = f"Risk score {risk_score:.2f} - requires manual compliance review"
        elif risk_score >= verified_threshold:
            routing_decision = "verified"
            routing_reason = f"Risk score {risk_score:.2f} - organization verified (100% match)"
        else:
            routing_decision = "manual_compliance_review"
            routing_reason = f"Risk score {risk_score:.2f} - borderline case, manual review required"

        return {
            "routing_decision": routing_decision,
            "routing_reason": routing_reason,
            "risk_score": risk_score,
            "trustworthiness": risk_assessment["trustworthiness"],
            "document_integrity": {
                "overall_status": doc_integrity.get("overall_integrity_status"),
                "tampering_indicators": doc_integrity.get("tampering_indicators", []),
                "exif_software": doc_integrity.get("exif_software_tag"),
            },
            "tax_id_validation": {
                "is_valid": tax_id_validation.get("is_valid", False),
                "format_valid": tax_id_validation.get("format_validation", {}).get("is_valid_format", False),
                "checksum_valid": tax_id_validation.get("format_validation", {}).get("checksum_valid", False),
            },
            "name_comparison": name_comparison,
            "risk_breakdown": risk_assessment["component_breakdown"],
            "weights_used": risk_assessment["weights_used"],
        }
