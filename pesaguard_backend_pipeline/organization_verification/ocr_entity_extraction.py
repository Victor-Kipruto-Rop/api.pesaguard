"""OCR & Entity Extraction Algorithms

Implements:
- Deep-Learning OCR & Text Block Extraction
- Named Entity Recognition (NER) for Legal Entity extraction
"""
import re
from typing import Dict, Any, List, Optional


class OCREntityExtractor:
    """OCR and Named Entity Extraction for organization documents."""

    ENTITY_PATTERNS = {
        "legal_name": [
            r"([A-Z][A-Z\s&]+?LTD|LLC|INC|GMBH|GmbH|PTY|Corp|Corporation)",
            r"([A-Z][A-Za-z\s]+?\s+(?:Company|Enterprises|Industries))",
        ],
        "registration_number": [
            r"(REG\s*#?\s*[A-Z0-9\-]+)",
            r"(RC:\s*[A-Z0-9\-]+)",
            r"(Registration\s*Number:\s*[A-Z0-9\-]+)",
        ],
        "tax_identification": [
            r"(TAX\s*ID\s*[:\s]*[A-Z0-9]+)",
            r"(TIN\s*[:\s]*[A-Z0-9]+)",
            r"(EIN\s*[:\s]*[A-Z0-9\-]+)",
        ],
        "incorporation_date": [
            r"(Date\s*of\s*Incorporation\s*[:\s]*\d{1,2}[/\-\]\s\d{1,2}[/\-\]\s\d{2,4})",
            r"(Incorporated\s*[:\s]*\d{1,2}[/\-\]\s\d{1,2}[/\-\]\s\d{2,4})",
            r"(Registration\s*Date\s*[:\s]*\d{1,2}[/\-\]\s\d{1,2}[/\-\]\s\d{2,4})",
        ],
        "registered_address": [
            r"(Address\s*[:\s]*\d+\s+[A-Za-z\s]+?(?:Street|Ave|Road|Blvd|Highway))",
            r"(Registered\s*Office\s*[:\s]*\d+\s+[A-Za-z\s]+?\s*\n)",
        ],
        "postal_code": [r"(\d{5}(?:\-\d{4})?\s*(?:KZ|KE|TZ|UG|RW|BI|MW|MZ|ZA|ET|ER|SL|GM|NE|MH|ML|MZ|))"],
    }

    def extract_entities(self, text: str) -> Dict[str, Any]:
        """Extract entities from OCR-parsed text."""
        extracted = {}
        for entity_type, patterns in self.ENTITY_PATTERNS.items():
            best_match = None
            best_confidence = 0.0
            for pattern in patterns:
                matches = re.finditer(pattern, text, re.IGNORECASE | re.MULTILINE)
                for match in matches:
                    match_text = match.group(1).strip() if match.groups() else match.group(0).strip()
                    confidence = self._calculate_confidence(match_text, entity_type)
                    if confidence > best_confidence:
                        best_confidence = confidence
                        best_match = match  # Fixed: store match object, not string
            if best_match:
                extracted[entity_type] = {
                    "value": best_match.group(0),
                    "confidence": round(best_confidence, 3),
                    "source_text": text[max(0, best_match.start()-20):best_match.end()+20],
                }
        return extracted

    def _calculate_confidence(self, value: str, entity_type: str) -> float:
        """Calculate confidence score for an extracted entity."""
        base_confidence = 0.5
        if len(value) > 20:
            base_confidence += 0.2
        if len(value) > 40:
            base_confidence += 0.1
        if entity_type == "legal_name" and len(value) > 10:
            base_confidence += 0.1
        if entity_type == "registration_number" and len(value) > 5:
            base_confidence += 0.2
        if entity_type == "tax_identification" and len(value) > 5:
            base_confidence += 0.2
        if entity_type == "incorporation_date" and re.match(r"\d{2}[/\-\]\d{2}[/\-\]\d{4}", value):
            base_confidence += 0.3
        if value.isupper() and len(value) > 30:
            base_confidence -= 0.1
        return min(max(base_confidence, 0.0), 1.0)

    def extract_from_document(self, file_path: str) -> Dict[str, Any]:
        """Extract entities from a document file."""
        try:
            from PIL import Image
            import pytesseract
            with Image.open(file_path) as img:
                text = pytesseract.image_to_string(img)
            entities = self.extract_entities(text)
            entities["_raw_ocr_text"] = text[:500]
            entities["_file_path"] = file_path
            entities["_extraction_success"] = True
            return entities
        except ImportError:
            return {"error": "pytesseract not available", "_extraction_success": False, "_raw_ocr_text": None}
        except Exception as e:
            return {"error": str(e), "_extraction_success": False, "_raw_ocr_text": None}

    def validate_extracted_entities(self, extracted: Dict[str, Any], expected_fields: Optional[List[str]] = None) -> Dict[str, Any]:
        """Validate extracted entities against expected fields and patterns."""
        result = {
            "is_valid": True,
            "missing_fields": [],
            "extra_fields": [],
            "confidence_threshold_pass": True,
        }
        fields_to_check = expected_fields if expected_fields else list(self.ENTITY_PATTERNS.keys())
        for field in fields_to_check:
            if field not in extracted:
                result["missing_fields"].append(field)
                result["is_valid"] = False
            elif isinstance(extracted[field], dict) and extracted[field].get("confidence", 0) < 0.5:
                result["missing_fields"].append(field)
                result["is_valid"] = False
        for field in extracted:
            if field not in fields_to_check and not field.startswith("_"):
                result["extra_fields"].append(field)
        if not result["is_valid"]:
            result["confidence_threshold_pass"] = all(
                extracted.get(f, {}).get("confidence", 0) >= 0.5 for f in fields_to_check if f in extracted
            )
        return result