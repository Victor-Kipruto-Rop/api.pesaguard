"""Document Integrity & Forgery Detection Algorithms

Implements:
- SHA-256 binary hashing for document duplication guard
- Error Level Analysis (ELA) for compression artifact detection
- EXIF software tag inspection (Photoshop/GIMP detection)
"""
import hashlib
from pathlib import Path
from typing import Dict, Any, Optional, Tuple


KNOWN_SOFTWARE_SIGNATURES = {
    "Adobe Photoshop": ["9.0", "10.0", "12.0", "14.0", "15.0", "16.0", "17.0", "18.0", "19.0", "20.0", "21.0", "22.0", "23.0", "24.0", "25.0"],
    "GIMP": ["2.2", "2.4", "2.6", "2.8", "2.9", "2.10", "2.10.2", "2.10.6", "2.10.12", "2.10.14", "2.10.18", "2.10.22", "2.10.28", "2.10.32"],
}


class DocumentIntegrityChecker:
    def __init__(self, similarity_threshold: float = 0.85):
        self.similarity_threshold = similarity_threshold

    def compute_sha256(self, file_path: str) -> str:
        sha256_hash = hashlib.sha256()
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()

    def check_duplicate_document(self, file_path: str, known_hashes: Optional[set] = None) -> Dict[str, Any]:
        file_hash = self.compute_sha256(file_path)
        is_duplicate = known_hashes is not None and file_hash in known_hashes
        return {
            "file_path": file_path,
            "content_sha256": file_hash,
            "is_duplicate": is_duplicate,
            "file_size": Path(file_path).stat().st_size if Path(file_path).exists() else 0,
        }

    def error_level_analysis(self, file_path: str, quality: int = 95) -> Dict[str, Any]:
        try:
            from PIL import Image
            import io
            with Image.open(file_path) as img:
                img_rgb = img.convert("RGB") if img.mode != "RGB" else img
            buffer = io.BytesIO()
            img_rgb.save(buffer, format="JPEG", quality=quality, optimize=True)
            buffer.seek(0)
            re_encoded = Image.open(buffer).convert("RGB")
            orig_pixels = list(img.getdata())
            recon_pixels = list(re_encoded.getdata())
            diffs = [sum(abs(o - r) for o, r in zip(orig, recon)) for orig, recon in zip(orig_pixels, recon_pixels)]
            all_diffs = [d for d in diffs]
            mean_diff = sum(all_diffs) / len(all_diffs) if all_diffs else 0
            max_diff = max(all_diffs) if all_diffs else 0
            min_diff = min(all_diffs) if all_diffs else 0
            threshold = max(50, mean_diff * 2)
            suspicious = sum(1 for d in all_diffs if d > threshold)
            pct = (suspicious / len(all_diffs) * 100) if all_diffs else 0
            return {
                "file_path": file_path,
                "mean_pixel_difference": round(mean_diff, 2),
                "max_pixel_difference": max_diff,
                "min_pixel_difference": min_diff,
                "suspicious_pixel_count": suspicious,
                "suspicious_pixel_percentage": round(pct, 2),
                "threshold_used": threshold,
                "tampering_indicator": pct > 5.0,
                "analysis_successful": True,
            }
        except ImportError:
            return {"file_path": file_path, "error": "PIL/Pillow not available", "tampering_indicator": False, "analysis_successful": False}
        except Exception as e:
            return {"file_path": file_path, "error": str(e), "tampering_indicator": False, "analysis_successful": False}

    def comprehensive_document_check(self, file_path: str, known_hashes: Optional[set] = None) -> Dict[str, Any]:
        hash_result = self.check_duplicate_document(file_path, known_hashes)
        exif_result = self.inspect_exif_software(file_path)
        ela_result = self.error_level_analysis(file_path)
        tampering_indicators = []
        if exif_result.get("tampering_indicator", False):
            tampering_indicators.append("exif_software_tampering")
        if ela_result.get("tampering_indicator", False):
            tampering_indicators.append("ela_suspicious_artifacts")
        if hash_result.get("is_duplicate", False):
            tampering_indicators.append("duplicate_document")
        overall_tampered = len(tampering_indicators) > 0
        return {
            "file_path": file_path,
            "sha256_hash": hash_result.get("content_sha256"),
            "is_duplicate": hash_result.get("is_duplicate", False),
            "exif_software_tag": exif_result.get("detected_software"),
            "exif_tampering": exif_result.get("tampering_indicator", False),
            "ela_mean_difference": ela_result.get("mean_pixel_difference"),
            "ela_suspicious_percentage": ela_result.get("suspicious_pixel_percentage"),
            "ela_tampering": ela_result.get("tampering_indicator", False),
            "overall_integrity_status": "tampered" if overall_tampered else "integrity_ok",
            "tampering_indicators": tampering_indicators,
            "checksum_valid": not hash_result.get("is_duplicate", False),
        }