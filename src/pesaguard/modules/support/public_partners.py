"""Public, read-only partner directory. Deliberately independent of customer data."""

from __future__ import annotations

import logging
import unicodedata
from typing import Literal

from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel, Field, ValidationError, field_validator

from .approved_partner_catalog import APPROVED_PARTNER_CATALOG

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/public", tags=["Public"])


class PublicPartner(BaseModel):
    name: str = Field(min_length=1, max_length=120, strict=True)
    category: Literal["implementation", "technology", "referral"]
    description: str = Field(min_length=1, max_length=500, strict=True)

    @field_validator("name", "description")
    @classmethod
    def validate_display_text(cls, value: str) -> str:
        if value != value.strip() or any(
            unicodedata.category(char) in {"Cc", "Cs"} for char in value
        ):
            raise ValueError("must be trimmed, single-line display text")
        return value


class PublicPartnerDirectory(BaseModel):
    partners: list[PublicPartner] = Field(max_length=100)


@router.get(
    "/partners",
    response_model=PublicPartnerDirectory,
    summary="List partners approved for public display",
    responses={503: {"description": "The partner directory is temporarily unavailable."}},
)
def list_partners(response: Response) -> PublicPartnerDirectory:
    response.headers["Cache-Control"] = "no-store"
    if len(APPROVED_PARTNER_CATALOG) <= 100:
        try:
            partners = [
                PublicPartner(
                    name=record["name"],
                    category=record["category"],
                    description=record["description"],
                )
                for record in APPROVED_PARTNER_CATALOG
                if record["approved_for_publication"] is True
            ]
            return PublicPartnerDirectory(partners=partners)
        except (KeyError, TypeError, ValidationError):
            pass

    # Never include malformed record values in responses or logs.
    logger.error("Public partner catalog failed validation")
    raise HTTPException(
        status_code=503,
        detail="The partner directory is temporarily unavailable.",
        headers={"Cache-Control": "no-store"},
    )
