"""QRL MVP — verification-gated branded credential engine + signed revocable registry."""
from .engine import generate_qrl, decode_image, DecodeReport, LogoTooDifficult
from .registry import Registry, VerifyResult

__all__ = [
    "generate_qrl", "decode_image", "DecodeReport", "LogoTooDifficult",
    "Registry", "VerifyResult",
]
