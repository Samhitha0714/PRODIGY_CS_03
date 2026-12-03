"""Local-only password complexity evaluator (never stores or logs passwords)."""

from __future__ import annotations

import re
from typing import Any

COMMON_PASSWORDS = {
    "password",
    "password1",
    "password123",
    "passw0rd",
    "p@ssword",
    "p@ssw0rd",
    "123456",
    "1234567",
    "12345678",
    "123456789",
    "1234567890",
    "qwerty",
    "qwerty123",
    "letmein",
    "welcome",
    "admin",
    "admin123",
    "root",
    "iloveyou",
    "monkey",
    "dragon",
    "sunshine",
    "princess",
    "football",
    "baseball",
    "shadow",
    "master",
    "trustno1",
    "abc123",
    "111111",
    "000000",
    "654321",
    "zaq12wsx",
    "asdfgh",
    "changeme",
    "test123",
    "guest",
}

KEYBOARD_SEQUENCES = ("qwerty", "asdfgh", "zxcvbn", "12345", "23456", "34567", "45678", "56789", "09876")
PERSONAL_INFO_TERMS = ("admin", "user", "login", "name", "birth", "bday", "phone", "home", "india", "prodigy")


def _has_sequential_chars(text: str) -> bool:
    lowered = text.lower()
    # 3+ sequential digits (e.g., 123, 789) or 4+ sequential letters (e.g., abcd)
    for i in range(len(lowered) - 2):
        chunk3 = lowered[i : i + 3]
        if chunk3.isdigit():
            diffs = [ord(chunk3[j + 1]) - ord(chunk3[j]) for j in range(2)]
            if all(d == 1 for d in diffs) or all(d == -1 for d in diffs):
                return True
    for i in range(len(lowered) - 3):
        chunk4 = lowered[i : i + 4]
        if chunk4.isalpha():
            diffs = [ord(chunk4[j + 1]) - ord(chunk4[j]) for j in range(3)]
            if all(d == 1 for d in diffs) or all(d == -1 for d in diffs):
                return True
    return False


def _has_repeated_chars(text: str, run_length: int = 3) -> bool:
    return bool(re.search(rf"(.)\1{{{run_length - 1},}}", text))


def evaluate_password(password: str) -> dict[str, Any]:
    """Evaluate password complexity locally without storing or logging input."""
    if not isinstance(password, str):
        raise ValueError("Password must be a string.")

    if password == "":
        return {
            "is_empty": True,
            "length": 0,
            "score": 0,
            "category": "Empty",
            "color_key": "empty",
            "criteria": {
                "min_length": False,
                "recommended_length": False,
                "uppercase": False,
                "lowercase": False,
                "digit": False,
                "special": False,
            },
            "warnings": [],
            "missing_criteria": [
                "At least 8 characters (12+ recommended)",
                "Uppercase letters (A-Z)",
                "Lowercase letters (a-z)",
                "Numeric digits (0-9)",
                "Special characters (e.g., !@#$%^&*)",
            ],
            "suggestions": [
                "Enter a password to begin real-time local strength evaluation."
            ],
            "security_note": (
                "Character diversity alone does not guarantee password security. "
                "Length, unpredictability, and avoiding personal or leaked words matter most."
            ),
        }

    length = len(password)
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(not c.isalnum() and not c.isspace() for c in password)
    has_min_len = length >= 8
    has_rec_len = length >= 12

    criteria = {
        "min_length": has_min_len,
        "recommended_length": has_rec_len,
        "uppercase": has_upper,
        "lowercase": has_lower,
        "digit": has_digit,
        "special": has_special,
    }

    # Base score components (0-100)
    if length < 6:
        score = 5
    elif length < 8:
        score = 15
    elif length < 12:
        score = 26
    elif length < 16:
        score = 34
    else:
        score = 40

    if has_upper:
        score += 12
    if has_lower:
        score += 12
    if has_digit:
        score += 12
    if has_special:
        score += 12

    unique_ratio = len(set(password)) / max(length, 1)
    if unique_ratio >= 0.75 and length >= 10:
        score += 12
    elif unique_ratio >= 0.55 and length >= 8:
        score += 6

    warnings: list[str] = []
    lowered = password.lower()
    stripped_common = re.sub(r"[^a-z0-9@]", "", lowered)

    is_common = lowered in COMMON_PASSWORDS or stripped_common in COMMON_PASSWORDS
    if is_common:
        warnings.append(
            "Matches a widely known common password that attackers test first."
        )
        score = min(score, 15)

    if any(seq in lowered for seq in KEYBOARD_SEQUENCES) or _has_sequential_chars(password):
        warnings.append(
            "Contains predictable keyboard or sequential patterns (e.g., '1234', 'abcd', 'qwerty')."
        )
        score -= 18

    if _has_repeated_chars(password):
        warnings.append(
            "Contains repeated character runs (e.g., 'aaa', '111'), reducing unpredictability."
        )
        score -= 15

    if re.search(r"(19[6-9]\d|20[0-3]\d)", password):
        warnings.append(
            "Contains a 4-digit year pattern; avoid birth years, anniversaries, or personal dates."
        )
        score -= 10

    if any(term in lowered for term in PERSONAL_INFO_TERMS):
        warnings.append(
            "Contains generic/personal-style words (e.g., 'admin', 'user', 'name'); avoid personal info."
        )
        score -= 10

    class_count = sum([has_upper, has_lower, has_digit, has_special])

    if not has_min_len:
        score = min(score, 35)
    elif not has_rec_len and class_count < 4:
        score = min(score, 55)
    elif not has_rec_len:
        score = min(score, 74)
    elif class_count < 3 and length < 16:
        score = min(score, 58)

    score = max(0, min(100, score))

    if score < 20:
        category = "Very Weak"
        color_key = "very-weak"
    elif score < 40:
        category = "Weak"
        color_key = "weak"
    elif score < 60:
        category = "Moderate"
        color_key = "moderate"
    elif score < 80:
        category = "Strong"
        color_key = "strong"
    else:
        category = "Very Strong"
        color_key = "very-strong"

    missing_criteria: list[str] = []
    suggestions: list[str] = []

    if not has_min_len:
        missing_criteria.append("Minimum 8 characters")
        suggestions.append("Increase password length to at least 12–16 characters.")
    elif not has_rec_len:
        suggestions.append(
            "Consider expanding to 12+ characters (or a multi-word passphrase) for stronger brute-force resistance."
        )

    if not has_upper:
        missing_criteria.append("Uppercase letters (A-Z)")
        suggestions.append("Add uppercase letters (A–Z) mixed unpredictably.")
    if not has_lower:
        missing_criteria.append("Lowercase letters (a-z)")
        suggestions.append("Add lowercase letters (a–z).")
    if not has_digit:
        missing_criteria.append("Numeric characters (0-9)")
        suggestions.append("Include numeric digits (0–9) not tied to dates or years.")
    if not has_special:
        missing_criteria.append("Special characters (!@#$%^&*)")
        suggestions.append("Include special symbols such as !, @, #, $, %, ^, &, *.")

    if warnings:
        suggestions.append(
            "Replace predictable words, personal info, and common patterns with random words or a password manager."
        )
    elif not suggestions:
        suggestions.append(
            "Strong structure. Ensure this password is unique to one account and never reused."
        )

    return {
        "is_empty": False,
        "length": length,
        "score": score,
        "category": category,
        "color_key": color_key,
        "criteria": criteria,
        "warnings": warnings,
        "missing_criteria": missing_criteria,
        "suggestions": suggestions,
        "security_note": (
            "Character diversity alone does not guarantee password security. "
            "Attackers crack short or predictable passwords even when all character types are present—prioritize length, randomness, and uniqueness."
        ),
    }
