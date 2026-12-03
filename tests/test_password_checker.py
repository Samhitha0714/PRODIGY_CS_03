"""Automated test suite for PRODIGY_CS_03 (Password Complexity Checker)."""

import pytest

from main import create_app
from password_checker import evaluate_password


class TestPasswordCheckerCore:
    def test_empty_password(self):
        res = evaluate_password("")
        assert res["is_empty"] is True
        assert res["category"] == "Empty"
        assert res["score"] == 0
        assert all(not v for v in res["criteria"].values())

    def test_very_weak_common_password(self):
        res = evaluate_password("password123")
        assert res["category"] == "Very Weak"
        assert res["score"] < 20
        assert any("common password" in w.lower() for w in res["warnings"])

    def test_all_five_strength_categories(self):
        assert evaluate_password("password123")["category"] == "Very Weak"
        assert evaluate_password("Ab1!xyz")["category"] == "Weak"
        assert evaluate_password("Cyber942")["category"] == "Moderate"
        assert evaluate_password("K9mP#vQ2xR")["category"] == "Strong"
        assert evaluate_password("V9$kL2#mQ8!xR4@pT7")["category"] == "Very Strong"

    def test_weak_short_even_with_diversity(self):
        res = evaluate_password("Ab1!xyz")
        assert res["category"] == "Weak"
        assert res["criteria"]["min_length"] is False
        assert "Minimum 8 characters" in res["missing_criteria"]

    def test_moderate_password(self):
        res = evaluate_password("Cyber942")
        assert res["category"] == "Moderate"
        assert res["criteria"]["uppercase"] is True
        assert res["criteria"]["lowercase"] is True
        assert res["criteria"]["digit"] is True
        assert res["criteria"]["special"] is False
        assert any("Special characters" in m for m in res["missing_criteria"])

    def test_strong_password(self):
        res = evaluate_password("K9mP#vQ2xR7n")
        assert res["category"] in {"Strong", "Very Strong"}
        assert res["score"] >= 60
        assert res["missing_criteria"] == []

    def test_very_strong_password(self):
        res = evaluate_password("V9$kL2#mQ8!xR4@pT7")
        assert res["category"] == "Very Strong"
        assert res["score"] >= 80
        assert all(res["criteria"].values())

    def test_warns_against_sequences_repeats_and_years(self):
        res = evaluate_password("Qwerty1998aaa!")
        assert len(res["warnings"]) >= 2

    def test_security_note_clarifies_diversity_limits(self):
        res = evaluate_password("Ab1!xyz")
        assert "character diversity alone does not guarantee" in res["security_note"].lower()

    def test_invalid_non_string_raises(self):
        with pytest.raises(ValueError):
            evaluate_password(12345)  # type: ignore[arg-type]


class TestPasswordCheckerWebApp:
    @pytest.fixture
    def client(self):
        app = create_app()
        app.config["TESTING"] = True
        with app.test_client() as c:
            yield c

    def test_index_loads(self, client):
        resp = client.get("/")
        assert resp.status_code == 200
        assert b"Password Complexity Analyzer" in resp.data

    def test_api_analyze_categories_and_no_store_headers(self, client):
        resp = client.post("/api/analyze", json={"password": "V9$kL2#mQ8!xR4@pT7"})
        assert resp.status_code == 200
        assert "no-store" in resp.headers.get("Cache-Control", "")
        data = resp.get_json()
        assert data["category"] == "Very Strong"

        bad = client.post("/api/analyze", json={"wrong": "field"})
        assert bad.status_code == 400
