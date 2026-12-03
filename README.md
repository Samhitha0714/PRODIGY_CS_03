# PRODIGY_CS_03 – Password Complexity Checker

**Internship Reference:** Prodigy Infotech – Cyber Security Internship  
**Task Number:** Task 03 (`PRODIGY_CS_03`)

---

## 1. Project Objective
Create a privacy-preserving, local-only dashboard that evaluates password strength in real time across multiple complexity criteria and provides actionable security recommendations.

## 2. Task Description
The tool checks five core criteria—password length, uppercase letters, lowercase letters, numeric digits, and special characters—along with common-password, keyboard-sequence, repetition, and personal-information pattern checks to classify passwords into five categories: `Very Weak`, `Weak`, `Moderate`, `Strong`, and `Very Strong`.

## 3. Features
- Real-time local strength analysis with animated progress bar and score (`0–100`)
- Five strength categories: **Very Weak**, **Weak**, **Moderate**, **Strong**, **Very Strong**
- Empty-input detection and **Show/Hide** password toggle
- Live **Complexity Criteria Checklist**
- Warnings against common passwords, keyboard walks, repeated characters, year patterns, and personal-info terms
- Specific improvement suggestions and missing-criteria highlights
- Explicit security guidance explaining why character diversity alone does not guarantee password security
- Zero password persistence, logging, caching, or external transmission

## 4. Technologies Used
- Python 3.11+ (tested on Python 3.12.4)
- Flask
- HTML5, CSS3, JavaScript
- Pytest

## 5. Project Structure
```text
PRODIGY_CS_03/
├── main.py
├── password_checker.py
├── requirements.txt
├── .gitignore
├── README.md
├── templates/
│   └── index.html
├── static/
│   └── styles.css
├── tests/
│   └── test_password_checker.py
└── screenshots/
    └── password_checker_ui.png
```

## 6. Installation Instructions (Windows PowerShell)
```powershell
git clone https://github.com/<your-username>/PRODIGY_CS_03.git
cd PRODIGY_CS_03
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

## 7. Dependency Installation (Windows PowerShell)
```powershell
pip install -r requirements.txt
```

## 8. Execution Commands (Windows PowerShell)
```powershell
python main.py
```
Then open `http://127.0.0.1:5003` in your browser.

## 9. Usage Instructions
1. Type a candidate password into the input field to watch the live strength bar, checklist, and recommendations update immediately.
2. Click **Show/Hide** to inspect the entered password or **Clear** to reset the field.
3. Address any risk warnings and missing criteria before using a password for an account.

## 10. Testing Instructions (Windows PowerShell)
```powershell
python -m pytest -v
```
Automated tests verify empty input handling, all five strength categories, short-password capping despite character diversity, pattern warnings, Flask API `no-store` cache headers, and error responses.

## 11. Screenshots
![PRODIGY_CS_03 Password Complexity Checker](screenshots/password_checker_ui.png)

## 12. Limitations
- Uses an offline rule-based and curated common-password check rather than querying external breach databases (to preserve strict offline privacy).
- Cannot know user-specific personal details (such as a user's exact name or pet's name) beyond common generic terms and year patterns.

## 13. Ethical Considerations
- Designed strictly for defensive password hygiene education.
- Passwords are never saved, logged, or sent outside `127.0.0.1`. Users should still avoid typing real active production passwords into any demonstration tool.
