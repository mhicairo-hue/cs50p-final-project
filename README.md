# Phishing URL Checker

#### Video Demo: [Watch on YouTube](https://youtu.be/B4Wc2C8aONw))

#### Description:
A command-line Python tool built for the CS50P final project that evaluates URLs using 7 weighted heuristic indicators, produces a score from 0 to 100, classifies results into three tiers (**Safe**: 0–29, **Suspicious**: 30–59, **Dangerous**: 60–100), and reports the triggered indicators.

#### Project Structure:
- `project.py`: Core logic and CLI entry point (`main`, `normalize_url`, `extract_indicators`, `calculate_score`, `get_verdict`).
- `test_project.py`: Unit test suite (`pytest`) covering normalization, all 7 indicators, scoring, and verdict tiers (21 passing tests).

#### Scoring & Tiers:
- **0–29**: Safe
- **30–59**: Suspicious
- **60–100**: Dangerous

#### Usage:
```bash
python project.py
